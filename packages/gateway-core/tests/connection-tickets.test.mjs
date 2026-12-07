import test from "node:test";
import assert from "node:assert/strict";
import {createConnectionTickets} from "../src/connection-tickets.mjs";
import {createAdmission} from "../src/admission.mjs";
function fixture(opts={}){
 let time=100000;
 const clock=()=>time;
 const ledger=createConnectionTickets({now:clock,...opts});
 const binding={principal:"account-a",installation:"install-a",session:"lease-a",expiresAt:time+60000};
 return {ledger,binding,clock,advance:ms=>time+=ms};
}
test("single-use high-entropy ticket, immutable normalized binding, no replay",()=>{
 const {ledger,binding}=fixture(),issued=ledger.issue(binding);
 assert.match(issued.ticket,/^[A-Za-z0-9_-]{43}$/);
 assert.equal(issued.expiresAt,130000);
 const result=ledger.redeem(issued.ticket,binding);
 assert.deepEqual(result,binding);assert.ok(Object.isFrozen(result));
 assert.equal(ledger.pendingCount(),0);
 assert.throws(()=>ledger.redeem(issued.ticket,binding),{code:"denied"});
 const next=ledger.issue(binding);assert.notEqual(next.ticket,issued.ticket);
});
test("known ticket burns on wrong verified principal, installation, session or expiry",()=>{
 const {ledger,binding}=fixture();
 for(const wrong of [{...binding,principal:"other"},{...binding,installation:"other"},{...binding,session:"other"},{...binding,expiresAt:binding.expiresAt+1},null]){
  const issued=ledger.issue(binding);
  assert.throws(()=>ledger.redeem(issued.ticket,wrong),{code:"denied"});
  assert.throws(()=>ledger.redeem(issued.ticket,binding),{code:"denied"});
  assert.equal(ledger.pendingCount(),0);
 }
});
test("unknown and malformed tickets deny without consuming unrelated ticket",()=>{
 const {ledger,binding}=fixture(),issued=ledger.issue(binding);
 for(const wrong of [null,{}, "x".repeat(44),"!",issued.ticket.slice(1),"A".repeat(43)]){
  assert.throws(()=>ledger.redeem(wrong,binding),{code:"denied"});
 }
 assert.equal(ledger.pendingCount(),1);assert.deepEqual(ledger.redeem(issued.ticket,binding),binding);
});
test("expiry exact boundary; binding lifetime is never extended",()=>{
 const {ledger,binding,advance}=fixture(),short={...binding,expiresAt:100005};
 const first=ledger.issue(short);assert.equal(first.expiresAt,100005);
 advance(5);assert.throws(()=>ledger.redeem(first.ticket,short),{code:"denied"});
 const second=ledger.issue(binding);advance(30000);
 assert.equal(ledger.pendingCount(),0);assert.throws(()=>ledger.redeem(second.ticket,binding),{code:"denied"});
});
test("exclusive pending installation and global bound; expiry frees capacity",()=>{
 const {ledger,binding,advance}=fixture({limit:2,ttlMs:100});
 ledger.issue(binding);
 assert.throws(()=>ledger.issue({...binding,principal:"other",session:"other"}),{code:"busy"});
 ledger.issue({...binding,installation:"install-b"});
 assert.throws(()=>ledger.issue({...binding,installation:"install-c"}),{code:"quota"});
 advance(100);assert.equal(ledger.pendingCount(),0);
 ledger.issue({...binding,installation:"install-c"});assert.equal(ledger.pendingCount(),1);
});
test("exact revocation and shutdown; no surviving tickets",()=>{
 const {ledger,binding}=fixture(),a=ledger.issue(binding),other={...binding,installation:"install-b"},b=ledger.issue(other);
 assert.equal(ledger.revoke({...binding,session:"other"}),false);
 assert.equal(ledger.revoke(binding),true);
 assert.throws(()=>ledger.redeem(a.ticket,binding),{code:"denied"});
 ledger.clear();assert.equal(ledger.pendingCount(),0);
 assert.throws(()=>ledger.redeem(b.ticket,other),{code:"denied"});
});
test("issuance snapshots verified binding and denies invalid configuration or credentials",()=>{
 const {ledger,binding}=fixture(),verified={...binding},ticket=ledger.issue(verified);
 verified.principal="changed";
 assert.deepEqual(ledger.redeem(ticket.ticket,binding),binding);
 assert.throws(()=>ledger.issue({...binding,expiresAt:1}),{code:"denied"});
 for(const opts of [{ttlMs:60001},{ttlMs:0},{limit:129},{limit:0}])assert.throws(()=>createConnectionTickets(opts),{code:"invalid-config"});
});
test("ticket redemption does not grant local readiness; admission still requires matching caller",async t=>{
 const {ledger,binding,clock}=fixture(),a=createAdmission({now:clock});t.after(()=>a.closeAll());
 const issued=ledger.issue(binding),companion=ledger.redeem(issued.ticket,binding),frames=[];
 assert.throws(()=>a.open({caller:{...binding,principal:"other"},companion,send:m=>frames.push(m),disconnect(){}}),{code:"denied"});
 assert.equal(frames.length,0);
 const s=a.open({caller:binding,companion,send:m=>frames.push(m),disconnect(){}});
 assert.equal(s.status(binding).echoAvailable,false);
 await assert.rejects(s.echo(binding,"not approved"),{code:"unavailable"});
 assert.equal(frames.length,1);s.close();
});
