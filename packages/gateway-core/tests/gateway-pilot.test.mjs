import test from "node:test";
import assert from "node:assert/strict";
import {createGatewayPilot} from "../src/gateway-pilot.mjs";
const fixture=(t,opts={})=>{
 let time=100000;
 const gateway=createGatewayPilot({now:()=>time,...opts});
 t.after(()=>gateway.shutdown());
 const binding=(overrides={})=>({principal:"account-a",installation:"device-a",session:"lease-a",expiresAt:time+60000,...overrides});
 return {gateway,binding,advance:ms=>time+=ms};
};
function attach(gateway,binding,opts={}){
 const ticket=gateway.issue(binding).ticket,frames=[];let closes=0;
 const lease=gateway.connect({ticket,caller:binding,companion:binding,send:f=>frames.push(f),disconnect:()=>closes++,...opts});
 const ready=()=>lease.receive({version:1,generation:frames[0].generation,type:"ready",bridgeGeneration:"local-generation",target:"peer"});
 return {lease,frames,ready,closed:()=>closes};
}
test("one pending or live lease, no automatic local readiness, fresh connection after close",async t=>{
 const {gateway,binding}=fixture(t),b=binding(),x=attach(gateway,b);
 assert.equal(gateway.pendingCount(),0);assert.equal(gateway.activeCount(),1);
 assert.throws(()=>gateway.issue(b),{code:"busy"});
 assert.throws(()=>gateway.issue(binding({principal:"other"})),{code:"busy"});
 await assert.rejects(x.lease.echo(b,"hello"),{code:"unavailable"});
 x.ready();
 const p=x.lease.echo(b,"hello"),frame=x.frames.at(-1);
 x.lease.receive({version:1,generation:frame.generation,type:"result",id:frame.id,output:{text:"hello"}});
 assert.deepEqual(await p,{text:"hello"});
 x.lease.close();assert.equal(x.closed(),1);assert.equal(gateway.activeCount(),0);
 const y=attach(gateway,b);assert.notEqual(y.frames[0].generation,x.frames[0].generation);
 assert.equal(y.lease.status(b).echoAvailable,false);
});
test("mismatched caller or companion consumes known ticket without opening transport",t=>{
 const {gateway,binding}=fixture(t),b=binding();
 let sent=0;
 for(const [caller,companion] of [[binding({principal:"other"}),b],[b,binding({installation:"other"})]]){
  const ticket=gateway.issue(b).ticket;
  const args={ticket,caller,companion,send:()=>sent++,disconnect(){}};
  assert.throws(()=>gateway.connect(args),{code:"denied"});
  assert.throws(()=>gateway.connect({...args,caller:b,companion:b}),{code:"denied"});
 }
 assert.equal(sent,0);assert.equal(gateway.pendingCount(),0);assert.equal(gateway.activeCount(),0);
});
test("exact revocation clears pending admission and active call without a second grant registry",async t=>{
 const {gateway,binding}=fixture(t),b=binding(),other=binding({installation:"device-b"});
 const x=attach(gateway,b);x.ready();const p=x.lease.echo(b,"pending"),check=assert.rejects(p,{code:"revoked"});
 const ticket=gateway.issue(other).ticket;
 assert.equal(gateway.revoke({...b,session:"wrong"}),false);
 assert.equal(gateway.revoke(other),true);
 assert.throws(()=>gateway.connect({ticket,caller:other,companion:other,send(){},disconnect(){}}),{code:"denied"});
 assert.equal(gateway.revoke(b),true);await check;
 assert.equal(x.closed(),1);assert.equal(gateway.pendingCount(),0);assert.equal(gateway.activeCount(),0);
});
test("shutdown permanently closes both stores before reentrant callbacks",t=>{
 const {gateway,binding}=fixture(t),b=binding(),other=binding({installation:"device-b"});let closed=0,reentrantCode=null;
 attach(gateway,b,{disconnect(){closed++;try{gateway.issue(other)}catch(e){reentrantCode=e.code}}});
 const ticket=gateway.issue(other).ticket;
 gateway.shutdown();gateway.shutdown();
 assert.equal(closed,1);assert.equal(reentrantCode,"unavailable");assert.equal(gateway.pendingCount(),0);assert.equal(gateway.activeCount(),0);
 assert.throws(()=>gateway.connect({ticket,caller:other,companion:other,send(){},disconnect(){}}),{code:"unavailable"});
});
test("reentrant shutdown during offer does not leak reservation",t=>{
 const {gateway,binding}=fixture(t),b=binding();let closed=0;
 const ticket=gateway.issue(b).ticket;
 assert.throws(()=>gateway.connect({ticket,caller:b,companion:b,send(){gateway.shutdown()},disconnect(){closed++}}),{code:"unavailable"});
 assert.equal(closed,1);assert.equal(gateway.activeCount(),0);assert.equal(gateway.pendingCount(),0);
});
test("ticket expiry prevents admission; no offer emitted",t=>{
 const {gateway,binding,advance}=fixture(t,{ticketTtlMs:5}),b=binding(),ticket=gateway.issue(b).ticket;
 advance(5);let sent=0;
 assert.throws(()=>gateway.connect({ticket,caller:b,companion:b,send(){sent++},disconnect(){}}),{code:"denied"});
 assert.equal(sent,0);assert.equal(gateway.pendingCount(),0);
});
