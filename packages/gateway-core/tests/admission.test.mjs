import test from "node:test";
import assert from "node:assert/strict";
import {createAdmission} from "../src/admission.mjs";
const binding=(overrides={})=>({principal:"account-a",installation:"install-a",session:"auth-a",expiresAt:Date.now()+60000,...overrides});
function setup(t,opts){
 const a=createAdmission(opts);t.after(()=>a.closeAll());
 return a;
}
function attach(a,caller,companion=caller,opts={}){
 const frames=[];let closed=0;
 const s=a.open({caller,companion,send:m=>frames.push(m),disconnect:()=>closed++,...opts});
 const ready=()=>s.receive({version:1,generation:frames[0].generation,type:"ready",bridgeGeneration:"bridge-1",target:"peer"});
 return {s,frames,ready,closed:()=>closed};
}
test("separately verified identities must bind exactly; no offer on mismatch",t=>{
 const a=setup(t),b=binding();let sent=0;
 for(const companion of [null,{...b,principal:"other"},{...b,installation:"other"},{...b,session:"other"},{...b,expiresAt:b.expiresAt+1}]){
  assert.throws(()=>attach(a,b,companion,{send:()=>sent++}),{code:"denied"});
 }
 assert.equal(sent,0);assert.equal(a.activeCount(),0);
});
test("exclusive live installation; no multiplexing unrelated principals",t=>{
 const a=setup(t),b=binding(),x=attach(a,b);x.ready();
 assert.throws(()=>attach(a,b),{code:"busy"});
 assert.throws(()=>attach(a,{...b,principal:"other",session:"other"}),{code:"busy"});
 assert.equal(a.activeCount(),1);x.s.close();assert.equal(x.closed(),1);
 const y=attach(a,b);assert.notEqual(x.frames[0].generation,y.frames[0].generation);
 assert.equal(y.s.status(b).echoAvailable,false);
});
test("auth revocation is exact and aborts in-flight work",async t=>{
 const a=setup(t),b=binding(),x=attach(a,b);x.ready();
 const p=x.s.echo(b,"hello"),check=assert.rejects(p,{code:"revoked"});
 assert.equal(a.revoke({...b,session:"other"}),false);
 assert.equal(a.revoke(b),true);await check;
 assert.equal(x.closed(),1);assert.equal(a.activeCount(),0);
 assert.equal(a.revoke(b),false);
});
test("limit, independent installations, shutdown",t=>{
 const a=setup(t,{limit:2}),b=binding(),x=attach(a,b),y=attach(a,{...b,installation:"install-b"});
 assert.throws(()=>attach(a,{...b,installation:"install-c"}),{code:"quota"});
 a.closeAll();assert.equal(a.activeCount(),0);assert.equal(x.closed(),1);assert.equal(y.closed(),1);
});
test("offer failure releases admission and disconnects once",t=>{
 const a=setup(t),b=binding();let closed=0;
 assert.throws(()=>attach(a,b,b,{send(){throw Error("transport loss")},disconnect(){closed++}}),{code:"unavailable"});
 assert.equal(closed,1);assert.equal(a.activeCount(),0);attach(a,b);
});
test("reentrant revocation during offer closes admission before it returns",t=>{
 const a=setup(t),b=binding();let closed=0;
 assert.throws(()=>attach(a,b,b,{send(){a.revoke(b)},disconnect(){closed++}}),{code:"unavailable"});
 assert.equal(a.activeCount(),0);assert.equal(closed,1);
});
