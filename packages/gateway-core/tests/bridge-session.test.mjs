import test from "node:test";
import assert from "node:assert/strict";
import {createEchoSession} from "../src/bridge-session.mjs";
const binding=()=>({principal:"account-a",installation:"install-a",session:"auth-a",expiresAt:Date.now()+60000});
function setup(t,opts={}){
 const owner=binding(),frames=[];let closed=0;
 const s=createEchoSession({binding:owner,send:m=>frames.push(m),disconnect:()=>closed++,...opts});
 t.after(()=>s.close());const g=frames[0].generation;
 const receive=(type,body={})=>s.receive({version:1,generation:g,type,...body});
 const ready=()=>receive("ready",{bridgeGeneration:"bridge-1",target:"peer-echo"});
 return {s,owner,frames,g,receive,ready,closed:()=>closed};
}
const rejects=(p,code)=>assert.rejects(p,e=>e.code===code);
test("offer, local ready projection, fixed echo, exact correlated response",async t=>{
 const x=setup(t);assert.equal(x.frames[0].type,"offer");
 await rejects(x.s.echo(x.owner,"hello"),"unavailable");
 x.ready();assert.equal(x.s.status(x.owner).echoAvailable,true);
 const p=x.s.echo(x.owner,"hello"),call=x.frames.at(-1);
 assert.equal(call.type,"call");assert.equal(call.capability,"echo");assert.equal(call.target,"peer-echo");
 assert.deepEqual(call.input,{text:"hello"});assert.ok(call.deadline<=Date.now()+9000);
 x.receive("result",{id:call.id,output:{text:"hello"}});assert.deepEqual(await p,{text:"hello"});
 assert.equal(x.frames.length,2);
});
test("reject other principals, installations, sessions and spoofed expiry",async t=>{
 const x=setup(t);x.ready();
 for(const actor of [{...x.owner,principal:"other"},{...x.owner,installation:"other"},{...x.owner,session:"other"},{...x.owner,expiresAt:x.owner.expiresAt+1},null]){
  await rejects(x.s.echo(actor,"hello"),"denied");assert.throws(()=>x.s.status(actor),{code:"denied"});
 }
 assert.equal(x.frames.length,1);
});
test("malformed input and concurrent work denied, no extra dispatch",async t=>{
 const x=setup(t);x.ready();
 for(const v of ["","x".repeat(1001),{},null])await rejects(x.s.echo(x.owner,v),"invalid");
 const p=x.s.echo(x.owner,"one");await rejects(x.s.echo(x.owner,"two"),"busy");
 const id=x.frames.at(-1).id;x.receive("result",{id,output:{text:"one"}});await p;
 assert.equal(x.frames.length,2);
});
test("revocation cancels pending, disconnects, rejects subsequent requests and ignores late result",async t=>{
 const x=setup(t);x.ready();const p=x.s.echo(x.owner,"hello"),id=x.frames.at(-1).id;
 const check=rejects(p,"revoked");x.receive("revoked");await check;
 assert.deepEqual(x.frames.at(-1),{version:1,generation:x.g,type:"cancel",id});
 assert.equal(x.closed(),1);assert.equal(x.s.status(x.owner).state,"closed");
 x.receive("result",{id,output:{text:"hello"}});await rejects(x.s.echo(x.owner,"hello"),"unavailable");
 x.s.close();assert.equal(x.closed(),1);
});
test("cancel and timeout do not replay, stale and duplicate responses cannot satisfy new call",async t=>{
 const x=setup(t,{callMs:60});x.ready();const c=new AbortController();
 const p=x.s.echo(x.owner,"first",{signal:c.signal}),first=x.frames.at(-1).id;
 const check=rejects(p,"cancelled");c.abort();await check;
 assert.equal(x.frames.at(-1).id,first);assert.equal(x.frames.at(-1).type,"cancel");
 const next=x.s.echo(x.owner,"second"),id=x.frames.at(-1).id;
 assert.notEqual(id,first);
 x.receive("result",{id:first,output:{text:"first"}});
 x.s.receive({version:1,generation:"old",type:"result",id,output:{text:"second"}});
 await rejects(next,"timeout");assert.equal(x.frames.at(-1).id,id);assert.equal(x.frames.at(-1).type,"cancel");
});
test("new session has fresh generation, no old grants",async t=>{
 const a=setup(t),b=setup(t);a.ready();a.s.close();
 assert.notEqual(a.g,b.g);
 b.s.receive({version:1,generation:a.g,type:"ready",bridgeGeneration:"bridge-1",target:"peer-echo"});
 await rejects(b.s.echo(b.owner,"hello"),"unavailable");
 b.ready();const p=b.s.echo(b.owner,"hello"),id=b.frames.at(-1).id;
 b.receive("result",{id,output:{text:"hello"}});await p;
});
test("invalid result or second ready closes rather than silently accepts",async t=>{
 const x=setup(t);x.ready();const p=x.s.echo(x.owner,"hello"),id=x.frames.at(-1).id;
 const check=rejects(p,"protocol-error");x.receive("result",{id,output:{text:"modified"}});await check;
 assert.equal(x.closed(),1);
 const y=setup(t);y.ready();y.ready();assert.equal(y.closed(),1);
});
test("bounded lease expires with active work",async t=>{
 const x=setup(t,{sessionMs:50,callMs:1000});x.ready();
 const p=x.s.echo(x.owner,"hello");await rejects(p,"expired");
 assert.equal(x.closed(),1);
});
test("rejects invalid or expired initial auth",()=>{
 assert.throws(()=>createEchoSession({binding:{...binding(),expiresAt:1},send(){},disconnect(){}}),{code:"invalid-binding"});
});
test("transport failure during dispatch closes once",async t=>{
 const owner=binding();let offer,closed=0,calls=0;
 const s=createEchoSession({binding:owner,send:m=>{if(m.type==="offer")offer=m;if(m.type==="call"){calls++;throw Error("lost")}},disconnect:()=>closed++});
 t.after(()=>s.close());
 s.receive({version:1,generation:offer.generation,type:"ready",bridgeGeneration:"bridge-1",target:"peer-echo"});
 await rejects(s.echo(owner,"hello"),"unavailable");assert.equal(calls,1);assert.equal(closed,1);
 await rejects(s.echo(owner,"hello"),"unavailable");assert.equal(calls,1);
});
test("quota is bounded independently of extension authorization",async t=>{
 const x=setup(t);x.ready();
 for(let i=0;i<30;i++){const p=x.s.echo(x.owner,"hello"),id=x.frames.at(-1).id;x.receive("result",{id,output:{text:"hello"}});await p}
 await rejects(x.s.echo(x.owner,"hello"),"quota");
});

test("deadline at lease boundary closes with expired even if a late result or abort arrives first",async t=>{
 let clock=Date.now();
 const x=setup(t,{now:()=>clock,sessionMs:1000,callMs:1000});x.ready();
 const c=new AbortController(),p=x.s.echo(x.owner,"hello",{signal:c.signal}),id=x.frames.at(-1).id;
 const check=rejects(p,"expired");clock+=1000;
 x.receive("result",{id,output:{text:"hello"}});c.abort();await check;
 assert.equal(x.closed(),1);assert.equal(x.s.status(x.owner).state,"closed");
});
test("malformed frame without generation fails closed",async t=>{
 const x=setup(t);x.ready();x.s.receive({version:1,type:"result"});assert.equal(x.closed(),1);
});
