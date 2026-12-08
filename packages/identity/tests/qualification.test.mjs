import test from "node:test";
import assert from "node:assert/strict";
import {createQualificationObserver} from "../src/qualification.mjs";
const at=1700000000000;
function fixture(patch={}){
 let time=at;const records=[];
 const options={run:"p3a-a-0123456789abcdef",expiresAt:String(at+60000),expectedSubject:"user_a",staging:true,channel:"hub",emit:r=>records.push(r),now:()=>time,...patch};
 return {observe:createQualificationObserver(options),records,advance:n=>time+=n};
}
test("bounded match-only evidence, never exposes actual or expected subject",()=>{
 const f=fixture();for(const s of ["user_a","user_b","user_a","user_c",null,"user_bad\nlog",{}])assert.equal(f.observe(s),undefined);
 assert.deepEqual(f.records,[{event:"p3a_identity",run:"p3a-a-0123456789abcdef",channel:"hub",result:"match"},{event:"p3a_identity",run:"p3a-a-0123456789abcdef",channel:"hub",result:"mismatch"}]);
 assert.ok(f.records.every(Object.isFrozen));
});
test("inactive unless exact staging and bounded trusted config",()=>{
 for(const p of [{staging:false},{staging:"true"},{run:"attacker\n"},{run:undefined},{expiresAt:String(at)},{expiresAt:String(at+1800001)},{expiresAt:"invalid"},{channel:"other"},{expectedSubject:"email@example.test"},{expectedSubject:undefined}]){
  const f=fixture(p);f.observe("user_a");assert.deepEqual(f.records,[]);
 }
});
test("expiry boundary and clock rollback cannot emit",()=>{
 const f=fixture();f.advance(60000);f.observe("user_a");assert.deepEqual(f.records,[]);
 const b=fixture();b.advance(-1);b.observe("user_a");assert.deepEqual(b.records,[]);
});
test("observer never propagates telemetry or clock failures",()=>{
 const f=fixture({emit:()=>{throw Error("private")}});assert.doesNotThrow(()=>f.observe("user_a"));
 assert.doesNotThrow(()=>createQualificationObserver({now:()=>{throw Error("private")}})("user_a"));
 let i=0;const b=fixture({now:()=>{if(i++)throw Error("private");return at}});assert.doesNotThrow(()=>b.observe("user_a"));assert.deepEqual(b.records,[]);
});
test("channels independently emit same run label with no shared state",()=>{
 for(const channel of ["mcp","companion"]){const f=fixture({channel});f.observe("user_a");assert.equal(f.records[0].channel,channel);assert.equal(f.records[0].result,"match");}
});
