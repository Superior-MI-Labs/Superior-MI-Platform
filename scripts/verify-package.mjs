// Qualify the actual npm package boundary without publishing to a registry.
import assert from "node:assert/strict";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {execFileSync} from "node:child_process";
import {fileURLToPath} from "node:url";
const root=fileURLToPath(new URL("../",import.meta.url));
const dir=mkdtempSync(join(tmpdir(),"smi-package-"));
const npm=(args,cwd)=>execFileSync("npm",args,{cwd,encoding:"utf8",stdio:["ignore","pipe","pipe"],timeout:60000});
try{
 const [pack]=JSON.parse(npm(["pack","--ignore-scripts","--json","--pack-destination",dir],root));
 assert.deepEqual(pack.files.map(f=>f.path).sort(),["README.md","package.json","packages/identity/src/qualification.mjs","packages/identity/src/installation-proof.mjs",...["admission","bridge-session","connection-tickets","gateway-pilot"].map(n=>"packages/gateway-core/src/"+n+".mjs")].sort());
 writeFileSync(join(dir,"package.json"),JSON.stringify({name:"consumer-fixture",private:true,type:"module"}));
 npm(["install","--prefer-offline","--ignore-scripts","--no-audit","--no-fund",join(dir,pack.filename)],dir);
 execFileSync(process.execPath,["--input-type=module","-e",`
 import assert from "node:assert/strict";
 import {createAdmission} from "@superior-mi/platform/gateway/admission";
 import {createEchoSession} from "@superior-mi/platform/gateway/bridge-session";
 import {createConnectionTickets} from "@superior-mi/platform/gateway/connection-tickets";
 import {createGatewayPilot} from "@superior-mi/platform/gateway/gateway-pilot";
 import {createQualificationObserver} from "@superior-mi/platform/identity/qualification";
 import {createInstallationProofChallenge} from "@superior-mi/platform/identity/installation-proof";
 for(const f of [createInstallationProofChallenge,createQualificationObserver,createAdmission,createEchoSession,createConnectionTickets,createGatewayPilot])assert.equal(typeof f,"function");
 const g=createGatewayPilot();assert.equal(g.activeCount(),0);g.shutdown();
 await assert.rejects(import("@superior-mi/platform/packages/gateway-core/src/gateway-pilot.mjs"),{code:"ERR_PACKAGE_PATH_NOT_EXPORTED"});
 `],{cwd:dir,stdio:"inherit",timeout:10000});
 console.log("Packed consumer imports verified; only reviewed runtime files distributed.");
}finally{rmSync(dir,{recursive:true,force:true})}
