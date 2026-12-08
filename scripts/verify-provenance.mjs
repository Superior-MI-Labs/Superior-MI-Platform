// Verify exact Git blob IDs of the migration candidate; no network or credentials.
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const root=new URL('../',import.meta.url);
const p=JSON.parse(await readFile(new URL('packages/gateway-core/provenance.json',root),'utf8'));
const expected=['src/admission.mjs','src/bridge-session.mjs','src/connection-tickets.mjs','src/gateway-pilot.mjs','tests/admission.test.mjs','tests/bridge-session.test.mjs','tests/connection-tickets.test.mjs','tests/gateway-pilot.test.mjs'];
assert.deepEqual(Object.keys(p.blobs).sort(),expected.sort());
for(const [path,sha] of Object.entries(p.blobs)){
 const bytes=await readFile(new URL('packages/gateway-core/'+path,root));
 const actual=createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
 assert.equal(actual,sha,path);
}
const proof=JSON.parse(await readFile(new URL('packages/identity/proof-provenance.json',root),'utf8'));
assert.deepEqual(Object.keys(proof.blobs).sort(),['src/installation-proof.mjs','tests/installation-proof.test.mjs']);
for(const [path,sha] of Object.entries(proof.blobs)){
 const bytes=await readFile(new URL('packages/identity/'+path,root));
 assert.equal(createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex'),sha,path);
}
console.log('Exact source and regression-test blob parity verified.');
