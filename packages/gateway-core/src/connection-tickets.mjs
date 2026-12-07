// Internal one-use channel ticket ledger. It is not an OAuth verifier,
// pairing service, possession-proof verifier, or public network endpoint.
// Accept only normalized bindings produced by trusted verification code.
import {randomBytes,createHash} from "node:crypto";
import {authOk,match,fail} from "./bridge-session.mjs";
const MAX_TTL=60000,MAX_PENDING=128;
const digest=value=>createHash("sha256").update(value,"ascii").digest("hex");
const validTicket=value=>typeof value==="string"&&/^[A-Za-z0-9_-]{43}$/.test(value)&&Buffer.from(value,"base64url").toString("base64url")===value;
export function createConnectionTickets({now=Date.now,ttlMs=30000,limit=MAX_PENDING}={}){
 if(typeof now!=="function"||!Number.isInteger(ttlMs)||ttlMs<1||ttlMs>MAX_TTL||!Number.isInteger(limit)||limit<1||limit>MAX_PENDING)throw fail("invalid-config");
 const pending=new Map(),installations=new Map();
 function remove(key,entry){
  pending.delete(key);
  if(installations.get(entry.binding.installation)===key)installations.delete(entry.binding.installation);
 }
 function sweep(at){for(const [key,entry] of pending)if(entry.expiresAt<=at)remove(key,entry)}
 function issue(binding){
  const at=now();sweep(at);
  if(!authOk(binding,at))throw fail("denied");
  if(installations.has(binding.installation))throw fail("busy");
  if(pending.size>=limit)throw fail("quota");
  // Entropy is supplied by Node's CSPRNG. Keep only the hash in memory.
  let ticket,key;
  do{ticket=randomBytes(32).toString("base64url");key=digest(ticket)}while(pending.has(key));
  const entry={binding:Object.freeze({...binding}),expiresAt:Math.min(at+ttlMs,binding.expiresAt)};
  pending.set(key,entry);installations.set(binding.installation,key);
  return Object.freeze({ticket,expiresAt:entry.expiresAt});
 }
 function redeem(ticket,verifiedBinding){
  const at=now();sweep(at);
  if(!validTicket(ticket))throw fail("denied");
  const key=digest(ticket),entry=pending.get(key);
  if(!entry)throw fail("denied");
  // Atomic within this process. A presented known ticket is burned even on
  // a mismatch; a failed device proof cannot be retried with that ticket.
  remove(key,entry);
  if(!authOk(verifiedBinding,at)||!match(entry.binding,verifiedBinding))throw fail("denied");
  return entry.binding;
 }
 function revoke(binding){
  sweep(now());
  const key=installations.get(binding?.installation),entry=pending.get(key);
  if(!entry||!match(entry.binding,binding))return false;
  remove(key,entry);return true;
 }
 function clear(){pending.clear();installations.clear()}
 return Object.freeze({issue,redeem,revoke,clear,pendingCount(){sweep(now());return pending.size}});
}
