// Provider-neutral trusted orchestration for the existing echo pilot.
// No MCP, networking, credential verification, persistence or application grants.
// Every binding must originate in independent, current identity/device verification.
import {createAdmission} from "./admission.mjs";
import {createConnectionTickets} from "./connection-tickets.mjs";
import {authOk,fail} from "./bridge-session.mjs";

export function createGatewayPilot({now=Date.now,ticketTtlMs=30000,pendingLimit=128,activeLimit=32}={}){
 const tickets=createConnectionTickets({now,ttlMs:ticketTtlMs,limit:pendingLimit});
 const admission=createAdmission({now,limit:activeLimit});
 let closed=false;
 function requireOpen(){if(closed)throw fail("unavailable")}
 function issue(binding){
  requireOpen();
  if(!authOk(binding,now()))throw fail("denied");
  // The existing admission registry is the only active-installation authority.
  if(admission.hasInstallation(binding.installation))throw fail("busy");
  return tickets.issue(binding);
 }
 function connect({ticket,caller,companion,send,disconnect}={}){
  requireOpen();
  // A known ticket is consumed on presentation, including a failed proof or
  // mismatched caller. Only the trusted verifier supplies either binding.
  const redeemed=tickets.redeem(ticket,companion);
  return admission.open({caller,companion:redeemed,send,disconnect});
 }
 function revoke(binding){
  // Evaluate both stores even if the pending ticket was removed.
  const pending=tickets.revoke(binding);
  const active=admission.revoke(binding);
  return pending||active;
 }
 function shutdown(){
  if(closed)return;
  // Block reentrant issuance before synchronous transport disconnect callbacks.
  closed=true;
  tickets.clear();
  admission.closeAll();
 }
 return Object.freeze({issue,connect,revoke,shutdown,
  pendingCount:()=>tickets.pendingCount(),activeCount:()=>admission.activeCount()});
}
