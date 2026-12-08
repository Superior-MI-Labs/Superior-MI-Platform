// Executable design fixture only. Not shipped, not a runtime authorizer.
// Caller and authority booleans stand for independently verified owner results.
const fields=["environment","account","client","audience","consent","context","owner","resource","operation","installation"];
const clean=v=>typeof v==="string"&&v.length>0&&v.length<=512&&!/[\x00-\x20\x7f*]/.test(v);
const exact=(a,b)=>fields.every(k=>a[k]===b[k]);
const valid=b=>!!b&&fields.every(k=>k==="installation"&&b[k]===null||clean(b[k]))&&(/^(personal|org:[A-Za-z0-9_-]+)$/.test(b.context));
const time=n=>Number.isSafeInteger(n)&&n>=0;
const deny=()=>Object.freeze({allowed:false});
export function createFixtureLedger(){
 const grants=new Map();let available=true;
 return {
  setAvailable(v){available=v===true},
  read(id){if(!available)throw Error("unavailable");return grants.get(id)??null},
  create({id,binding,createdAt,expiresAt},humanApproved){
   if(!available||humanApproved!==true||!clean(id)||grants.has(id)||!valid(binding)||!time(createdAt)||!time(expiresAt)||expiresAt<=createdAt)throw Error("denied");
   const g=Object.freeze({id,binding:Object.freeze(Object.fromEntries(fields.map(k=>[k,binding[k]]))),createdAt,expiresAt,version:1,revoked:false});grants.set(id,g);return g;
  },
  revoke(id,expectedVersion){
   if(!available)throw Error("unavailable");
   const g=grants.get(id);if(!g)throw Error("denied");
   if(g.revoked)return g;
   if(g.version!==expectedVersion)throw Error("conflict");
   const r=Object.freeze({...g,version:g.version+1,revoked:true});grants.set(id,r);return r;
  }
 };
}
export function evaluateFixture({ledger,grantId,binding,now,tokenExpiresAt,authority,expectedVersion}={}){
 try{
  if(!valid(binding)||!time(now)||!time(tokenExpiresAt)||tokenExpiresAt<=now)return deny();
  for(const k of ["identity","consent","clientPolicy","accountActive","membership","ownerPermission"])if(authority?.[k]!==true)return deny();
  if(binding.installation!==null)for(const k of ["deviceProof","lease","localGrant"])if(authority?.[k]!==true)return deny();
  const g=ledger.read(grantId);
  if(!g||g.revoked||now<g.createdAt||now>=g.expiresAt||!exact(g.binding,binding)||expectedVersion!==undefined&&expectedVersion!==g.version)return deny();
  return Object.freeze({allowed:true,grantId:g.id,version:g.version,expiresAt:Math.min(g.expiresAt,tokenExpiresAt)});
 }catch{return deny()}
}
