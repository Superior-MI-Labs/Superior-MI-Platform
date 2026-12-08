// Temporary staging evidence observer. Not an authenticator, policy check,
// account mapper, or grant. Call ONLY after the owner's independent verifier.
const channels=new Set(["hub","mcp","companion"]);
const subjectOk=s=>typeof s==="string"&&/^user_[A-Za-z0-9]{1,128}$/.test(s);
const maxWindow=30*60*1000;
const noop=()=>{};
export function createQualificationObserver({run,expiresAt,expectedSubject,staging=false,channel,emit=()=>{},now=Date.now}={}){
 // Unconfigured, invalid, expired or non-staging configuration is inert.
 // Observer failure must never change authentication or authorization.
 try{
  if(staging!==true||!channels.has(channel)||typeof run!=="string"||!/^p3a-[ab]-[a-f0-9]{16}$/.test(run)||!subjectOk(expectedSubject)||typeof now!=="function"||typeof emit!=="function"||typeof expiresAt!=="string"||!/^\d{13}$/.test(expiresAt))return noop;
  const end=Number(expiresAt),start=now();
  if(!Number.isSafeInteger(start)||end<=start||end-start>maxWindow)return noop;
  const seen=new Set();
  return subject=>{
   try{
    const at=now();
    if(!Number.isSafeInteger(at)||at<start||at>=end||!subjectOk(subject))return;
    const result=subject===expectedSubject?"match":"mismatch";
    if(seen.has(result))return;
    seen.add(result);
    // Finite schema; never pass subject, token, caller context or exception.
    emit(Object.freeze({event:"p3a_identity",run,channel,result}));
   }catch{}
  };
 }catch{return noop;}
}
