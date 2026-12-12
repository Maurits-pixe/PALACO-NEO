import {createHash,createPublicKey,verify as nativeVerify} from 'node:crypto';

// NEO-214: shared bounded scanner, independent of all checkpoint verifiers.
// This is a key-separation diagnostic, not authentication of the evidence.
const MAX_FIELDS=100000;
const MAX_KEY_PARSES=2048;
const MAX_KEY_BYTES=8*1024*1024;
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
// NEO-219: one synchronous verification scope; nested verifiers share counters.
// The scope tracks scanner work only, never evidence validity or authority.
const TOTAL_LIMITS=Object.freeze({scans:128,fields:1000000,parses:16384,bytes:64*1024*1024,signatures:8192});
let activeScope=null;
const charge=(kind,amount)=>{
 if(!activeScope)return null;
 if(activeScope.exhausted)return activeScope.exhausted;
 if(amount>TOTAL_LIMITS[kind]-activeScope[kind]){
  activeScope.exhausted=kind==='signatures'?'NEO_220_SIGNATURE_LIMIT':'NEO_219_TOTAL_'+kind.toUpperCase()+'_LIMIT';
  return activeScope.exhausted;
 }
 activeScope[kind]+=amount;
 return null;
};
export function withHistoricalScanBudget(work,onExhaustion=fail){
 if(activeScope){
  if(activeScope.exhausted)return onExhaustion(activeScope.exhausted);
  const result=work();
  return activeScope.exhausted?onExhaustion(activeScope.exhausted):result;
 }
 const scope={scans:0,fields:0,parses:0,bytes:0,signatures:0,exhausted:null};
 activeScope=scope;
 try{
  const result=work();
  // Exhaustion is sticky even if a nested result was discarded.
  if(scope.exhausted)return onExhaustion(scope.exhausted);
  return result;
 }finally{activeScope=null;}
}
function fingerprint(pem){
 if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
 try{
  const k=createPublicKey(pem);
  if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
export function scanHistoricalWitnessKeys(version,witnessRoster,context,register){
 if(!Number.isSafeInteger(version)||(version!==72&&version!==78&&(version<82||version>210||(version-82)%4!==0)))return fail('NEO_214_UNSUPPORTED_SCAN_VERSION');
 const scanLimit=charge('scans',1);
 if(scanLimit)return fail(scanLimit);
 const reason=suffix=>'NEO_'+String(version).padStart(3,'0')+'_'+suffix;
 const rosterError=version===78?'INVALID_SIGNER_ROOT':(version===72||version===86)?'INVALID_SIGNER_ROSTER':'INVALID_WITNESS_ROSTER';
 const reuseError=version===72?'NONINDEPENDENT_ATTESTER':version===78?'NONINDEPENDENT_CHECKPOINT_SIGNER':version===86?'NONINDEPENDENT_SIGNER_KEY':'NONINDEPENDENT_WITNESS_KEY';
 const invalidKeyError=version===72?'BAD_UPSTREAM_TRUST_KEY':'INVALID_UPSTREAM_KEY';
 const witnessFps=new Set(),seen=new WeakSet(),checkedKeys=new Map();
 const pending=[context,register];
 let visited=0,keyParses=0,keyBytes=0;
 // Charge every encountered key field, including cache hits. Parse only once
 // per exact input within this invocation; never reuse state across calls.
 function readKey(pem,invalidReason){
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)
   return {error:invalidReason};
  const bytes=Buffer.byteLength(pem,'utf8');
  if(bytes>MAX_KEY_BYTES-keyBytes)return {error:'NEO_218_KEY_BYTES_LIMIT'};
  const bytesLimit=charge('bytes',bytes);
  if(bytesLimit)return {error:bytesLimit};
  keyBytes+=bytes;
  let fp=checkedKeys.get(pem);
  if(!fp){
   if(keyParses>=MAX_KEY_PARSES)return {error:'NEO_218_KEY_PARSE_LIMIT'};
   const parseLimit=charge('parses',1);
   if(parseLimit)return {error:parseLimit};
   keyParses++;
   fp=fingerprint(pem);
   if(!fp)return {error:invalidReason};
   checkedKeys.set(pem,fp);
  }
  return {fp};
 }
 try{
  if(!Array.isArray(witnessRoster)||witnessRoster.length<2||witnessRoster.length>16)
   return fail(reason(rosterError));
  for(let i=0;i<witnessRoster.length;i++){
   const row=Object.getOwnPropertyDescriptor(witnessRoster,String(i));
   const d=row&&Object.hasOwn(row,'value')&&row.value!==null&&
    typeof row.value==='object'&&Object.getOwnPropertyDescriptor(row.value,'publicKeyPem');
   if(!d||!Object.hasOwn(d,'value'))return fail(reason(rosterError));
   const parsed=readKey(d.value,reason(rosterError));
   if(parsed.error)return fail(parsed.error);
   if(witnessFps.has(parsed.fp))return fail(reason(rosterError));
   witnessFps.add(parsed.fp);
  }
  while(pending.length){
   const node=pending.pop();
   if(node===null||typeof node!=='object'||seen.has(node))continue;
   seen.add(node);
   const fields=Reflect.ownKeys(node);
   if(fields.length>MAX_FIELDS-visited)
    return fail(version===210?'NEO_213_HISTORY_SCAN_LIMIT':reason('HISTORY_SCAN_LIMIT'));
   const fieldLimit=charge('fields',fields.length);
   if(fieldLimit)return fail(fieldLimit);
   visited+=fields.length;
   for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(node,name);
    if(!d||!Object.hasOwn(d,'value'))return fail(reason('INVALID_UPSTREAM_CONTEXT'));
    const value=d.value;
    if(name==='publicKeyPem'){
     const parsed=readKey(value,reason(invalidKeyError));
     if(parsed.error)return fail(parsed.error);
     if(witnessFps.has(parsed.fp))return fail(reason(reuseError));
    }else if(value!==null&&typeof value==='object')pending.push(value);
   }
  }
 }catch{return fail(reason('INVALID_UPSTREAM_CONTEXT'));}
 return Object.freeze({ok:true,phase:'HISTORICAL_KEY_SEPARATION_ONLY_HOLD',
  reason:'SUPPLIED_KEY_FIELDS_DISTINCT_NO_AUTHORITY',authorized:false,candidate:null});
}

// Count attempts, not successes. No native verification after exhaustion.
// This wrapper is for synchronous verification calls only.
export function verifyBudgetedHistoricalSignature(algorithm,data,key,signature){
 if(charge('signatures',1))return false;
 return nativeVerify(algorithm,data,key,signature);
}
