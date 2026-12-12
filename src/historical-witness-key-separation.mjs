import {createHash,createPublicKey} from 'node:crypto';

// NEO-214: shared bounded scanner, independent of all checkpoint verifiers.
// This is a key-separation diagnostic, not authentication of the evidence.
const MAX_FIELDS=100000;
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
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
 const reason=suffix=>'NEO_'+String(version).padStart(3,'0')+'_'+suffix;
 const rosterError=version===78?'INVALID_SIGNER_ROOT':(version===72||version===86)?'INVALID_SIGNER_ROSTER':'INVALID_WITNESS_ROSTER';
 const reuseError=version===72?'NONINDEPENDENT_ATTESTER':version===78?'NONINDEPENDENT_CHECKPOINT_SIGNER':version===86?'NONINDEPENDENT_SIGNER_KEY':'NONINDEPENDENT_WITNESS_KEY';
 const invalidKeyError=version===72?'BAD_UPSTREAM_TRUST_KEY':'INVALID_UPSTREAM_KEY';
 const witnessFps=new Set(),seen=new WeakSet(),checkedKeys=new Map();
 const pending=[context,register];
 let visited=0;
 try{
  if(!Array.isArray(witnessRoster)||witnessRoster.length<2||witnessRoster.length>16)
   return fail(reason(rosterError));
  for(let i=0;i<witnessRoster.length;i++){
   const row=Object.getOwnPropertyDescriptor(witnessRoster,String(i));
   const d=row&&Object.hasOwn(row,'value')&&row.value!==null&&
    typeof row.value==='object'&&Object.getOwnPropertyDescriptor(row.value,'publicKeyPem');
   if(!d||!Object.hasOwn(d,'value'))return fail(reason(rosterError));
   const fp=fingerprint(d.value);
   if(!fp||witnessFps.has(fp))return fail(reason(rosterError));
   witnessFps.add(fp);
  }
  while(pending.length){
   const node=pending.pop();
   if(node===null||typeof node!=='object'||seen.has(node))continue;
   seen.add(node);
   const fields=Reflect.ownKeys(node);
   if(fields.length>MAX_FIELDS-visited)
    return fail(version===210?'NEO_213_HISTORY_SCAN_LIMIT':reason('HISTORY_SCAN_LIMIT'));
   visited+=fields.length;
   for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(node,name);
    if(!d||!Object.hasOwn(d,'value'))return fail(reason('INVALID_UPSTREAM_CONTEXT'));
    const value=d.value;
    if(name==='publicKeyPem'){
     if(typeof value!=='string'||value.length>8192)return fail(reason(invalidKeyError));
     let fp=checkedKeys.get(value);
     if(!fp){
      fp=fingerprint(value);
      if(!fp)return fail(reason(invalidKeyError));
      checkedKeys.set(value,fp);
     }
     if(witnessFps.has(fp))return fail(reason(reuseError));
    }else if(value!==null&&typeof value==='object')pending.push(value);
   }
  }
 }catch{return fail(reason('INVALID_UPSTREAM_CONTEXT'));}
 return Object.freeze({ok:true,phase:'HISTORICAL_KEY_SEPARATION_ONLY_HOLD',
  reason:'SUPPLIED_KEY_FIELDS_DISTINCT_NO_AUTHORITY',authorized:false,candidate:null});
}
