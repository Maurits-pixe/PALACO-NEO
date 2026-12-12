import {createHash,createPublicKey} from 'node:crypto';
import {successionCheckpointWitnessDigest082,verifySuccessionRegisterCheckpoints082}
 from './cas-receipt-signer-succession-register-checkpoints.mjs';

/** NEO-083: historical independent witness identity continuity, read-only. */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,fields)=>plain(x)&&Object.keys(x).sort().join(',')===
 fields.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const fields=['namespace','custodianId','publicKeyPem','status'];
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);
  if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** All trust anchors are caller-supplied and MUST come from authenticated
 * independent storage; neither a checkpoint nor snapshot may establish one.
 */
export function verifyHistoricalSuccessionCheckpointWitnesses083(register,context,
 registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>64||
    !Array.isArray(witnessSnapshots)||witnessSnapshots.length!==checkpoints.length||
    !exact(externalWitnessPin,['namespace','witnessDigest'])||
    !ident(externalWitnessPin.namespace)||!hex(externalWitnessPin.witnessDigest))
  return fail('INVALID_NEO_083_INPUT');
 const first=witnessSnapshots[0],identities=new Map(),keyOwners=new Map();
 for(let i=0;i<witnessSnapshots.length;i++){
  const roster=witnessSnapshots[i];
  let digest;
  try{digest=successionCheckpointWitnessDigest082(externalWitnessPin.namespace,roster);}
  catch{return fail('NEO_083_INVALID_HISTORICAL_WITNESS_ROSTER');}
  if(digest!==externalWitnessPin.witnessDigest)
   return fail('NEO_083_UNAPPROVED_WITNESS_ROSTER_CHANGE');
  for(const entry of roster){
   if(!exact(entry,fields))return fail('NEO_083_INVALID_HISTORICAL_WITNESS_ROSTER');
   const fp=fingerprint(entry.publicKeyPem);
   if(!fp)return fail('NEO_083_INVALID_HISTORICAL_WITNESS_KEY');
   if(identities.has(entry.custodianId)&&identities.get(entry.custodianId)!==fp)
    return fail('NEO_083_HISTORICAL_WITNESS_KEY_SWAP');
   if(keyOwners.has(fp)&&keyOwners.get(fp)!==entry.custodianId)
    return fail('NEO_083_HISTORICAL_WITNESS_ID_REASSIGNMENT');
   identities.set(entry.custodianId,fp);keyOwners.set(fp,entry.custodianId);
  }
  const checkpoint=checkpoints[i];
  if(!exact(checkpoint,['body','attestations','hash'])||
     !Array.isArray(checkpoint.attestations)||
     checkpoint.attestations.length!==roster.length)
   return fail('NEO_083_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
  const expected=new Set(roster.map(x=>x.custodianId)),seen=new Set();
  for(const a of checkpoint.attestations){
   if(!plain(a)||!expected.has(a.custodianId)||seen.has(a.custodianId))
    return fail('NEO_083_CHECKPOINT_WITNESS_ID_MISMATCH');
   seen.add(a.custodianId);
  }
 }
 // NEO-082 replays NEO-081 through NEO-070 and independently verifies
 // the full signed checkpoint chain, exclusion sets and external floors.
 const upstream=verifySuccessionRegisterCheckpoints082(register,context,registerFloor,
  checkpoints,first,externalWitnessPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_082_'+upstream.reason);
 return Object.freeze({ok:true,
  phase:'HISTORICAL_SUCCESSION_CHECKPOINT_WITNESSES_VERIFIED_HOLD',
  reason:'FIXED_INDEPENDENT_WITNESS_HISTORY_NO_AUTHORITY',authorized:false,
  candidate:Object.freeze({witnessDigest:externalWitnessPin.witnessDigest,
   checkpointPosition:upstream.candidate.position,
   registerPosition:upstream.candidate.registerPosition})});
}
