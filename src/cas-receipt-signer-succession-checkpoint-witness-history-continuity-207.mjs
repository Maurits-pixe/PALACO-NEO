import {snapshotEvidence230,withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {checkpointWitnessSuccessionWitnessDigest206,
 verifyCheckpointWitnessSuccessionCheckpoints206}
 from './cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';

/** NEO-207: historical independent checkpoint-witness continuity.
 * Verifies fixed signer identities and Ed25519 keys; never activates any key.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,fields)=>plain(x)&&Object.keys(x).sort().join(',')===
 fields.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** The witness root and all external floors must be independently authenticated
 * and maintained outside the supplied checkpoint and register histories.
 */
function verifyHistoricalCheckpointWitnessSuccessionWitnesses207Internal(
 register,context,registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,
 checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>64||
    !Array.isArray(witnessSnapshots)||witnessSnapshots.length!==checkpoints.length||
    !exact(externalWitnessPin,['namespace','witnessDigest'])||
    !ident(externalWitnessPin.namespace)||!hex(externalWitnessPin.witnessDigest))
  return fail('INVALID_NEO_207_INPUT');
 const first=witnessSnapshots[0],identities=new Map(),keyOwners=new Map();
 const checkpointIds=new Set();
 let previousHash='0'.repeat(64),previousRegisterCount=0;
 for(let i=0;i<witnessSnapshots.length;i++){
  const roster=witnessSnapshots[i];
  let digest;
  try{digest=checkpointWitnessSuccessionWitnessDigest206(
   externalWitnessPin.namespace,roster);}
  catch{return fail('NEO_207_INVALID_HISTORICAL_WITNESS_ROSTER');}
  if(digest!==externalWitnessPin.witnessDigest)
   return fail('NEO_207_UNAPPROVED_WITNESS_ROSTER_CHANGE');
  for(const entry of roster){
   if(!exact(entry,rosterFields))
    return fail('NEO_207_INVALID_HISTORICAL_WITNESS_ROSTER');
   const fp=fingerprint(entry.publicKeyPem);
   if(!fp)return fail('NEO_207_INVALID_HISTORICAL_WITNESS_KEY');
   if(identities.has(entry.custodianId)&&identities.get(entry.custodianId)!==fp)
    return fail('NEO_207_HISTORICAL_WITNESS_KEY_SWAP');
   if(keyOwners.has(fp)&&keyOwners.get(fp)!==entry.custodianId)
    return fail('NEO_207_HISTORICAL_WITNESS_ID_REASSIGNMENT');
   identities.set(entry.custodianId,fp);keyOwners.set(fp,entry.custodianId);
  }
  const checkpoint=checkpoints[i];
  if(!exact(checkpoint,['body','attestations','hash'])||
     !exact(checkpoint.body,['schema','namespace','checkpointId','sequence',
      'previousHash','registerPosition','registerHistoryDigest','action'])||
     !Array.isArray(checkpoint.attestations)||
     checkpoint.attestations.length!==roster.length)
   return fail('NEO_207_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
  if(checkpoint.body.schema!=='NEO-206-WITNESS-SUCCESSION-CHECKPOINT-v1'||
     checkpoint.body.namespace!==externalWitnessPin.namespace||
     checkpoint.body.sequence!==i+1||
     checkpoint.body.action!=='ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD')
   return fail('NEO_207_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
  if(!exact(checkpoint.body.registerPosition,['count','head'])||
     !Number.isSafeInteger(checkpoint.body.registerPosition.count)||
     checkpoint.body.registerPosition.count<1||
     checkpoint.body.registerPosition.count>64||
     !hex(checkpoint.body.registerPosition.head)||
     !hex(checkpoint.body.registerHistoryDigest)||
     !hex(checkpoint.body.previousHash)||!hex(checkpoint.hash)||
     !ident(checkpoint.body.checkpointId))
   return fail('NEO_207_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
  if(checkpointIds.has(checkpoint.body.checkpointId))
   return fail('NEO_207_REPLAYED_HISTORICAL_CHECKPOINT_ID');
  checkpointIds.add(checkpoint.body.checkpointId);
  if(checkpoint.body.previousHash!==previousHash)
   return fail('NEO_207_BROKEN_HISTORICAL_PREDECESSOR');
  if(checkpoint.body.registerPosition.count<=previousRegisterCount)
   return fail('NEO_207_NONMONOTONIC_HISTORICAL_REGISTER');
  // Early chain shape screening; NEO-206 rechecks these links cryptographically.
  previousHash=checkpoint.hash;
  previousRegisterCount=checkpoint.body.registerPosition.count;
  const expected=new Set(roster.map(x=>x.custodianId)),seen=new Set();
  for(const a of checkpoint.attestations){
   if(!exact(a,['custodianId','signature'])||
      !expected.has(a.custodianId)||seen.has(a.custodianId)||
      !sig(a.signature))
    return fail('NEO_207_CHECKPOINT_WITNESS_ID_MISMATCH');
   seen.add(a.custodianId);
  }
 }
 const upstream=verifyCheckpointWitnessSuccessionCheckpoints206(
  register,context,registerFloor,checkpoints,first,externalWitnessPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_206_'+upstream.reason);
 return Object.freeze({ok:true,
  phase:'HISTORICAL_CHECKPOINT_WITNESS_SUCCESSION_WITNESSES_VERIFIED_HOLD',
  reason:'FIXED_INDEPENDENT_WITNESS_HISTORY_NO_AUTHORITY',authorized:false,
  candidate:Object.freeze({witnessDigest:externalWitnessPin.witnessDigest,
   checkpointPosition:upstream.candidate.position,
   registerPosition:upstream.candidate.registerPosition})});
}

export function verifyHistoricalCheckpointWitnessSuccessionWitnesses207(register,context,registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor){
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230([register,context,registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor]);
  if(!snapshot.ok)return snapshot;
  return verifyHistoricalCheckpointWitnessSuccessionWitnesses207Internal(...snapshot.values);
 });
}
