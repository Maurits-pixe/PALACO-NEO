import {createHash,createPublicKey} from 'node:crypto';
import {witnessSuccessionCheckpointSignerDigest086,
 verifyWitnessSuccessionRegisterCheckpoints086}
 from './cas-receipt-signer-succession-witness-checkpoints.mjs';

/** NEO-087: independent historical NEO-086 checkpoint signer continuity.
 * Read-only evidence; never authorize witness changes or new signing keys.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,fields)=>plain(x)&&Object.keys(x).sort().join(',')===
 fields.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** The fixed signer pin and all checkpoint/register floors must originate
 * from independent, authenticated custody, never the supplied history.
 */
export function verifyHistoricalWitnessSuccessionCheckpointSigners087(register,
 context,registerFloor,checkpoints,signerSnapshots,externalSignerPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>64||
    !Array.isArray(signerSnapshots)||signerSnapshots.length!==checkpoints.length||
    !exact(externalSignerPin,['namespace','signerDigest'])||
    !ident(externalSignerPin.namespace)||!hex(externalSignerPin.signerDigest))
  return fail('INVALID_NEO_087_INPUT');
 const first=signerSnapshots[0],identities=new Map(),keyOwners=new Map();
 for(let i=0;i<signerSnapshots.length;i++){
  const roster=signerSnapshots[i];
  let digest;
  try{digest=witnessSuccessionCheckpointSignerDigest086(
   externalSignerPin.namespace,roster);}
  catch{return fail('NEO_087_INVALID_HISTORICAL_SIGNER_ROSTER');}
  if(digest!==externalSignerPin.signerDigest)
   return fail('NEO_087_UNAPPROVED_SIGNER_ROSTER_CHANGE');
  for(const entry of roster){
   if(!exact(entry,rosterFields))
    return fail('NEO_087_INVALID_HISTORICAL_SIGNER_ROSTER');
   const fp=fingerprint(entry.publicKeyPem);
   if(!fp)return fail('NEO_087_INVALID_HISTORICAL_SIGNER_KEY');
   if(identities.has(entry.custodianId)&&identities.get(entry.custodianId)!==fp)
    return fail('NEO_087_HISTORICAL_SIGNER_KEY_SWAP');
   if(keyOwners.has(fp)&&keyOwners.get(fp)!==entry.custodianId)
    return fail('NEO_087_HISTORICAL_SIGNER_ID_REASSIGNMENT');
   identities.set(entry.custodianId,fp);keyOwners.set(fp,entry.custodianId);
  }
  const checkpoint=checkpoints[i];
  if(!exact(checkpoint,['body','attestations','hash'])||
     !Array.isArray(checkpoint.attestations)||
     checkpoint.attestations.length!==roster.length)
   return fail('NEO_087_CHECKPOINT_SIGNER_QUORUM_MISMATCH');
  const expected=new Set(roster.map(x=>x.custodianId)),seen=new Set();
  for(const a of checkpoint.attestations){
   if(!plain(a)||!expected.has(a.custodianId)||seen.has(a.custodianId))
    return fail('NEO_087_CHECKPOINT_SIGNER_ID_MISMATCH');
   seen.add(a.custodianId);
  }
 }
 const upstream=verifyWitnessSuccessionRegisterCheckpoints086(register,context,
  registerFloor,checkpoints,first,externalSignerPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_086_'+upstream.reason);
 return Object.freeze({ok:true,
  phase:'HISTORICAL_WITNESS_SUCCESSION_SIGNERS_VERIFIED_HOLD',
  reason:'FIXED_SIGNER_HISTORY_NO_ACTIVATION',authorized:false,
  candidate:Object.freeze({signerDigest:externalSignerPin.signerDigest,
   checkpointPosition:upstream.candidate.position,
   registerPosition:upstream.candidate.registerPosition})});
}
