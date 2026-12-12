import {createHash, createPublicKey} from 'node:crypto';
import {conflictCustodyCheckpointSignerDigest, verifyConflictCustodyCheckpoints}
 from './cas-receipt-conflict-custody-checkpoints.mjs';

/** NEO-079: verification-only historical checkpoint signer continuity.
 * No signing, custody pin change, silent rotation, or new authority.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const key=createPublicKey(pem);
  if(key.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** Caller must obtain `trustedPin` from authenticated independent custody.
 * Historical snapshots cannot self-certify changes to the trusted signer set.
 */
export function verifyHistoricalConflictCheckpointSigners(ledger,context,ledgerFloor,
 checkpoints,signerSnapshots,trustedPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>64||
    !Array.isArray(signerSnapshots)||signerSnapshots.length!==checkpoints.length||
    !exact(trustedPin,['namespace','signerDigest'])||
    !ident(trustedPin.namespace)||!hex(trustedPin.signerDigest)||
    !pos(checkpointFloor)||!plain(context)||
    context.historyTrust?.namespace!==trustedPin.namespace)
  return fail('INVALID_NEO_079_INPUT');
 const first=signerSnapshots[0],fingerprintOwners=new Map(),
  identityKeys=new Map();
 for(let i=0;i<signerSnapshots.length;i++){
  const roster=signerSnapshots[i];
  let digest;
  try{digest=conflictCustodyCheckpointSignerDigest(trustedPin.namespace,roster);}
  catch{return fail('NEO_079_INVALID_HISTORICAL_SIGNER_ROSTER');}
  if(digest!==trustedPin.signerDigest)
   return fail('NEO_079_UNAPPROVED_SIGNER_ROSTER_CHANGE');
  for(const entry of roster){
   if(!exact(entry,rosterFields))
    return fail('NEO_079_INVALID_HISTORICAL_SIGNER_ROSTER');
   const fp=fingerprint(entry.publicKeyPem);
   if(!fp)return fail('NEO_079_INVALID_HISTORICAL_SIGNER_ROSTER');
   if(identityKeys.has(entry.custodianId)&&identityKeys.get(entry.custodianId)!==fp)
    return fail('NEO_079_HISTORICAL_KEY_ROTATION');
   if(fingerprintOwners.has(fp)&&fingerprintOwners.get(fp)!==entry.custodianId)
    return fail('NEO_079_HISTORICAL_KEY_REASSIGNMENT');
   identityKeys.set(entry.custodianId,fp);
   fingerprintOwners.set(fp,entry.custodianId);
  }
  if(!exact(checkpoints[i],['body','attestations','hash'])||
     !Array.isArray(checkpoints[i].attestations))
   return fail('NEO_079_INVALID_HISTORICAL_CHECKPOINT');
  const expected=new Set(roster.map(entry=>entry.custodianId));
  if(checkpoints[i].attestations.length!==expected.size||
     checkpoints[i].attestations.some(a=>!plain(a)||!expected.has(a.custodianId)))
   return fail('NEO_079_ATTESTATION_ROSTER_MISMATCH');
 }
 // NEO-078 replays the full NEO-077 -> NEO-070 chain and enforces
 // independent checkpoint signing and the externally authenticated floor.
 const upstream=verifyConflictCustodyCheckpoints(ledger,context,ledgerFloor,
  checkpoints,first,trustedPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_078_'+upstream.reason);
 return Object.freeze({ok:true,
  phase:'HISTORICAL_CONFLICT_CHECKPOINT_SIGNERS_VERIFIED_HOLD',
  reason:'FIXED_SIGNER_HISTORY_NO_CUSTODY_AUTHORITY',authorized:false,
  candidate:Object.freeze({
   signerDigest:trustedPin.signerDigest,
   checkpointPosition:upstream.candidate.position,
   ledgerPosition:upstream.candidate.ledgerPosition
  })});
}
