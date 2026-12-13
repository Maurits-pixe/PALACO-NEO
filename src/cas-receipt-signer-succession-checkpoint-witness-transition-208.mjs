import {withHistoricalHelperPreflight235} from './historical-witness-key-separation.mjs';
import {serializeHistoricalTuple233,snapshotEvidence230,withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {checkpointWitnessSuccessionWitnessDigest206}
 from './cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses207}
 from './cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';

/** NEO-208: independently anchored checkpoint witness succession proposal ONLY. */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=1&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const proposalFields=['schema','namespace','transitionId','checkpointPosition',
 'registerPosition','previousWitnessDigest','proposedWitnessDigest','action'];
const roles=['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS','OWNER','SECURITY'];
function validBody(x){
 return exact(x,proposalFields)&&
 x.schema==='NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1'&&
 ident(x.namespace)&&ident(x.transitionId)&&pos(x.checkpointPosition)&&
 pos(x.registerPosition)&&hex(x.previousWitnessDigest)&&hex(x.proposedWitnessDigest)&&
 x.previousWitnessDigest!==x.proposedWitnessDigest&&
 x.action==='PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD';
}
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
function roster(namespace,rows){
 try{
  const digest=checkpointWitnessSuccessionWitnessDigest206(namespace,rows);
  const keys=new Map(),fingerprints=new Set();
  for(const entry of rows){
   const k=key(entry.publicKeyPem);if(!k)return null;
   const fp=fingerprint(k);if(fingerprints.has(fp))return null;
   fingerprints.add(fp);keys.set(entry.custodianId,k);
  }
  return {digest,keys,fingerprints};
 }catch{return null;}
}
function checkpointWitnessSuccessionPayload208Internal235(body,role,signerId){
 if(!validBody(body)||!roles.includes(role)||!ident(signerId))
  throw new TypeError('INVALID_NEO_208_SIGNING_PAYLOAD');
 return Buffer.from(serializeHistoricalTuple233(['PALACO-NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1',
  body.schema,body.namespace,body.transitionId,
  body.checkpointPosition.count,body.checkpointPosition.head,
  body.registerPosition.count,body.registerPosition.head,
  body.previousWitnessDigest,body.proposedWitnessDigest,
  body.action,role,signerId]),'utf8');
}
/** Historical roots and floors must be independently authenticated, never
 * self-issued or changed by this read-only verification function.
 */
function verifyCheckpointWitnessSuccession208Internal(register,context,registerFloor,
 checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor,
 proposal,newRoster,attestations,reviewers,trustedReviewers){
 if(!validBody(proposal)||!exact(externalWitnessPin,['namespace','witnessDigest'])||
    proposal.namespace!==externalWitnessPin.namespace||
    !hex(externalWitnessPin.witnessDigest)||!Array.isArray(witnessSnapshots)||
    !Array.isArray(attestations)||!Array.isArray(reviewers)||reviewers.length!==2||
    !Array.isArray(trustedReviewers)||trustedReviewers.length!==2)
  return fail('INVALID_NEO_208_INPUT');
 const upstream=verifyHistoricalCheckpointWitnessSuccessionWitnesses207(
  register,context,registerFloor,checkpoints,witnessSnapshots,
  externalWitnessPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_207_'+upstream.reason);
 const oldRoster=roster(proposal.namespace,witnessSnapshots[0]);
 const nextRoster=roster(proposal.namespace,newRoster);
 if(!oldRoster||!nextRoster)return fail('NEO_208_INVALID_WITNESS_ROSTER');
 const c=upstream.candidate;
 if(proposal.previousWitnessDigest!==externalWitnessPin.witnessDigest||
    proposal.previousWitnessDigest!==oldRoster.digest||
    proposal.proposedWitnessDigest!==nextRoster.digest||
    proposal.checkpointPosition.count!==c.checkpointPosition.count||
    proposal.checkpointPosition.head!==c.checkpointPosition.head||
    proposal.registerPosition.count!==c.registerPosition.count||
    proposal.registerPosition.head!==c.registerPosition.head)
  return fail('NEO_208_INDEPENDENT_ANCHOR_MISMATCH');
 // Reviewer trust MUST be independently authenticated outside applicant-supplied evidence.
 // Explicit trust input avoids fragile fixed-depth context traversal.
 if(!Array.isArray(trustedReviewers)||trustedReviewers.length!==2)
  return fail('NEO_208_MISSING_PINNED_REVIEWERS');
 const trustedIds=new Set(),trustedFps=new Set(),trustedRoles=new Set();
 for(const t of trustedReviewers){
  if(!exact(t,['reviewerId','role','publicKeyPem','status'])||
     !ident(t.reviewerId)||!['OWNER','SECURITY'].includes(t.role)||
     t.status!=='ACTIVE'||trustedIds.has(t.reviewerId)||
     trustedRoles.has(t.role))
   return fail('NEO_208_INVALID_TRUSTED_REVIEWER');
  const tk=key(t.publicKeyPem);
  if(!tk)return fail('NEO_208_INVALID_TRUSTED_REVIEWER_KEY');
  const fp=fingerprint(tk);
  if(trustedFps.has(fp)||oldRoster.fingerprints.has(fp)||
     nextRoster.fingerprints.has(fp))
   return fail('NEO_208_NONINDEPENDENT_TRUSTED_REVIEWER');
  trustedIds.add(t.reviewerId);trustedRoles.add(t.role);trustedFps.add(fp);
 }
 const reviewKeys=new Map(),reviewFps=new Set(),reviewIds=new Set();
 for(const r of reviewers){
  if(!exact(r,['reviewerId','role','publicKeyPem','status'])||
     !ident(r.reviewerId)||!['OWNER','SECURITY'].includes(r.role)||
     r.status!=='ACTIVE'||reviewKeys.has(r.role)||reviewIds.has(r.reviewerId))
   return fail('NEO_208_INVALID_REVIEWER');
  const k=key(r.publicKeyPem);if(!k)return fail('NEO_208_INVALID_REVIEWER_KEY');
  const fp=fingerprint(k);
  if(reviewFps.has(fp)||oldRoster.fingerprints.has(fp)||
     nextRoster.fingerprints.has(fp))
   return fail('NEO_208_NONINDEPENDENT_REVIEWER');
  const t=trustedReviewers.find(x=>x.role===r.role),tk=t&&key(t.publicKeyPem);
  if(!t||t.status!=='ACTIVE'||t.reviewerId!==r.reviewerId||
     !tk||fingerprint(tk)!==fp)
   return fail('NEO_208_REVIEWER_PIN_MISMATCH');
  reviewIds.add(r.reviewerId);reviewFps.add(fp);reviewKeys.set(r.role,{id:r.reviewerId,key:k});
 }
 if(!reviewKeys.has('OWNER')||!reviewKeys.has('SECURITY'))
  return fail('NEO_208_REVIEW_QUORUM_MISSING');
 // Require every incumbent and successor signature, with reviewer signatures
 // under independently pinned role-bound keys; no authority or state mutation.
 const expected=new Map();
 for(const [id,k] of oldRoster.keys)expected.set('OLD_CHECKPOINT_WITNESS:'+id,k);
 for(const [id,k] of nextRoster.keys)expected.set('NEW_CHECKPOINT_WITNESS:'+id,k);
 for(const [role,r] of reviewKeys)expected.set(role+':'+r.id,r.key);
 if(attestations.length!==expected.size)
  return fail('NEO_208_ATTESTATION_QUORUM_MISSING');
 // A successor proposal requires full incumbent, successor and independent reviewer quorum.
 const seen=new Set();
 for(const a of attestations){
  if(!exact(a,['role','signerId','signature'])||!roles.includes(a.role)||
     !ident(a.signerId)||!sig(a.signature))
   return fail('NEO_208_INVALID_ATTESTATION');
  const id=a.role+':'+a.signerId;
  if(seen.has(id)||!expected.has(id))
   return fail('NEO_208_DUPLICATE_OR_UNKNOWN_SIGNER');
  if(!verifySignature(null,checkpointWitnessSuccessionPayload208Internal235(
     proposal,a.role,a.signerId),expected.get(id),Buffer.from(a.signature,'base64')))
   return fail('NEO_208_FORGED_ATTESTATION');
  seen.add(id);
 }
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_WITNESS_SUCCESSION_EVIDENCE_VERIFIED_HOLD',
  reason:'SIGNED_WITNESS_PROPOSAL_NO_ACTIVATION',authorized:false,
  candidate:Object.freeze({transitionId:proposal.transitionId,
   checkpointPosition:c.checkpointPosition,registerPosition:c.registerPosition,
   previousWitnessDigest:oldRoster.digest,proposedWitnessDigest:nextRoster.digest})});
}

export function verifyCheckpointWitnessSuccession208(register,context,registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor,proposal,newRoster,attestations,reviewers,trustedReviewers){
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230([register,context,registerFloor,checkpoints,witnessSnapshots,externalWitnessPin,checkpointFloor,proposal,newRoster,attestations,reviewers,trustedReviewers]);
  if(!snapshot.ok)return snapshot;
  return verifyCheckpointWitnessSuccession208Internal(...snapshot.values);
 });
}

export function checkpointWitnessSuccessionPayload208(body,role,signerId){
 return withHistoricalHelperPreflight235([body,role,signerId],checkpointWitnessSuccessionPayload208Internal235);
}
