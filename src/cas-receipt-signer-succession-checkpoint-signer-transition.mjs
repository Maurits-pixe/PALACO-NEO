import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {witnessSuccessionCheckpointSignerDigest086}
 from './cas-receipt-signer-succession-witness-checkpoints.mjs';
import {verifyHistoricalWitnessSuccessionCheckpointSigners087}
 from './cas-receipt-signer-succession-witness-checkpoint-continuity.mjs';

/** NEO-088: independently anchored checkpoint signer succession proposals ONLY.
 * Verification of a proposal never authorizes changes to active trusted pins.
 */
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
 'registerPosition','previousSignerDigest','proposedSignerDigest','action'];
const roles=['OLD_CHECKPOINT_SIGNER','NEW_CHECKPOINT_SIGNER','OWNER','SECURITY'];
function validBody(x){
 return exact(x,proposalFields)&&
 x.schema==='NEO-088-CHECKPOINT-SIGNER-SUCCESSION-v1'&&
 ident(x.namespace)&&ident(x.transitionId)&&pos(x.checkpointPosition)&&
 pos(x.registerPosition)&&hex(x.previousSignerDigest)&&hex(x.proposedSignerDigest)&&
 x.previousSignerDigest!==x.proposedSignerDigest&&
 x.action==='PROPOSE_CHECKPOINT_SIGNER_SUCCESSION_HOLD';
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
  const digest=witnessSuccessionCheckpointSignerDigest086(namespace,rows);
  const keys=new Map(),fingerprints=new Set();
  for(const entry of rows){
   const k=key(entry.publicKeyPem);if(!k)return null;
   const fp=fingerprint(k);if(fingerprints.has(fp))return null;
   fingerprints.add(fp);keys.set(entry.custodianId,k);
  }
  return {digest,keys,fingerprints};
 }catch{return null;}
}
export function checkpointSignerSuccessionPayload088(body,role,signerId){
 if(!validBody(body)||!roles.includes(role)||!ident(signerId))
  throw new TypeError('INVALID_NEO_088_SIGNING_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-088-CHECKPOINT-SIGNER-SUCCESSION-v1',
  body.schema,body.namespace,body.transitionId,
  body.checkpointPosition.count,body.checkpointPosition.head,
  body.registerPosition.count,body.registerPosition.head,
  body.previousSignerDigest,body.proposedSignerDigest,
  body.action,role,signerId]),'utf8');
}
/** All old/new checkpoint signers + separately pinned OWNER/SECURITY are
 * required. External signer pin, history and floors must be independently
 * authenticated and are never changed by this read-only verifier.
 */
function verifyCheckpointSignerSuccession088Internal(register,context,registerFloor,
 checkpoints,signerSnapshots,externalSignerPin,checkpointFloor,
 proposal,newRoster,attestations,reviewers){
 if(!validBody(proposal)||!exact(externalSignerPin,['namespace','signerDigest'])||
    proposal.namespace!==externalSignerPin.namespace||
    !hex(externalSignerPin.signerDigest)||!Array.isArray(signerSnapshots)||
    !Array.isArray(attestations)||!Array.isArray(reviewers)||reviewers.length!==2)
  return fail('INVALID_NEO_088_INPUT');
 const upstream=verifyHistoricalWitnessSuccessionCheckpointSigners087(
  register,context,registerFloor,checkpoints,signerSnapshots,
  externalSignerPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_087_'+upstream.reason);
 const oldRoster=roster(proposal.namespace,signerSnapshots[0]);
 const nextRoster=roster(proposal.namespace,newRoster);
 if(!oldRoster||!nextRoster)return fail('NEO_088_INVALID_SIGNER_ROSTER');
 const c=upstream.candidate;
 if(proposal.previousSignerDigest!==externalSignerPin.signerDigest||
    proposal.previousSignerDigest!==oldRoster.digest||
    proposal.proposedSignerDigest!==nextRoster.digest||
    proposal.checkpointPosition.count!==c.checkpointPosition.count||
    proposal.checkpointPosition.head!==c.checkpointPosition.head||
    proposal.registerPosition.count!==c.registerPosition.count||
    proposal.registerPosition.head!==c.registerPosition.head)
  return fail('NEO_088_INDEPENDENT_ANCHOR_MISMATCH');
 // The reviewer roster is historically anchored by NEO-071; it is not
 // supplied as a mutable self-selected root by a proposed successor.
 const trustedReviewers=context?.upstream?.upstream?.historyTrust?.reviewerTrust;
 if(!Array.isArray(trustedReviewers)||trustedReviewers.length!==2)
  return fail('NEO_088_MISSING_PINNED_REVIEWERS');
 const reviewKeys=new Map(),reviewFps=new Set();
 for(const r of reviewers){
  if(!exact(r,['reviewerId','role','publicKeyPem','status'])||
     !ident(r.reviewerId)||!['OWNER','SECURITY'].includes(r.role)||
     r.status!=='ACTIVE'||reviewKeys.has(r.role))
   return fail('NEO_088_INVALID_REVIEWER');
  const k=key(r.publicKeyPem);
  if(!k)return fail('NEO_088_INVALID_REVIEWER_KEY');
  const fp=fingerprint(k);
  if(reviewFps.has(fp)||oldRoster.fingerprints.has(fp)||
     nextRoster.fingerprints.has(fp))
   return fail('NEO_088_NONINDEPENDENT_REVIEWER');
  const t=trustedReviewers.find(x=>x.role===r.role),tk=t&&key(t.publicKeyPem);
  if(!t||t.status!=='ACTIVE'||t.reviewerId!==r.reviewerId||
     !tk||fingerprint(tk)!==fp)
   return fail('NEO_088_REVIEWER_PIN_MISMATCH');
  reviewFps.add(fp);reviewKeys.set(r.role,{id:r.reviewerId,key:k});
 }
 if(!reviewKeys.has('OWNER')||!reviewKeys.has('SECURITY'))
  return fail('NEO_088_REVIEW_QUORUM_MISSING');
 const expected=new Map();
 for(const [id,k] of oldRoster.keys)expected.set('OLD_CHECKPOINT_SIGNER:'+id,k);
 for(const [id,k] of nextRoster.keys)expected.set('NEW_CHECKPOINT_SIGNER:'+id,k);
 for(const [role,r] of reviewKeys)expected.set(role+':'+r.id,r.key);
 if(attestations.length!==expected.size)
  return fail('NEO_088_ATTESTATION_QUORUM_MISSING');
 const seen=new Set();
 for(const a of attestations){
  if(!exact(a,['role','signerId','signature'])||!roles.includes(a.role)||
     !ident(a.signerId)||!sig(a.signature))
   return fail('NEO_088_INVALID_ATTESTATION');
  const id=a.role+':'+a.signerId;
  if(seen.has(id)||!expected.has(id))
   return fail('NEO_088_DUPLICATE_OR_UNKNOWN_SIGNER');
  if(!verifySignature(null,checkpointSignerSuccessionPayload088(
     proposal,a.role,a.signerId),expected.get(id),Buffer.from(a.signature,'base64')))
   return fail('NEO_088_FORGED_ATTESTATION');
  seen.add(id);
 }
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_SIGNER_SUCCESSION_EVIDENCE_VERIFIED_HOLD',
  reason:'SIGNED_SUCCESSION_PROPOSAL_NO_ACTIVATION',authorized:false,
  candidate:Object.freeze({transitionId:proposal.transitionId,
   checkpointPosition:c.checkpointPosition,registerPosition:c.registerPosition,
   previousSignerDigest:oldRoster.digest,proposedSignerDigest:nextRoster.digest})});
}

export function verifyCheckpointSignerSuccession088(register,context,registerFloor,checkpoints,signerSnapshots,externalSignerPin,checkpointFloor,proposal,newRoster,attestations,reviewers){
 return withHistoricalScanBudget(()=>verifyCheckpointSignerSuccession088Internal(register,context,registerFloor,checkpoints,signerSnapshots,externalSignerPin,checkpointFloor,proposal,newRoster,attestations,reviewers));
}
