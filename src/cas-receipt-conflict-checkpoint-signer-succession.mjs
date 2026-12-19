import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {conflictCustodyCheckpointSignerDigest} from './cas-receipt-conflict-custody-checkpoints.mjs';
import {verifyHistoricalConflictCheckpointSigners} from './cas-receipt-conflict-checkpoint-signer-continuity.mjs';

/** NEO-080: evidence-only checkpoint attester succession, never pin activation.
 * NEO-079 strict signer continuity is always verified before reviewing a proposal.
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
 'previousSignerDigest','proposedSignerDigest','action'];
const roles=['OLD_CHECKPOINT_SIGNER','NEW_CHECKPOINT_SIGNER','OWNER','SECURITY'];
function validBody(body){
 return exact(body,proposalFields)&&
 body.schema==='NEO-080-CHECKPOINT-SIGNER-SUCCESSION-v1'&&
 ident(body.namespace)&&ident(body.transitionId)&&pos(body.checkpointPosition)&&
 hex(body.previousSignerDigest)&&hex(body.proposedSignerDigest)&&
 body.previousSignerDigest!==body.proposedSignerDigest&&
 body.action==='PROPOSE_CHECKPOINT_SIGNER_SUCCESSION_HOLD';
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
  const digest=conflictCustodyCheckpointSignerDigest(namespace,rows);
  const keys=new Map(),fingerprints=new Set();
  for(const entry of rows){
   const publicKey=key(entry.publicKeyPem);
   if(!publicKey)return null;
   const fp=fingerprint(publicKey);
   if(fingerprints.has(fp))return null;
   fingerprints.add(fp);keys.set(entry.custodianId,publicKey);
  }
  return {digest,keys,fingerprints};
 }catch{return null;}
}
/** Versioned, domain-separated Ed25519 bytes, binding both roster commitments,
 * exact independently verified checkpoint and signer role/identity.
 */
export function checkpointSignerSuccessionPayload080(body,role,signerId){
 if(!validBody(body)||!roles.includes(role)||!ident(signerId))
  throw new TypeError('INVALID_NEO_080_SIGNING_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-080-CHECKPOINT-SIGNER-SUCCESSION-v1',
  body.schema,body.namespace,body.transitionId,
  body.checkpointPosition.count,body.checkpointPosition.head,
  body.previousSignerDigest,body.proposedSignerDigest,
  body.action,role,signerId]),'utf8');
}
function verifyCheckpointSignerSuccession080Internal(ledger,context,ledgerFloor,
 checkpoints,signerSnapshots,trustedPin,checkpointFloor,proposal,newRoster,
 attestations,reviewers){
 if(!validBody(proposal)||!exact(trustedPin,['namespace','signerDigest'])||
    trustedPin.namespace!==proposal.namespace||!hex(trustedPin.signerDigest)||
    !Array.isArray(signerSnapshots)||!Array.isArray(attestations)||
    !Array.isArray(reviewers)||reviewers.length!==2)
  return fail('INVALID_NEO_080_INPUT');
 const upstream=verifyHistoricalConflictCheckpointSigners(ledger,context,ledgerFloor,
  checkpoints,signerSnapshots,trustedPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_079_'+upstream.reason);
 const oldRoster=roster(proposal.namespace,signerSnapshots[0]);
 const nextRoster=roster(proposal.namespace,newRoster);
 if(!oldRoster||!nextRoster)return fail('NEO_080_INVALID_SIGNER_ROSTER');
 if(proposal.previousSignerDigest!==trustedPin.signerDigest||
    proposal.previousSignerDigest!==oldRoster.digest||
    proposal.proposedSignerDigest!==nextRoster.digest||
    proposal.checkpointPosition.count!==upstream.candidate.checkpointPosition.count||
    proposal.checkpointPosition.head!==upstream.candidate.checkpointPosition.head)
  return fail('NEO_080_INDEPENDENT_ANCHOR_MISMATCH');
 // The review trust is anchored in historical NEO-071 custody, not chosen
 // independently by the party requesting the signer succession.
 if(!Array.isArray(context.historyTrust?.reviewerTrust)||
    context.historyTrust.reviewerTrust.length!==2)
  return fail('NEO_080_MISSING_PINNED_REVIEWERS');
 const reviewKeys=new Map(),reviewFingerprints=new Set();
 for(const r of reviewers){
  if(!exact(r,['reviewerId','role','publicKeyPem','status'])||
     !ident(r.reviewerId)||!['OWNER','SECURITY'].includes(r.role)||
     r.status!=='ACTIVE'||reviewKeys.has(r.role))
   return fail('NEO_080_INVALID_REVIEWER');
  const k=key(r.publicKeyPem);
  if(!k)return fail('NEO_080_INVALID_REVIEWER_KEY');
  const fp=fingerprint(k);
  if(reviewFingerprints.has(fp)||oldRoster.fingerprints.has(fp)||
     nextRoster.fingerprints.has(fp))
   return fail('NEO_080_NONINDEPENDENT_REVIEWER');
  const trusted=context.historyTrust.reviewerTrust.find(t=>t.role===r.role);
  const trustedKey=trusted&&key(trusted.publicKeyPem);
  if(!trusted||trusted.status!=='ACTIVE'||trusted.reviewerId!==r.reviewerId||
     !trustedKey||fingerprint(trustedKey)!==fp)
   return fail('NEO_080_REVIEWER_PIN_MISMATCH');
  reviewFingerprints.add(fp);reviewKeys.set(r.role,{id:r.reviewerId,key:k});
 }
 if(!reviewKeys.has('OWNER')||!reviewKeys.has('SECURITY'))
  return fail('NEO_080_REVIEW_QUORUM_MISSING');
 const expected=new Map();
 for(const [id,k] of oldRoster.keys)expected.set('OLD_CHECKPOINT_SIGNER:'+id,k);
 for(const [id,k] of nextRoster.keys)expected.set('NEW_CHECKPOINT_SIGNER:'+id,k);
 for(const [role,r] of reviewKeys)expected.set(role+':'+r.id,r.key);
 if(attestations.length!==expected.size)
  return fail('NEO_080_ATTESTATION_QUORUM_MISSING');
 const seen=new Set();
 for(const a of attestations){
  if(!exact(a,['role','signerId','signature'])||!roles.includes(a.role)||
     !ident(a.signerId)||!sig(a.signature))
   return fail('NEO_080_INVALID_ATTESTATION');
  const id=a.role+':'+a.signerId;
  if(seen.has(id)||!expected.has(id))
   return fail('NEO_080_DUPLICATE_OR_UNKNOWN_SIGNER');
  if(!verifySignature(null,checkpointSignerSuccessionPayload080(
     proposal,a.role,a.signerId),expected.get(id),Buffer.from(a.signature,'base64')))
   return fail('NEO_080_FORGED_ATTESTATION');
  seen.add(id);
 }
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_SIGNER_SUCCESSION_EVIDENCE_VERIFIED_HOLD',
  reason:'SUCCESSION_PROPOSAL_ONLY_NO_SIGNER_ACTIVATION',authorized:false,
  candidate:Object.freeze({transitionId:proposal.transitionId,
   checkpointPosition:upstream.candidate.checkpointPosition,
   previousSignerDigest:oldRoster.digest,proposedSignerDigest:nextRoster.digest})});
}

export function verifyCheckpointSignerSuccession080(ledger,context,ledgerFloor,checkpoints,signerSnapshots,trustedPin,checkpointFloor,proposal,newRoster,attestations,reviewers){
 return withHistoricalScanBudget(()=>verifyCheckpointSignerSuccession080Internal(ledger,context,ledgerFloor,checkpoints,signerSnapshots,trustedPin,checkpointFloor,proposal,newRoster,attestations,reviewers));
}
