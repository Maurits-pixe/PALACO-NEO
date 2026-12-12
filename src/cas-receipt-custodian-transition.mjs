import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest} from './cas-receipt-checkpoint-custodian-continuity.mjs';

/** NEO-070: offline evidence verifier for a proposed custodian transition.
 * This module NEVER updates pins or authorizes a transition.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,fields)=>plain(x)&&Object.keys(x).sort().join(',')===fields.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
function publicKey(pem){
 try{
  if(typeof pem!=='string'||pem.length>8192)return null;
  const k=createPublicKey(pem);
  return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const pos=p=>exact(p,['count','head'])&&Number.isSafeInteger(p.count)&&
 p.count>=1&&p.count<=64&&hex(p.head);
const fields=['schema','namespace','transitionId','sequence','checkpointFloor',
 'previousRosterDigest','proposedRosterDigest','action'];
function validBody(b){
 return exact(b,fields)&&b.schema==='NEO-070-CUSTODIAN-TRANSITION-v1'&&
 ident(b.namespace)&&ident(b.transitionId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&pos(b.checkpointFloor)&&
 hex(b.previousRosterDigest)&&hex(b.proposedRosterDigest)&&
 b.previousRosterDigest!==b.proposedRosterDigest&&b.action==='PROPOSE_ROSTER_CHANGE_HOLD';
}
export function custodianTransitionPayload(body,role,signerId){
 if(!validBody(body)||!['OLD_CUSTODIAN','NEW_CUSTODIAN','OWNER','SECURITY'].includes(role)||
    !ident(signerId))throw new TypeError('INVALID_NEO_070_TRANSITION');
 return Buffer.from(JSON.stringify(['PALACO-NEO-070-TRANSITION-ATTESTATION-v1',
  body.schema,body.namespace,body.transitionId,body.sequence,
  body.checkpointFloor.count,body.checkpointFloor.head,
  body.previousRosterDigest,body.proposedRosterDigest,body.action,
  role,signerId]),'utf8');
}
function roster(namespace,rows){
 try{
  const digest=receiptCheckpointCustodianRosterDigest(namespace,rows);
  const keys=new Map(),fps=new Set();
  for(const entry of rows){
   const key=publicKey(entry.publicKeyPem);
   if(!key)return null;
   const fp=fingerprint(key);
   if(fps.has(fp))return null;
   fps.add(fp);keys.set(entry.custodianId,{key,fp});
  }
  return {digest,keys,fps};
 }catch{return null;}
}
/** Requires ALL old and ALL proposed custodians + distinct pinned OWNER/SECURITY.
 * trusted must come from authenticated custody: never derive pins from proposal.
 */
function verifyCustodianTransitionEvidenceInternal(body,oldRoster,newRoster,
 attestations,reviewerTrust,trusted){
 if(!validBody(body)||!exact(trusted,['namespace','checkpointFloor','rosterDigest'])||
    trusted.namespace!==body.namespace||!pos(trusted.checkpointFloor)||
    !hex(trusted.rosterDigest)||!Array.isArray(attestations)||!Array.isArray(reviewerTrust))
  return fail('INVALID_NEO_070_INPUT');
 const previous=roster(body.namespace,oldRoster);
 const proposed=roster(body.namespace,newRoster);
 if(!previous||!proposed)return fail('INVALID_NEO_070_ROSTER');
 if(previous.digest!==trusted.rosterDigest||previous.digest!==body.previousRosterDigest||
    body.proposedRosterDigest!==proposed.digest||
    body.checkpointFloor.count!==trusted.checkpointFloor.count||
    body.checkpointFloor.head!==trusted.checkpointFloor.head)
  return fail('NEO_070_INDEPENDENT_PIN_MISMATCH');
 if(!exact(trusted.checkpointFloor,['count','head'])||
    body.sequence!==trusted.checkpointFloor.count+1)
  return fail('NEO_070_UNLINKED_TRANSITION_SEQUENCE');
 if(reviewerTrust.length!==2)return fail('NEO_070_REVIEW_QUORUM_MISSING');
 const reviewers=new Map(),reviewerFingerprints=new Set();
 for(const r of reviewerTrust){
  if(!exact(r,['reviewerId','role','publicKeyPem','status'])||
     !ident(r.reviewerId)||!['OWNER','SECURITY'].includes(r.role)||
     r.status!=='ACTIVE'||reviewers.has(r.role))return fail('NEO_070_INVALID_REVIEWER');
  const k=publicKey(r.publicKeyPem);
  if(!k)return fail('NEO_070_INVALID_REVIEWER_KEY');
  const fp=fingerprint(k);
  if(reviewerFingerprints.has(fp)||previous.fps.has(fp)||proposed.fps.has(fp))
   return fail('NEO_070_NONINDEPENDENT_REVIEWER');
  reviewerFingerprints.add(fp);
  reviewers.set(r.role,{id:r.reviewerId,key:k});
 }
 if(!reviewers.has('OWNER')||!reviewers.has('SECURITY'))
  return fail('NEO_070_REVIEW_QUORUM_MISSING');
 const expected=new Map();
 for(const [id,value] of previous.keys)expected.set('OLD_CUSTODIAN:'+id,value.key);
 for(const [id,value] of proposed.keys)expected.set('NEW_CUSTODIAN:'+id,value.key);
 for(const [role,value] of reviewers)expected.set(role+':'+value.id,value.key);
 if(attestations.length!==expected.size)return fail('NEO_070_ATTESTATION_QUORUM_MISSING');
 const seen=new Set();
 for(const a of attestations){
  if(!exact(a,['role','signerId','signature'])||!sig(a.signature)||
     !ident(a.signerId))return fail('NEO_070_INVALID_ATTESTATION');
  const ref=a.role+':'+a.signerId;
  if(seen.has(ref)||!expected.has(ref))return fail('NEO_070_UNEXPECTED_OR_REPLAYED_SIGNER');
  if(!verifySignature(null,custodianTransitionPayload(body,a.role,a.signerId),
    expected.get(ref),Buffer.from(a.signature,'base64')))
   return fail('NEO_070_FORGED_SIGNATURE');
  seen.add(ref);
 }
 return Object.freeze({ok:true,phase:'CUSTODIAN_TRANSITION_EVIDENCE_VERIFIED_HOLD',
  reason:'REVIEW_REQUIRED_NO_PIN_ACTIVATION',authorized:false,candidate:Object.freeze({
   transitionId:body.transitionId,previousRosterDigest:previous.digest,
   proposedRosterDigest:proposed.digest,checkpointFloor:body.checkpointFloor
  })});
}

export function verifyCustodianTransitionEvidence(body,oldRoster,newRoster,attestations,reviewerTrust,trusted){
 return withHistoricalScanBudget(()=>verifyCustodianTransitionEvidenceInternal(body,oldRoster,newRoster,attestations,reviewerTrust,trusted));
}
