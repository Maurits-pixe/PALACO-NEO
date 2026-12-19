import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as edVerify} from './historical-witness-key-separation.mjs';
import {createPublicKey, createHash} from 'node:crypto';
import {custodianHistoricalSignerRosterDigest, verifyCustodianHistoricalSignerContinuity}
 from './cas-receipt-custodian-signer-continuity.mjs';

/** NEO-074: evidence-only historical checkpoint signer succession.
 * No signing, custody mutation, key activation or authorization.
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
const floorPosition=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const roles=['OLD_ATTESTER','NEW_ATTESTER','OWNER','SECURITY'];
const bodyKeys=['schema','namespace','transitionId','checkpointFloor','previousRosterDigest',
 'proposedRosterDigest','action'];
function validBody(b){
 return exact(b,bodyKeys)&&b.schema==='NEO-074-SIGNER-TRANSITION-v1'&&
 ident(b.namespace)&&ident(b.transitionId)&&pos(b.checkpointFloor)&&
 hex(b.previousRosterDigest)&&hex(b.proposedRosterDigest)&&
 b.previousRosterDigest!==b.proposedRosterDigest&&
 b.action==='PROPOSE_SIGNER_TRANSITION_HOLD';
}
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fp=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
export function signerTransition074Payload(body,role,signerId){
 if(!validBody(body)||!roles.includes(role)||!ident(signerId))
  throw new TypeError('INVALID_NEO_074_SIGNING_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-074-SIGNER-TRANSITION-v1',
  body.schema,body.namespace,body.transitionId,
  body.checkpointFloor.count,body.checkpointFloor.head,
  body.previousRosterDigest,body.proposedRosterDigest,
  body.action,role,signerId]),'utf8');
}
function roster(namespace,rows){
 try{
  const digest=custodianHistoricalSignerRosterDigest(namespace,rows);
  const keys=new Map(),fingerprints=new Set();
  for(const entry of rows){
   const publicKey=key(entry.publicKeyPem);
   if(!publicKey)return null;
   const fingerprint=fp(publicKey);
   if(fingerprints.has(fingerprint))return null;
   fingerprints.add(fingerprint);keys.set(entry.custodianId,publicKey);
  }
  return {digest,keys,fingerprints};
 }catch{return null;}
}
/** The new-roster digest is only a PROPOSAL. trusted old pin and checkpoint
 * floor must come from an independently authenticated custody provider.
 */
function verifySignerTransition074Internal(history,historyTrust,checkpoints,
 signerSnapshots,trustedRosterPin,checkpointFloor,proposal,newRoster,
 attestations,reviewers){
 if(!exact(proposal,bodyKeys)||!validBody(proposal)||
    !exact(trustedRosterPin,['namespace','digest'])||
    !hex(trustedRosterPin.digest)||trustedRosterPin.namespace!==proposal.namespace||
    !floorPosition(checkpointFloor)||!Array.isArray(signerSnapshots)||!Array.isArray(attestations)||
    !Array.isArray(reviewers)||reviewers.length!==2)
  return fail('INVALID_NEO_074_INPUT');
 const upstream=verifyCustodianHistoricalSignerContinuity(history,historyTrust,
  checkpoints,signerSnapshots,trustedRosterPin,checkpointFloor);
 if(!upstream.ok)return fail('NEO_073_'+upstream.reason);
 const oldRoster=roster(proposal.namespace,signerSnapshots[0]);
 const nextRoster=roster(proposal.namespace,newRoster);
 if(!oldRoster||!nextRoster)return fail('INVALID_NEO_074_ROSTER');
 if(proposal.previousRosterDigest!==trustedRosterPin.digest||
    proposal.previousRosterDigest!==oldRoster.digest||
    proposal.proposedRosterDigest!==nextRoster.digest||
    proposal.checkpointFloor.count!==upstream.candidate.checkpointPosition.count||
    proposal.checkpointFloor.head!==upstream.candidate.checkpointPosition.head)
  return fail('NEO_074_INDEPENDENT_ANCHOR_MISMATCH');
 const reviewerKeys=new Map(),fingerprints=new Set();
 for(const r of reviewers){
  if(!exact(r,['reviewerId','role','publicKeyPem','status'])||
     !ident(r.reviewerId)||!['OWNER','SECURITY'].includes(r.role)||
     r.status!=='ACTIVE'||reviewerKeys.has(r.role))
   return fail('NEO_074_INVALID_REVIEWER');
  const k=key(r.publicKeyPem);
  if(!k)return fail('NEO_074_INVALID_REVIEWER_KEY');
  const f=fp(k);
  if(fingerprints.has(f)||oldRoster.fingerprints.has(f)||
     nextRoster.fingerprints.has(f))return fail('NEO_074_NONINDEPENDENT_REVIEWER');
  fingerprints.add(f);reviewerKeys.set(r.role,{id:r.reviewerId,key:k});
 }
 if(!reviewerKeys.has('OWNER')||!reviewerKeys.has('SECURITY'))
  return fail('NEO_074_REVIEW_QUORUM_MISSING');
 // Reviewers must be *independently pinned* in the upstream NEO-071 trust context.
 // A caller-selected replacement reviewer cannot self-certify this proposal.
 if(!Array.isArray(historyTrust.reviewerTrust)||historyTrust.reviewerTrust.length!==2)
  return fail('NEO_074_UNPINNED_REVIEWERS');
 for(const reviewer of reviewers){
  const pinned=historyTrust.reviewerTrust.find(r=>r.role===reviewer.role);
  if(!pinned||pinned.reviewerId!==reviewer.reviewerId||
     !key(pinned.publicKeyPem)||fp(key(pinned.publicKeyPem))!==fp(key(reviewer.publicKeyPem))||
     pinned.status!=='ACTIVE')
   return fail('NEO_074_REVIEWER_PIN_MISMATCH');
 }
 const expected=new Map();
 for(const [id,k] of oldRoster.keys)expected.set('OLD_ATTESTER:'+id,k);
 for(const [id,k] of nextRoster.keys)expected.set('NEW_ATTESTER:'+id,k);
 for(const [role,r] of reviewerKeys)expected.set(role+':'+r.id,r.key);
 if(attestations.length!==expected.size)return fail('NEO_074_ATTESTATION_QUORUM_MISSING');
 const used=new Set();
 for(const att of attestations){
  if(!exact(att,['role','signerId','signature'])||!roles.includes(att.role)||
     !ident(att.signerId)||!sig(att.signature))
   return fail('NEO_074_INVALID_ATTESTATION');
  const id=att.role+':'+att.signerId;
  if(used.has(id)||!expected.has(id))
   return fail('NEO_074_DUPLICATE_OR_UNKNOWN_SIGNER');
  if(!edVerify(null,signerTransition074Payload(proposal,att.role,att.signerId),
    expected.get(id),Buffer.from(att.signature,'base64')))
   return fail('NEO_074_FORGED_ATTESTATION');
  used.add(id);
 }
 return Object.freeze({ok:true,phase:'SIGNER_TRANSITION_EVIDENCE_VERIFIED_HOLD',
  reason:'PROPOSAL_ONLY_NO_SIGNER_ACTIVATION',authorized:false,candidate:Object.freeze({
   transitionId:proposal.transitionId,checkpointFloor:proposal.checkpointFloor,
   previousRosterDigest:oldRoster.digest,proposedRosterDigest:nextRoster.digest
  })});
}

export function verifySignerTransition074(history,historyTrust,checkpoints,signerSnapshots,trustedRosterPin,checkpointFloor,proposal,newRoster,attestations,reviewers){
 return withHistoricalScanBudget(()=>verifySignerTransition074Internal(history,historyTrust,checkpoints,signerSnapshots,trustedRosterPin,checkpointFloor,proposal,newRoster,attestations,reviewers));
}
