import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {custodianHistoricalSignerRosterDigest} from './cas-receipt-custodian-signer-continuity.mjs';
import {verifySignerTransition074} from './cas-receipt-custodian-signer-transition.mjs';

/** NEO-075: read-only, tamper-evident register of proposed NEO-074 transitions.
 * Independent custody of register floor and upstream pins is always required.
 * NOTHING here activates proposed keys or relaxes NEO-073.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export const INITIAL_SIGNER_PROPOSAL_REGISTER_POSITION=Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_SIGNER_PROPOSAL_REGISTER_POSITION;
const rowKeys=['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'];
const attKeys=['role','signerId','signature'];
const reviewerKeys=['reviewerId','role','publicKeyPem','status'];
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
export function signerProposalRegisterEntryHash(sequence,previousHash,proposal,newRoster,
 attestations,reviewers){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||!hex(previousHash)||
    !plain(proposal)||!Array.isArray(newRoster)||!Array.isArray(attestations)||
    !Array.isArray(reviewers))throw new TypeError('INVALID_NEO_075_ENTRY');
 let rosterDigest;
 try{rosterDigest=custodianHistoricalSignerRosterDigest(proposal.namespace,newRoster);}
 catch{throw new TypeError('INVALID_NEO_075_ROSTER');}
 const signatures=attestations.map(a=>{
  if(!exact(a,attKeys)||typeof a.role!=='string'||typeof a.signerId!=='string'||
     typeof a.signature!=='string')throw new TypeError('INVALID_NEO_075_SIGNATURES');
  return [a.role,a.signerId,a.signature];
 });
 signatures.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:
  a[1]<b[1]?-1:a[1]>b[1]?1:a[2]<b[2]?-1:a[2]>b[2]?1:0);
 const pinnedReviewers=reviewers.map(r=>{
  if(!exact(r,reviewerKeys)||typeof r.reviewerId!=='string'||
     typeof r.role!=='string'||typeof r.status!=='string')
   throw new TypeError('INVALID_NEO_075_REVIEWERS');
  const fp=fingerprint(r.publicKeyPem);
  if(!fp)throw new TypeError('INVALID_NEO_075_REVIEWER_KEY');
  return [r.role,r.reviewerId,r.status,fp];
 });
 pinnedReviewers.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return hash(['PALACO-NEO-075-SIGNER-PROPOSAL-REGISTER-v1',sequence,previousHash,
  proposal,rosterDigest,signatures,pinnedReviewers]);
}
/** `context` is independently authenticated and read-only; each row is
 * reverified through NEO-074 → 073 → 072 → 071 → 070.
 * A rival proposed roster for the same trusted checkpoint is quarantined.
 */
function verifySignerProposalRegisterInternal(entries,context,trustedRegisterFloor){
 if(!Array.isArray(entries)||entries.length>64||
    !exact(context,['history','historyTrust','checkpoints','signerSnapshots',
     'trustedRosterPin','checkpointFloor'])||!pos(trustedRegisterFloor))
  return fail('INVALID_NEO_075_INPUT');
 if(entries.length<trustedRegisterFloor.count)return fail('NEO_075_REGISTER_ROLLBACK');
 let head=genesis.head;
 const ids=new Set(),scopeTargets=new Map(),verified=[];
 for(let i=0;i<entries.length;i++){
  const row=entries[i];
  if(!exact(row,rowKeys)||!hex(row.previousHash)||!hex(row.hash)||
     row.sequence!==i+1||row.previousHash!==head)
   return fail('NEO_075_BROKEN_REGISTER_CHAIN');
  const proposal=row.proposal;
  if(!plain(proposal)||typeof proposal.transitionId!=='string')
   return fail('NEO_075_INVALID_PROPOSAL');
  if(ids.has(proposal.transitionId))return fail('NEO_075_REPLAYED_TRANSITION_ID');
  const result=verifySignerTransition074(context.history,context.historyTrust,
   context.checkpoints,context.signerSnapshots,context.trustedRosterPin,
   context.checkpointFloor,proposal,row.newRoster,row.attestations,row.reviewers);
  if(!result.ok)return fail('NEO_074_'+result.reason);
  const c=result.candidate;
  const scope=hash(['PALACO-NEO-075-PROPOSAL-SCOPE-v1',proposal.namespace,
   c.checkpointFloor.count,c.checkpointFloor.head,c.previousRosterDigest]);
  if(scopeTargets.has(scope)&&scopeTargets.get(scope)!==c.proposedRosterDigest)
   return fail('NEO_075_CONFLICTING_SIGNED_PROPOSALS_HOLD');
  let calculated;
  try{calculated=signerProposalRegisterEntryHash(row.sequence,row.previousHash,
    proposal,row.newRoster,row.attestations,row.reviewers);}
  catch{return fail('NEO_075_INVALID_REGISTER_COMMITMENT');}
  if(calculated!==row.hash)return fail('NEO_075_TAMPERED_REGISTER_ENTRY');
  head=row.hash;ids.add(proposal.transitionId);
  scopeTargets.set(scope,c.proposedRosterDigest);
  verified.push(Object.freeze({sequence:row.sequence,transitionId:proposal.transitionId,
   head,proposedRosterDigest:c.proposedRosterDigest}));
 }
 const pinned=trustedRegisterFloor.count===0?genesis.head:
  verified[trustedRegisterFloor.count-1].head;
 if(pinned!==trustedRegisterFloor.head)return fail('NEO_075_EXTERNAL_REGISTER_FORK');
 return Object.freeze({ok:true,phase:'SIGNER_PROPOSAL_REGISTER_VERIFIED_HOLD',
  reason:'PROPOSALS_ONLY_NO_CUSTODY_ACTIVATION',authorized:false,candidate:Object.freeze({
   position:Object.freeze({count:entries.length,head}),
   entries:Object.freeze(verified)
  })});
}

export function verifySignerProposalRegister(entries,context,trustedRegisterFloor){
 return withHistoricalScanBudget(()=>verifySignerProposalRegisterInternal(entries,context,trustedRegisterFloor));
}
