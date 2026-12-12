import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyCheckpointSignerSuccession080}
 from './cas-receipt-conflict-checkpoint-signer-succession.mjs';
import {conflictCustodyCheckpointSignerDigest}
 from './cas-receipt-conflict-custody-checkpoints.mjs';

/** NEO-081: read-only historical succession PROPOSAL ledger.
 * Every entry replays NEO-080 through NEO-070 and is forever HOLD-only.
 * An independently authenticated monotonic floor is required for anti-rollback.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const position=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const rowFields=['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'];
const attFields=['role','signerId','signature'];
const reviewFields=['reviewerId','role','publicKeyPem','status'];
export const INITIAL_CHECKPOINT_SIGNER_SUCCESSION_REGISTER_POSITION=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_CHECKPOINT_SIGNER_SUCCESSION_REGISTER_POSITION;
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** Content commitment of the complete NEO-080 proposal and signed endorsements.
 * Reviewer keys are committed by canonical SPKI fingerprints rather than PEM text.
 * The upstream NEO-080 verifier separately authenticates these same objects.
 */
export function checkpointSignerSuccessionRegisterEntryHash(sequence,previousHash,
 proposal,newRoster,attestations,reviewers){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||!hex(previousHash)||
    !plain(proposal)||!Array.isArray(newRoster)||!Array.isArray(attestations)||
    !Array.isArray(reviewers))throw new TypeError('INVALID_NEO_081_ENTRY');
 let rosterDigest;
 try{rosterDigest=conflictCustodyCheckpointSignerDigest(proposal.namespace,newRoster);}
 catch{throw new TypeError('INVALID_NEO_081_ROSTER');}
 const signatures=attestations.map(a=>{
  if(!exact(a,attFields)||typeof a.role!=='string'||typeof a.signerId!=='string'||
     typeof a.signature!=='string')
   throw new TypeError('INVALID_NEO_081_ENDORSEMENT');
  return [a.role,a.signerId,a.signature];
 });
 signatures.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:
  a[1]<b[1]?-1:a[1]>b[1]?1:a[2]<b[2]?-1:a[2]>b[2]?1:0);
 const pinnedReviewers=reviewers.map(r=>{
  if(!exact(r,reviewFields)||typeof r.reviewerId!=='string'||
     typeof r.role!=='string'||typeof r.status!=='string')
   throw new TypeError('INVALID_NEO_081_REVIEWER');
  const fp=fingerprint(r.publicKeyPem);
  if(!fp)throw new TypeError('INVALID_NEO_081_REVIEWER_KEY');
  return [r.role,r.reviewerId,r.status,fp];
 });
 pinnedReviewers.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return hash(['PALACO-NEO-081-SIGNER-SUCCESSION-PROPOSAL-LEDGER-v1',
  sequence,previousHash,proposal,rosterDigest,signatures,pinnedReviewers]);
}
/** `context` is externally authenticated and unchanged across the review.
 * Duplicate transition IDs are HOLD, including across alternate target digests.
 * Any second proposal for an already reviewed signer root/checkpoint is HOLD:
 * equal target is replay/redundancy; distinct target is conflict/quarantine.
 */
function verifyCheckpointSignerSuccessionRegisterInternal(entries,context,externalFloor){
 if(!Array.isArray(entries)||entries.length>64||
    !exact(context,['ledger','upstream','ledgerFloor','checkpoints',
     'signerSnapshots','trustedPin','checkpointFloor'])||
    !position(externalFloor))
  return fail('INVALID_NEO_081_INPUT');
 if(entries.length<externalFloor.count)return fail('NEO_081_REGISTER_ROLLBACK');
 let head=genesis.head;
 const ids=new Set(),scopes=new Map(),verified=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  if(!exact(entry,rowFields)||entry.sequence!==i+1||
     !hex(entry.previousHash)||entry.previousHash!==head||!hex(entry.hash))
   return fail('NEO_081_BROKEN_REGISTER_CHAIN');
  const proposal=entry.proposal;
  if(!plain(proposal)||!ident(proposal.transitionId))
   return fail('NEO_081_INVALID_TRANSITION_ID');
  if(ids.has(proposal.transitionId))return fail('NEO_081_REPLAYED_TRANSITION_ID');
  const check=verifyCheckpointSignerSuccession080(
   context.ledger,context.upstream,context.ledgerFloor,
   context.checkpoints,context.signerSnapshots,context.trustedPin,
   context.checkpointFloor,proposal,entry.newRoster,
   entry.attestations,entry.reviewers);
  if(!check.ok)return fail('NEO_080_'+check.reason);
  const c=check.candidate;
  const scope=hash(['PALACO-NEO-081-SOURCE-CHECKPOINT-v1',proposal.namespace,
   c.checkpointPosition.count,c.checkpointPosition.head,c.previousSignerDigest]);
  if(scopes.has(scope))
   return fail(scopes.get(scope)===c.proposedSignerDigest?
    'NEO_081_DUPLICATE_SIGNED_SUCCESSION_PROPOSAL':
    'NEO_081_CONFLICTING_SIGNED_SUCCESSION_PROPOSALS_HOLD');
  let committed;
  try{committed=checkpointSignerSuccessionRegisterEntryHash(
   entry.sequence,entry.previousHash,proposal,entry.newRoster,
   entry.attestations,entry.reviewers);}
  catch{return fail('NEO_081_INVALID_ENTRY_COMMITMENT');}
  if(committed!==entry.hash)return fail('NEO_081_TAMPERED_REGISTER_ENTRY');
  head=entry.hash;ids.add(proposal.transitionId);
  scopes.set(scope,c.proposedSignerDigest);
  verified.push(Object.freeze({sequence:entry.sequence,
   transitionId:proposal.transitionId,head,
   proposedSignerDigest:c.proposedSignerDigest}));
 }
 const pinned=externalFloor.count===0?genesis.head:
  verified[externalFloor.count-1].head;
 if(pinned!==externalFloor.head)return fail('NEO_081_EXTERNAL_REGISTER_FORK');
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_SIGNER_SUCCESSION_REGISTER_VERIFIED_HOLD',
  reason:'SIGNED_HISTORY_ONLY_NO_SIGNER_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:entries.length,head}),
   verified:Object.freeze(verified)})});
}

export function verifyCheckpointSignerSuccessionRegister(entries,context,externalFloor){
 return withHistoricalScanBudget(()=>verifyCheckpointSignerSuccessionRegisterInternal(entries,context,externalFloor));
}
