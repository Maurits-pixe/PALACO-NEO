import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyCheckpointSignerSuccession088}
 from './cas-receipt-signer-succession-checkpoint-signer-transition.mjs';
import {witnessSuccessionCheckpointSignerDigest086}
 from './cas-receipt-signer-succession-witness-checkpoints.mjs';

/** NEO-089 — signed checkpoint signer succession PROPOSAL ledger.
 * Records only verified evidence; does not activate or rotate any signer.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const fields=['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'];
const attFields=['role','signerId','signature'];
const reviewFields=['reviewerId','role','publicKeyPem','status'];
export const INITIAL_CHECKPOINT_SIGNER_SUCCESSION_PROPOSAL_REGISTER_POSITION=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_CHECKPOINT_SIGNER_SUCCESSION_PROPOSAL_REGISTER_POSITION;
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** Order-independent commitment to all independently authenticated material. */
export function checkpointSignerSuccessionProposalEntryHash089(sequence,previousHash,
 proposal,newRoster,attestations,reviewers){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||
    !hex(previousHash)||!plain(proposal)||!Array.isArray(attestations)||
    !Array.isArray(reviewers))
  throw new TypeError('INVALID_NEO_089_ENTRY');
 let rosterDigest;
 try{rosterDigest=witnessSuccessionCheckpointSignerDigest086(proposal.namespace,newRoster);}
 catch{throw new TypeError('INVALID_NEO_089_ROSTER');}
 const signatures=attestations.map(a=>{
  if(!exact(a,attFields)||typeof a.role!=='string'||
     typeof a.signerId!=='string'||typeof a.signature!=='string')
   throw new TypeError('INVALID_NEO_089_ENDORSEMENT');
  return [a.role,a.signerId,a.signature];
 });
 signatures.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:
  a[1]<b[1]?-1:a[1]>b[1]?1:a[2]<b[2]?-1:a[2]>b[2]?1:0);
 const pinned=reviewers.map(r=>{
  if(!exact(r,reviewFields)||typeof r.reviewerId!=='string'||
     typeof r.role!=='string'||typeof r.status!=='string')
   throw new TypeError('INVALID_NEO_089_REVIEWER');
  const fp=fingerprint(r.publicKeyPem);
  if(!fp)throw new TypeError('INVALID_NEO_089_REVIEWER_KEY');
  return [r.role,r.reviewerId,r.status,fp];
 });
 pinned.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return hash(['PALACO-NEO-089-CHECKPOINT-SIGNER-SUCCESSION-PROPOSAL-LEDGER-v1',
  sequence,previousHash,proposal,rosterDigest,signatures,pinned]);
}
/** `context` and monotonic `externalFloor` MUST be independently authenticated.
 * Does not issue signing authority even when every proof is cryptographically valid.
 */
function verifyCheckpointSignerSuccessionProposalRegister089Internal(
 entries,context,externalFloor){
 if(!Array.isArray(entries)||entries.length>64||
    !exact(context,['register','upstream','registerFloor','checkpoints',
     'signerSnapshots','externalSignerPin','checkpointFloor'])||
    !pos(externalFloor))
  return fail('INVALID_NEO_089_INPUT');
 if(entries.length<externalFloor.count)
  return fail('NEO_089_REGISTER_ROLLBACK');
 let head=genesis.head;
 const ids=new Set(),scopes=new Map(),verified=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  if(!exact(entry,fields)||entry.sequence!==i+1||
     !hex(entry.previousHash)||entry.previousHash!==head||!hex(entry.hash))
   return fail('NEO_089_BROKEN_REGISTER_CHAIN');
  if(!plain(entry.proposal)||!ident(entry.proposal.transitionId))
   return fail('NEO_089_INVALID_TRANSITION_ID');
  if(ids.has(entry.proposal.transitionId))
   return fail('NEO_089_REPLAYED_TRANSITION_ID');
  const check=verifyCheckpointSignerSuccession088(context.register,context.upstream,
   context.registerFloor,context.checkpoints,context.signerSnapshots,
   context.externalSignerPin,context.checkpointFloor,
   entry.proposal,entry.newRoster,entry.attestations,entry.reviewers);
  if(!check.ok)return fail('NEO_088_'+check.reason);
  const c=check.candidate;
  const scope=hash(['PALACO-NEO-089-SOURCE-CHECKPOINT-v1',entry.proposal.namespace,
   c.checkpointPosition.count,c.checkpointPosition.head,
   c.registerPosition.count,c.registerPosition.head,c.previousSignerDigest]);
  if(scopes.has(scope))
   return fail(scopes.get(scope)===c.proposedSignerDigest?
    'NEO_089_DUPLICATE_SIGNED_SUCCESSION_PROPOSAL':
    'NEO_089_CONFLICTING_SIGNED_SUCCESSION_PROPOSALS_HOLD');
  let committed;
  try{committed=checkpointSignerSuccessionProposalEntryHash089(
   entry.sequence,entry.previousHash,entry.proposal,entry.newRoster,
   entry.attestations,entry.reviewers);}
  catch{return fail('NEO_089_INVALID_ENTRY_COMMITMENT');}
  if(committed!==entry.hash)return fail('NEO_089_TAMPERED_REGISTER_ENTRY');
  head=entry.hash;
  ids.add(entry.proposal.transitionId);
  scopes.set(scope,c.proposedSignerDigest);
  verified.push(Object.freeze({sequence:entry.sequence,
   transitionId:entry.proposal.transitionId,head,
   proposedSignerDigest:c.proposedSignerDigest}));
 }
 const pinned=externalFloor.count===0?genesis.head:
  verified[externalFloor.count-1].head;
 if(pinned!==externalFloor.head)
  return fail('NEO_089_EXTERNAL_REGISTER_FORK');
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_SIGNER_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD',
  reason:'SIGNED_HISTORY_ONLY_NO_SIGNER_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:entries.length,head}),
   verified:Object.freeze(verified)})});
}

export function verifyCheckpointSignerSuccessionProposalRegister089(entries,context,externalFloor){
 return withHistoricalScanBudget(()=>verifyCheckpointSignerSuccessionProposalRegister089Internal(entries,context,externalFloor));
}
