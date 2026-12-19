import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyCheckpointWitnessSuccession144}
 from './cas-receipt-signer-succession-checkpoint-witness-transition-144.mjs';
import {checkpointWitnessSuccessionWitnessDigest142}
 from './cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';

/** NEO-145: forensic signed checkpoint witness succession proposal history.
 * An authenticated proposal is evidence, never authority to activate a key.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const fields=['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'];
const attFields=['role','signerId','signature'];
const reviewFields=['reviewerId','role','publicKeyPem','status'];
const proposalFields=['schema','namespace','transitionId','checkpointPosition',
 'registerPosition','previousWitnessDigest','proposedWitnessDigest','action'];
export const INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_145=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_145;
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
export function checkpointWitnessSuccessionProposalEntryHash145(sequence,previousHash,
 proposal,newRoster,attestations,reviewers){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||
    !hex(previousHash)||!exact(proposal,proposalFields)||
    proposal.schema!=='NEO-144-CHECKPOINT-WITNESS-SUCCESSION-v1'||
    proposal.action!=='PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'||
    !ident(proposal.namespace)||!ident(proposal.transitionId)||
    !Array.isArray(attestations)||
    !Array.isArray(reviewers))
  throw new TypeError('INVALID_NEO_145_ENTRY');
 let rosterDigest;
 try{rosterDigest=checkpointWitnessSuccessionWitnessDigest142(
  proposal.namespace,newRoster);}
 catch{throw new TypeError('INVALID_NEO_145_ROSTER');}
 const signatures=attestations.map(a=>{
  if(!exact(a,attFields)||typeof a.role!=='string'||
     typeof a.signerId!=='string'||typeof a.signature!=='string')
   throw new TypeError('INVALID_NEO_145_ATTESTATION');
  return [a.role,a.signerId,a.signature];
 });
 signatures.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:
  a[1]<b[1]?-1:a[1]>b[1]?1:a[2]<b[2]?-1:a[2]>b[2]?1:0);
 const pinned=reviewers.map(r=>{
  if(!exact(r,reviewFields)||typeof r.reviewerId!=='string'||
     typeof r.role!=='string'||typeof r.status!=='string')
   throw new TypeError('INVALID_NEO_145_REVIEWER');
  const fp=fingerprint(r.publicKeyPem);
  if(!fp)throw new TypeError('INVALID_NEO_145_REVIEWER_KEY');
  return [r.role,r.reviewerId,r.status,fp];
 });
 pinned.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(['PALACO-NEO-145-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',
  sequence,previousHash,proposal,rosterDigest,signatures,pinned]);
}
/** `context` and `externalFloor` MUST derive from separate authenticated,
 * monotonically maintained custody. This function performs no state changes.
 */
function verifyCheckpointWitnessSuccessionProposalRegister145Internal(
 entries,context,externalFloor){
 if(!Array.isArray(entries)||entries.length>64||
    !exact(context,['register','upstream','registerFloor','checkpoints',
     'witnessSnapshots','externalWitnessPin','checkpointFloor','trustedReviewers'])||
    !pos(externalFloor))
  return fail('INVALID_NEO_145_INPUT');
 if(entries.length>0&&(!Array.isArray(context.trustedReviewers)||
    context.trustedReviewers.length!==2))
  return fail('NEO_145_UNAUTHENTICATED_REVIEWER_TRUST');
 if(entries.length<externalFloor.count)
  return fail('NEO_145_REGISTER_ROLLBACK');
 let head=genesis.head;
 const ids=new Set(),scopes=new Map(),verified=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i];
  if(!exact(entry,fields)||entry.sequence!==i+1||
     !hex(entry.previousHash)||entry.previousHash!==head||!hex(entry.hash))
   return fail('NEO_145_BROKEN_REGISTER_CHAIN');
  if(!plain(entry.proposal)||!ident(entry.proposal.transitionId))
   return fail('NEO_145_INVALID_TRANSITION_ID');
  if(ids.has(entry.proposal.transitionId))
   return fail('NEO_145_REPLAYED_TRANSITION_ID');
  const check=verifyCheckpointWitnessSuccession144(
   context.register,context.upstream,context.registerFloor,
   context.checkpoints,context.witnessSnapshots,
   context.externalWitnessPin,context.checkpointFloor,
   entry.proposal,entry.newRoster,entry.attestations,entry.reviewers,
   context.trustedReviewers);
  if(!check.ok)return fail('NEO_144_'+check.reason);
  const c=check.candidate;
  const scope=sha(['PALACO-NEO-145-SOURCE-CHECKPOINT-v1',entry.proposal.namespace,
   c.checkpointPosition.count,c.checkpointPosition.head,
   c.registerPosition.count,c.registerPosition.head,c.previousWitnessDigest]);
  if(scopes.has(scope))
   return fail(scopes.get(scope)===c.proposedWitnessDigest?
    'NEO_145_DUPLICATE_SIGNED_WITNESS_PROPOSAL':
    'NEO_145_CONFLICTING_SIGNED_WITNESS_PROPOSALS_HOLD');
  let committed;
  try{committed=checkpointWitnessSuccessionProposalEntryHash145(
   entry.sequence,entry.previousHash,entry.proposal,entry.newRoster,
   entry.attestations,entry.reviewers);}
  catch{return fail('NEO_145_INVALID_ENTRY_COMMITMENT');}
  if(committed!==entry.hash)return fail('NEO_145_TAMPERED_REGISTER_ENTRY');
  head=entry.hash;
  ids.add(entry.proposal.transitionId);
  scopes.set(scope,c.proposedWitnessDigest);
  verified.push(Object.freeze({sequence:entry.sequence,
   transitionId:entry.proposal.transitionId,head,
   proposedWitnessDigest:c.proposedWitnessDigest}));
 }
 const pinned=externalFloor.count===0?genesis.head:
  verified[externalFloor.count-1].head;
 if(pinned!==externalFloor.head)
  return fail('NEO_145_EXTERNAL_REGISTER_FORK');
 return Object.freeze({ok:true,
  phase:'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD',
  reason:'SIGNED_HISTORY_ONLY_NO_WITNESS_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:entries.length,head}),
   verified:Object.freeze(verified)})});
}

export function verifyCheckpointWitnessSuccessionProposalRegister145(entries,context,externalFloor){
 return withHistoricalScanBudget(()=>verifyCheckpointWitnessSuccessionProposalRegister145Internal(entries,context,externalFloor));
}
