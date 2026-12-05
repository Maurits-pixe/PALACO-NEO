import {createHash,createPublicKey,verify as verifySignature} from 'node:crypto';
import {verifyCheckpointSignerSuccessionRegister}
 from './cas-receipt-conflict-checkpoint-signer-succession-register.mjs';

/** NEO-082 — independently signed read-only checkpoints of the NEO-081
 * succession proposal history. These checkpoints do NOT activate any roster.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,fields)=>plain(x)&&Object.keys(x).sort().join(',')===
 fields.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const genesis=Object.freeze({count:0,head:'0'.repeat(64)});
export const INITIAL_SIGNER_SUCCESSION_CHECKPOINT_POSITION=genesis;
const bodyFields=['schema','namespace','checkpointId','sequence','previousHash',
 'registerPosition','registerHistoryDigest','action'];
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
const endorsementFields=['custodianId','signature'];
const entryFields=['body','attestations','hash'];
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
function validBody(b){
 return exact(b,bodyFields)&&b.schema==='NEO-082-SIGNER-SUCCESSION-CHECKPOINT-v1'&&
 ident(b.namespace)&&ident(b.checkpointId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&hex(b.previousHash)&&
 pos(b.registerPosition)&&b.registerPosition.count>=1&&
 hex(b.registerHistoryDigest)&&b.action==='ATTEST_PROPOSAL_HISTORY_HOLD';
}
export function successionRegisterPrefixDigest(prefix){
 if(!Array.isArray(prefix)||prefix.length<1||prefix.length>64||
    prefix.some(e=>!exact(e,['sequence','transitionId','head','proposedSignerDigest'])||
     !Number.isSafeInteger(e.sequence)||!ident(e.transitionId)||
     !hex(e.head)||!hex(e.proposedSignerDigest)))
  throw new TypeError('INVALID_NEO_082_PREFIX');
 return sha(['PALACO-NEO-082-SUCCESSION-HISTORY-PREFIX-v1',
  prefix.map(e=>[e.sequence,e.transitionId,e.head,e.proposedSignerDigest])]);
}
export function successionCheckpointPayload082(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_082_SIGNING_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-082-SUCCESSION-CHECKPOINT-v1',
  body.namespace,body.checkpointId,body.sequence,body.previousHash,
  body.registerPosition.count,body.registerPosition.head,
  body.registerHistoryDigest,body.action,custodianId]),'utf8');
}
export function successionCheckpointHash082(body,attestations){
 successionCheckpointPayload082(body,'checkpoint-hash');
 if(!Array.isArray(attestations)||attestations.length<2||attestations.length>16||
    attestations.some(a=>!exact(a,endorsementFields)||!ident(a.custodianId)||
      !sig(a.signature))||
    new Set(attestations.map(a=>a.custodianId)).size!==attestations.length)
  throw new TypeError('INVALID_NEO_082_ATTESTATIONS');
 return sha(['PALACO-NEO-082-SIGNED-CHECKPOINT-ENTRY-v1',
  successionCheckpointPayload082(body,'checkpoint-hash').toString('base64'),
  [...attestations].sort((a,b)=>a.custodianId<b.custodianId?-1:1)
    .map(a=>[a.custodianId,a.signature])]);
}
export function successionCheckpointWitnessDigest082(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_082_WITNESS_ROSTER');
 const names=new Set(),fingerprints=new Set(),rows=[];
 for(const t of roster){
  if(!exact(t,rosterFields)||t.namespace!==namespace||
     !ident(t.custodianId)||t.status!=='ACTIVE'||names.has(t.custodianId))
   throw new TypeError('INVALID_NEO_082_WITNESS_ROSTER');
  const k=key(t.publicKeyPem);
  if(!k)throw new TypeError('INVALID_NEO_082_WITNESS_KEY');
  const fp=fingerprint(k);
  if(fingerprints.has(fp))throw new TypeError('SHARED_NEO_082_WITNESS_KEY');
  names.add(t.custodianId);fingerprints.add(fp);rows.push([t.custodianId,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(['PALACO-NEO-082-INDEPENDENT-WITNESS-ROOT-v1',namespace,rows]);
}
/** `context`, `registerFloor`, `witnessPin` and `checkpointFloor` MUST
 * originate from independently authenticated sources, never these entries.
 */
export function verifySuccessionRegisterCheckpoints082(register,context,registerFloor,
 checkpoints,witnessRoster,witnessPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length>64||
    !Array.isArray(witnessRoster)||!pos(checkpointFloor)||
    !exact(witnessPin,['namespace','witnessDigest'])||
    !ident(witnessPin.namespace)||!hex(witnessPin.witnessDigest)||
    checkpoints.length<checkpointFloor.count)
  return fail('INVALID_NEO_082_INPUT_OR_ROLLBACK');
 const prior=verifyCheckpointSignerSuccessionRegister(register,context,registerFloor);
 if(!prior.ok)return fail('NEO_081_'+prior.reason);
 const position=prior.candidate.position;
 if(position.count===0)return fail('NEO_082_EMPTY_REGISTER');
 if(witnessPin.namespace!==context.upstream.historyTrust.namespace)
  return fail('NEO_082_NAMESPACE_MISMATCH');
 let rosterDigest;
 try{rosterDigest=successionCheckpointWitnessDigest082(witnessPin.namespace,witnessRoster);}
 catch{return fail('NEO_082_INVALID_WITNESS_ROSTER');}
 if(rosterDigest!==witnessPin.witnessDigest)
  return fail('NEO_082_EXTERNAL_WITNESS_PIN_MISMATCH');
 const witnesses=new Map(),witnessFingerprints=new Set();
 for(const t of witnessRoster){
  const k=key(t.publicKeyPem);
  witnesses.set(t.custodianId,k);witnessFingerprints.add(fingerprint(k));
 }
 // Never use a key controlled by a signer, reviewer, forensic custodian,
 // proposed successor or prior checkpoint witness in this proof chain.
 const excluded=[];
 const upstream=context.upstream;
 for(const t of context.signerSnapshots.flat())excluded.push(t.publicKeyPem);
 for(const t of upstream.historyTrust.reviewerTrust)excluded.push(t.publicKeyPem);
 for(const history of upstream.history)
  for(const t of [...history.oldRoster,...history.newRoster])excluded.push(t.publicKeyPem);
 for(const row of context.ledger){
  for(const t of [...row.custodianTrust,...row.first.newRoster,...row.second.newRoster])
   excluded.push(t.publicKeyPem);
 }
 for(const row of register){
  for(const t of [...row.newRoster,...row.reviewers])excluded.push(t.publicKeyPem);
 }
 for(const pem of excluded){
  const k=key(pem);
  if(!k)return fail('NEO_082_INVALID_UPSTREAM_KEY');
  if(witnessFingerprints.has(fingerprint(k)))
   return fail('NEO_082_NONINDEPENDENT_WITNESS_KEY');
 }
 let previousHash=genesis.head,lastCount=0;
 const ids=new Set(),verified=[];
 for(let i=0;i<checkpoints.length;i++){
  const entry=checkpoints[i];
  if(!exact(entry,entryFields)||!validBody(entry.body)||!hex(entry.hash)||
     !Array.isArray(entry.attestations))
   return fail('NEO_082_INVALID_CHECKPOINT');
  const b=entry.body;
  if(b.sequence!==i+1||b.previousHash!==previousHash)
   return fail('NEO_082_BROKEN_CHECKPOINT_CHAIN');
  if(ids.has(b.checkpointId))return fail('NEO_082_REPLAYED_CHECKPOINT_ID');
  if(b.namespace!==witnessPin.namespace)return fail('NEO_082_NAMESPACE_MISMATCH');
  if(b.registerPosition.count<=lastCount||b.registerPosition.count>position.count)
   return fail('NEO_082_NONMONOTONIC_REGISTER_POSITION');
  const at=prior.candidate.verified[b.registerPosition.count-1];
  if(b.registerPosition.head!==at.head||
     b.registerHistoryDigest!==successionRegisterPrefixDigest(
      prior.candidate.verified.slice(0,b.registerPosition.count)))
   return fail('NEO_082_REGISTER_COMMITMENT_MISMATCH');
  if(entry.attestations.length!==witnesses.size)
   return fail('NEO_082_WITNESS_QUORUM_MISSING');
  const signed=new Set();
  for(const a of entry.attestations){
   if(!exact(a,endorsementFields)||!ident(a.custodianId)||!sig(a.signature)||
      signed.has(a.custodianId)||!witnesses.has(a.custodianId))
    return fail('NEO_082_DUPLICATE_OR_UNKNOWN_WITNESS');
   if(!verifySignature(null,successionCheckpointPayload082(b,a.custodianId),
      witnesses.get(a.custodianId),Buffer.from(a.signature,'base64')))
    return fail('NEO_082_FORGED_WITNESS_SIGNATURE');
   signed.add(a.custodianId);
  }
  if(successionCheckpointHash082(b,entry.attestations)!==entry.hash)
   return fail('NEO_082_CHECKPOINT_HASH_MISMATCH');
  previousHash=entry.hash;lastCount=b.registerPosition.count;
  ids.add(b.checkpointId);verified.push(Object.freeze({
   checkpointId:b.checkpointId,sequence:b.sequence,head:entry.hash,
   registerPosition:b.registerPosition}));
 }
 const pinned=checkpointFloor.count===0?genesis.head:
   verified[checkpointFloor.count-1].head;
 if(pinned!==checkpointFloor.head)return fail('NEO_082_EXTERNAL_CHECKPOINT_FORK');
 if(checkpoints.length===0||lastCount!==position.count)
  return fail('NEO_082_UNATTESTED_REGISTER_SUFFIX');
 return Object.freeze({ok:true,
  phase:'INDEPENDENT_SIGNER_SUCCESSION_CHECKPOINTS_VERIFIED_HOLD',
  reason:'SIGNED_PROPOSAL_HISTORY_NO_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:checkpoints.length,head:previousHash}),
   registerPosition:position,checkpoints:Object.freeze(verified)})});
}
