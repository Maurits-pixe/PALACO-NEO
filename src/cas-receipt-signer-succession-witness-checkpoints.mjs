import {createHash,createPublicKey,verify as verifySignature} from 'node:crypto';
import {verifyWitnessSuccessionRegister085}
 from './cas-receipt-signer-succession-witness-register.mjs';

/** NEO-086: independent signed read-only NEO-085 proposal register checkpoints.
 * Never grant permission to activate a witness or modify trust pins.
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
export const INITIAL_WITNESS_SUCCESSION_CHECKPOINT_POSITION=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_WITNESS_SUCCESSION_CHECKPOINT_POSITION;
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
 return exact(b,bodyFields)&&b.schema==='NEO-086-WITNESS-SUCCESSION-CHECKPOINT-v1'&&
 ident(b.namespace)&&ident(b.checkpointId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&hex(b.previousHash)&&
 pos(b.registerPosition)&&b.registerPosition.count>=1&&
 hex(b.registerHistoryDigest)&&b.action==='ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD';
}
export function witnessSuccessionPrefixDigest086(prefix){
 if(!Array.isArray(prefix)||prefix.length<1||prefix.length>64||
    prefix.some(e=>!exact(e,['sequence','transitionId','head','proposedWitnessDigest'])||
     !Number.isSafeInteger(e.sequence)||!ident(e.transitionId)||
     !hex(e.head)||!hex(e.proposedWitnessDigest)))
  throw new TypeError('INVALID_NEO_086_PREFIX');
 return sha(['PALACO-NEO-086-WITNESS-SUCCESSION-PREFIX-v1',
  prefix.map(e=>[e.sequence,e.transitionId,e.head,e.proposedWitnessDigest])]);
}
export function witnessSuccessionCheckpointPayload086(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_086_SIGNING_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-086-WITNESS-SUCCESSION-CHECKPOINT-v1',
  body.namespace,body.checkpointId,body.sequence,body.previousHash,
  body.registerPosition.count,body.registerPosition.head,
  body.registerHistoryDigest,body.action,custodianId]),'utf8');
}
export function witnessSuccessionCheckpointHash086(body,attestations){
 witnessSuccessionCheckpointPayload086(body,'checkpoint-hash');
 if(!Array.isArray(attestations)||attestations.length<2||attestations.length>16||
    attestations.some(a=>!exact(a,endorsementFields)||!ident(a.custodianId)||
     !sig(a.signature))||
    new Set(attestations.map(a=>a.custodianId)).size!==attestations.length)
  throw new TypeError('INVALID_NEO_086_ATTESTATIONS');
 return sha(['PALACO-NEO-086-SIGNED-WITNESS-CHECKPOINT-v1',
  witnessSuccessionCheckpointPayload086(body,'checkpoint-hash').toString('base64'),
  [...attestations].sort((a,b)=>a.custodianId<b.custodianId?-1:1)
    .map(a=>[a.custodianId,a.signature])]);
}
export function witnessSuccessionCheckpointSignerDigest086(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_086_SIGNER_ROSTER');
 const names=new Set(),fingerprints=new Set(),rows=[];
 for(const t of roster){
  if(!exact(t,rosterFields)||t.namespace!==namespace||
     !ident(t.custodianId)||t.status!=='ACTIVE'||names.has(t.custodianId))
   throw new TypeError('INVALID_NEO_086_SIGNER_ROSTER');
  const k=key(t.publicKeyPem);
  if(!k)throw new TypeError('INVALID_NEO_086_SIGNER_KEY');
  const fp=fingerprint(k);
  if(fingerprints.has(fp))throw new TypeError('SHARED_NEO_086_SIGNER_KEY');
  names.add(t.custodianId);fingerprints.add(fp);rows.push([t.custodianId,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(['PALACO-NEO-086-INDEPENDENT-SIGNER-ROOT-v1',namespace,rows]);
}
/** `context`, `registerFloor`, `signerPin` and `checkpointFloor` MUST
 * originate from independently authenticated sources, not input checkpoints.
 */
export function verifyWitnessSuccessionRegisterCheckpoints086(register,context,
 registerFloor,checkpoints,signerRoster,signerPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length>64||
    !Array.isArray(signerRoster)||!pos(checkpointFloor)||
    !exact(signerPin,['namespace','signerDigest'])||
    !ident(signerPin.namespace)||!hex(signerPin.signerDigest)||
    checkpoints.length<checkpointFloor.count)
  return fail('INVALID_NEO_086_INPUT_OR_ROLLBACK');
 const prior=verifyWitnessSuccessionRegister085(register,context,registerFloor);
 if(!prior.ok)return fail('NEO_085_'+prior.reason);
 const position=prior.candidate.position;
 if(position.count===0)return fail('NEO_086_EMPTY_REGISTER');
 if(signerPin.namespace!==context.externalWitnessPin.namespace)
  return fail('NEO_086_NAMESPACE_MISMATCH');
 let rosterDigest;
 try{rosterDigest=witnessSuccessionCheckpointSignerDigest086(
  signerPin.namespace,signerRoster);}
 catch{return fail('NEO_086_INVALID_SIGNER_ROSTER');}
 if(rosterDigest!==signerPin.signerDigest)
  return fail('NEO_086_EXTERNAL_SIGNER_PIN_MISMATCH');
 const signers=new Map(),signerFps=new Set();
 for(const t of signerRoster){
  const k=key(t.publicKeyPem);
  signers.set(t.custodianId,k);signerFps.add(fingerprint(k));
 }
 // Prohibit reuse of all prior witness, new-proposal and reviewer keys.
 // Independently issued checkpoint signatures cannot be self-certified.
 const excluded=[];
 for(const snapshot of context.witnessSnapshots)
  for(const t of snapshot)excluded.push(t.publicKeyPem);
 for(const t of context.upstream.upstream.historyTrust.reviewerTrust)
  excluded.push(t.publicKeyPem);
 for(const row of register){
  for(const t of [...row.newRoster,...row.reviewers])
   excluded.push(t.publicKeyPem);
 }
 for(const t of context.upstream.signerSnapshots.flat())
  excluded.push(t.publicKeyPem);
 for(const row of context.upstream.register)
  for(const t of [...row.newRoster,...row.reviewers])
   excluded.push(t.publicKeyPem);
 for(const pem of excluded){
  const k=key(pem);
  if(!k)return fail('NEO_086_INVALID_UPSTREAM_KEY');
  if(signerFps.has(fingerprint(k)))
   return fail('NEO_086_NONINDEPENDENT_SIGNER_KEY');
 }
 let previousHash=genesis.head,lastCount=0;
 const ids=new Set(),verified=[];
 for(let i=0;i<checkpoints.length;i++){
  const entry=checkpoints[i];
  if(!exact(entry,entryFields)||!validBody(entry.body)||!hex(entry.hash)||
     !Array.isArray(entry.attestations))
   return fail('NEO_086_INVALID_CHECKPOINT');
  const b=entry.body;
  if(b.sequence!==i+1||b.previousHash!==previousHash)
   return fail('NEO_086_BROKEN_CHECKPOINT_CHAIN');
  if(ids.has(b.checkpointId))return fail('NEO_086_REPLAYED_CHECKPOINT_ID');
  if(b.namespace!==signerPin.namespace)return fail('NEO_086_NAMESPACE_MISMATCH');
  if(b.registerPosition.count<=lastCount||b.registerPosition.count>position.count)
   return fail('NEO_086_NONMONOTONIC_REGISTER_POSITION');
  const at=prior.candidate.verified[b.registerPosition.count-1];
  if(b.registerPosition.head!==at.head||
     b.registerHistoryDigest!==witnessSuccessionPrefixDigest086(
      prior.candidate.verified.slice(0,b.registerPosition.count)))
   return fail('NEO_086_REGISTER_COMMITMENT_MISMATCH');
  if(entry.attestations.length!==signers.size)
   return fail('NEO_086_SIGNER_QUORUM_MISSING');
  const signed=new Set();
  for(const a of entry.attestations){
   if(!exact(a,endorsementFields)||!ident(a.custodianId)||!sig(a.signature)||
      signed.has(a.custodianId)||!signers.has(a.custodianId))
    return fail('NEO_086_DUPLICATE_OR_UNKNOWN_SIGNER');
   if(!verifySignature(null,witnessSuccessionCheckpointPayload086(b,a.custodianId),
      signers.get(a.custodianId),Buffer.from(a.signature,'base64')))
    return fail('NEO_086_FORGED_SIGNER_SIGNATURE');
   signed.add(a.custodianId);
  }
  if(witnessSuccessionCheckpointHash086(b,entry.attestations)!==entry.hash)
   return fail('NEO_086_CHECKPOINT_HASH_MISMATCH');
  previousHash=entry.hash;lastCount=b.registerPosition.count;
  ids.add(b.checkpointId);verified.push(Object.freeze({
   checkpointId:b.checkpointId,sequence:b.sequence,head:entry.hash,
   registerPosition:b.registerPosition}));
 }
 const pinned=checkpointFloor.count===0?genesis.head:
   verified[checkpointFloor.count-1].head;
 if(pinned!==checkpointFloor.head)return fail('NEO_086_EXTERNAL_CHECKPOINT_FORK');
 if(checkpoints.length===0||lastCount!==position.count)
  return fail('NEO_086_UNATTESTED_REGISTER_SUFFIX');
 return Object.freeze({ok:true,
  phase:'INDEPENDENT_WITNESS_SUCCESSION_CHECKPOINTS_VERIFIED_HOLD',
  reason:'SIGNED_PROPOSAL_HISTORY_NO_WITNESS_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:checkpoints.length,head:previousHash}),
   registerPosition:position,checkpoints:Object.freeze(verified)})});
}
