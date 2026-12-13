import {withHistoricalHelperPreflight235} from './historical-witness-key-separation.mjs';
import {serializeHistoricalTuple233,snapshotEvidence230,withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {scanHistoricalWitnessKeys} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyCheckpointWitnessSuccessionProposalRegister209}
 from './cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';

/** NEO-210: independent signed read-only checkpoints of NEO-205 proposals. */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const sha=x=>createHash('sha256').update(serializeHistoricalTuple233(x)).digest('hex');
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
export const INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_210=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_210;
const bodyFields=['schema','namespace','checkpointId','sequence','previousHash',
 'registerPosition','registerHistoryDigest','action'];
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
const endorsementFields=['custodianId','signature'];
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
function validBody(b){
 return exact(b,bodyFields)&&b.schema==='NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1'&&
 ident(b.namespace)&&ident(b.checkpointId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&hex(b.previousHash)&&
 pos(b.registerPosition)&&b.registerPosition.count>=1&&
 hex(b.registerHistoryDigest)&&b.action==='ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD';
}
function checkpointWitnessSuccessionPrefixDigest210Internal235(prefix){
 if(!Array.isArray(prefix)||prefix.length<1||prefix.length>64||
    prefix.some(e=>!exact(e,['sequence','transitionId','head','proposedWitnessDigest'])||
     !Number.isSafeInteger(e.sequence)||!ident(e.transitionId)||
     !hex(e.head)||!hex(e.proposedWitnessDigest)))
  throw new TypeError('INVALID_NEO_210_PREFIX');
 return sha(['PALACO-NEO-210-WITNESS-SUCCESSION-PREFIX-v1',
  prefix.map(e=>[e.sequence,e.transitionId,e.head,e.proposedWitnessDigest])]);
}
function checkpointWitnessSuccessionPayload210Internal235(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_210_SIGNING_PAYLOAD');
 return Buffer.from(serializeHistoricalTuple233(['PALACO-NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',
  body.namespace,body.checkpointId,body.sequence,body.previousHash,
  body.registerPosition.count,body.registerPosition.head,
  body.registerHistoryDigest,body.action,custodianId]),'utf8');
}
function checkpointWitnessSuccessionHash210Internal235(body,attestations){
 checkpointWitnessSuccessionPayload210Internal235(body,'checkpoint-hash');
 if(!Array.isArray(attestations)||attestations.length<2||attestations.length>16||
    attestations.some(a=>!exact(a,endorsementFields)||!ident(a.custodianId)||
     !sig(a.signature))||
    new Set(attestations.map(a=>a.custodianId)).size!==attestations.length)
  throw new TypeError('INVALID_NEO_210_ATTESTATIONS');
 return sha(['PALACO-NEO-210-SIGNED-CHECKPOINT-v1',
  checkpointWitnessSuccessionPayload210Internal235(body,'checkpoint-hash').toString('base64'),
  [...attestations].sort((a,b)=>a.custodianId<b.custodianId?-1:1)
   .map(a=>[a.custodianId,a.signature])]);
}
function checkpointWitnessSuccessionWitnessDigest210Internal235(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_210_WITNESS_ROSTER');
 const names=new Set(),fingerprints=new Set(),rows=[];
 for(const t of roster){
  if(!exact(t,rosterFields)||t.namespace!==namespace||!ident(t.custodianId)||
     t.status!=='ACTIVE'||names.has(t.custodianId))
   throw new TypeError('INVALID_NEO_210_WITNESS_ROSTER');
  const k=key(t.publicKeyPem);
  if(!k)throw new TypeError('INVALID_NEO_210_WITNESS_KEY');
  const fp=fingerprint(k);
  if(fingerprints.has(fp))throw new TypeError('SHARED_NEO_210_WITNESS_KEY');
  names.add(t.custodianId);fingerprints.add(fp);rows.push([t.custodianId,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(['PALACO-NEO-210-INDEPENDENT-WITNESS-ROOT-v1',namespace,rows]);
}
/** NEO-212: independently testable signed-envelope check, shared with the
 * full verifier. Successful envelope verification is not register acceptance. */
function verifyEnvelope(entry,witnesses){
 const b=entry.body;
 if(entry.attestations.length!==witnesses.size)
  return fail('NEO_210_WITNESS_QUORUM_MISSING');
 const seen=new Set();
 for(const a of entry.attestations){
  if(!exact(a,endorsementFields)||!ident(a.custodianId)||
   !sig(a.signature)||seen.has(a.custodianId)||!witnesses.has(a.custodianId))
  return fail('NEO_210_DUPLICATE_OR_UNKNOWN_WITNESS');
  if(!verifySignature(null,checkpointWitnessSuccessionPayload210Internal235(b,a.custodianId),
   witnesses.get(a.custodianId),Buffer.from(a.signature,'base64')))
  return fail('NEO_210_FORGED_WITNESS_SIGNATURE');
  seen.add(a.custodianId);
 }
 if(checkpointWitnessSuccessionHash210Internal235(b,entry.attestations)!==entry.hash)
  return fail('NEO_210_CHECKPOINT_HASH_MISMATCH');
 return Object.freeze({ok:true,phase:'SIGNED_ENVELOPE_ONLY_HOLD',
  reason:'SIGNATURES_AND_HASH_VERIFIED_NO_AUTHORITY',authorized:false,candidate:null});
}
function verifyCheckpointWitnessEnvelope210Internal(entry,roster,pin){
 if(!exact(entry,['body','attestations','hash'])||!validBody(entry.body)||
    !hex(entry.hash)||!Array.isArray(entry.attestations)||
    !exact(pin,['namespace','witnessDigest'])||!hex(pin.witnessDigest)||
    entry.body.namespace!==pin.namespace)
  return fail('NEO_210_INVALID_CHECKPOINT');
 let digest;
 try{digest=checkpointWitnessSuccessionWitnessDigest210Internal235(pin.namespace,roster);}
 catch{return fail('NEO_210_INVALID_WITNESS_ROSTER');}
 if(digest!==pin.witnessDigest)return fail('NEO_210_EXTERNAL_WITNESS_PIN_MISMATCH');
 const witnesses=new Map(roster.map(t=>[t.custodianId,key(t.publicKeyPem)]));
 return verifyEnvelope(entry,witnesses);
}

export function verifyHistoricalWitnessKeySeparation210(witnessRoster,context,register){
 return scanHistoricalWitnessKeys(210,witnessRoster,context,register);
}

/** External trusted witness pin, register/checkpoint floors MUST come from
 * separate authenticated monotonic custody. Never activates signing keys.
 */
function verifyCheckpointWitnessSuccessionCheckpoints210Internal(
 register,context,registerFloor,checkpoints,witnessRoster,witnessPin,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length>64||
    !Array.isArray(witnessRoster)||!pos(checkpointFloor)||
    !exact(witnessPin,['namespace','witnessDigest'])||
    !ident(witnessPin.namespace)||!hex(witnessPin.witnessDigest)||
    checkpoints.length<checkpointFloor.count)
  return fail('INVALID_NEO_210_INPUT_OR_ROLLBACK');
 const prior=verifyCheckpointWitnessSuccessionProposalRegister209(
  register,context,registerFloor);
 if(!prior.ok)return fail('NEO_209_'+prior.reason);
 const position=prior.candidate.position;
 if(position.count===0)return fail('NEO_210_EMPTY_REGISTER');
 if(witnessPin.namespace!==context.externalWitnessPin.namespace)
  return fail('NEO_210_NAMESPACE_MISMATCH');
 let rosterDigest;
 try{rosterDigest=checkpointWitnessSuccessionWitnessDigest210Internal235(
  witnessPin.namespace,witnessRoster);}
 catch{return fail('NEO_210_INVALID_WITNESS_ROSTER');}
 if(rosterDigest!==witnessPin.witnessDigest)
  return fail('NEO_210_EXTERNAL_WITNESS_PIN_MISMATCH');
 const witnesses=new Map();
 for(const t of witnessRoster){
  const k=key(t.publicKeyPem);
  witnesses.set(t.custodianId,k);
 }
 const separation=verifyHistoricalWitnessKeySeparation210(witnessRoster,context,register);
 if(!separation.ok)return separation;
 let previousHash=genesis.head,lastCount=0;
 const ids=new Set(),verified=[];
 for(let i=0;i<checkpoints.length;i++){
  const entry=checkpoints[i];
  if(!exact(entry,['body','attestations','hash'])||
     !validBody(entry.body)||!hex(entry.hash)||
     !Array.isArray(entry.attestations))
   return fail('NEO_210_INVALID_CHECKPOINT');
  const b=entry.body;
  if(b.sequence!==i+1||b.previousHash!==previousHash)
   return fail('NEO_210_BROKEN_CHECKPOINT_CHAIN');
  if(ids.has(b.checkpointId))return fail('NEO_210_REPLAYED_CHECKPOINT_ID');
  if(b.namespace!==witnessPin.namespace)return fail('NEO_210_NAMESPACE_MISMATCH');
  if(b.registerPosition.count<=lastCount||b.registerPosition.count>position.count)
   return fail('NEO_210_NONMONOTONIC_REGISTER_POSITION');
  const at=prior.candidate.verified[b.registerPosition.count-1];
  if(b.registerPosition.head!==at.head||
     b.registerHistoryDigest!==checkpointWitnessSuccessionPrefixDigest210Internal235(
      prior.candidate.verified.slice(0,b.registerPosition.count)))
   return fail('NEO_210_REGISTER_COMMITMENT_MISMATCH');
  const envelope=verifyEnvelope(entry,witnesses);
  if(!envelope.ok)return envelope;
  previousHash=entry.hash;lastCount=b.registerPosition.count;
  ids.add(b.checkpointId);
  verified.push(Object.freeze({checkpointId:b.checkpointId,
   sequence:b.sequence,head:entry.hash,registerPosition:b.registerPosition}));
 }
 const pinned=checkpointFloor.count===0?genesis.head:
  verified[checkpointFloor.count-1].head;
 if(pinned!==checkpointFloor.head)return fail('NEO_210_EXTERNAL_CHECKPOINT_FORK');
 if(checkpoints.length===0||lastCount!==position.count)
  return fail('NEO_210_UNATTESTED_REGISTER_SUFFIX');
 return Object.freeze({ok:true,
  phase:'INDEPENDENT_CHECKPOINT_WITNESS_SUCCESSION_CHECKPOINTS_VERIFIED_HOLD',
  reason:'SIGNED_HISTORY_ONLY_NO_WITNESS_ACTIVATION',authorized:false,
  candidate:Object.freeze({position:Object.freeze({count:checkpoints.length,head:previousHash}),
   registerPosition:position,checkpoints:Object.freeze(verified)})});
}

export function verifyCheckpointWitnessSuccessionCheckpoints210(register,context,registerFloor,checkpoints,witnessRoster,witnessPin,checkpointFloor){
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230([register,context,registerFloor,checkpoints,witnessRoster,witnessPin,checkpointFloor]);
  if(!snapshot.ok)return snapshot;
  return verifyCheckpointWitnessSuccessionCheckpoints210Internal(...snapshot.values);
 });
}

export function verifyCheckpointWitnessEnvelope210(entry,roster,pin){
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230([entry,roster,pin]);
  if(!snapshot.ok)return snapshot;
  return verifyCheckpointWitnessEnvelope210Internal(...snapshot.values);
 });
}

export function checkpointWitnessSuccessionPrefixDigest210(prefix){
 return withHistoricalHelperPreflight235([prefix],checkpointWitnessSuccessionPrefixDigest210Internal235);
}

export function checkpointWitnessSuccessionPayload210(body,custodianId){
 return withHistoricalHelperPreflight235([body,custodianId],checkpointWitnessSuccessionPayload210Internal235);
}

export function checkpointWitnessSuccessionHash210(body,attestations){
 return withHistoricalHelperPreflight235([body,attestations],checkpointWitnessSuccessionHash210Internal235);
}

export function checkpointWitnessSuccessionWitnessDigest210(namespace,roster){
 return withHistoricalHelperPreflight235([namespace,roster],checkpointWitnessSuccessionWitnessDigest210Internal235);
}
