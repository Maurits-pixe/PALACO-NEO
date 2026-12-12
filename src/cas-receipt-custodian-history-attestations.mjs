import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as edVerify} from './historical-witness-key-separation.mjs';
import {scanHistoricalWitnessKeys} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyCustodianTransitionHistory} from './cas-receipt-custodian-transition-history.mjs';

/** NEO-072: independent signature checkpoints for a fully replayed NEO-071 history.
 * Verification only; signatures never authorize a roster or pin update.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&
 Buffer.from(x,'base64').toString('base64')===x;
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const genesis=Object.freeze({count:0,head:'0'.repeat(64)});
export const INITIAL_CUSTODIAN_HISTORY_ATTESTATION_POSITION=genesis;
function key(pem){
 try{
  if(typeof pem!=='string'||!pem.length||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const bodyFields=['schema','namespace','checkpointId','sequence','previousHash','historyPosition','rosterDigest'];
const attFields=['custodianId','signature'];
const signerFields=['namespace','custodianId','publicKeyPem','status'];
function validBody(b){
 return exact(b,bodyFields)&&b.schema==='NEO-072-HISTORY-ATTESTATION-v1'&&
 ident(b.namespace)&&ident(b.checkpointId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&hex(b.previousHash)&&pos(b.historyPosition)&&
 b.historyPosition.count>=1&&hex(b.rosterDigest);
}
export function custodianHistoryAttestationPayload(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_072_ATTESTATION');
 return Buffer.from(JSON.stringify(['PALACO-NEO-072-HISTORY-ATTESTATION-v1',
  body.namespace,body.checkpointId,body.sequence,body.previousHash,
  body.historyPosition.count,body.historyPosition.head,body.rosterDigest,
  custodianId]),'utf8');
}
export function custodianHistoryAttestationHash(body,attestations){
 custodianHistoryAttestationPayload(body,'entry-hash');
 if(!Array.isArray(attestations)||attestations.length<2||attestations.length>16||
    attestations.some(a=>!exact(a,attFields)||!ident(a.custodianId)||!sig(a.signature))||
    new Set(attestations.map(a=>a.custodianId)).size!==attestations.length)
  throw new TypeError('INVALID_NEO_072_ATTESTATIONS');
 return sha(['PALACO-NEO-072-ATTESTATION-CHECKPOINT-v1',
  custodianHistoryAttestationPayload(body,'entry-hash').toString('base64'),
  [...attestations].sort((a,b)=>a.custodianId<b.custodianId?-1:1)
   .map(a=>[a.custodianId,a.signature])]);
}
/** `signerTrust` is a separately authenticated fixed set of Ed25519 public keys.
 * `checkpointFloor` is independently monotonically maintained, not self-derived.
 */
function verifyCustodianHistoryAttestationsInternal(history,historyTrust,checkpoints,
 signerTrust,checkpointFloor){
 if(!Array.isArray(history)||!plain(historyTrust)||!Array.isArray(checkpoints)||
    checkpoints.length>64||!Array.isArray(signerTrust)||signerTrust.length<2||
    signerTrust.length>16||!pos(checkpointFloor))
  return fail('INVALID_NEO_072_INPUT');
 if(checkpoints.length<checkpointFloor.count)return fail('NEO_072_ROLLBACK');
 const historical=verifyCustodianTransitionHistory(history,historyTrust);
 if(!historical.ok)return fail('NEO_071_'+historical.reason);
 const keys=new Map(),fingerprints=new Set();
 for(const t of signerTrust){
  if(!exact(t,signerFields)||!ident(t.namespace)||!ident(t.custodianId)||
     t.namespace!==historyTrust.namespace||t.status!=='ACTIVE'||
     keys.has(t.custodianId))return fail('NEO_072_INVALID_SIGNER_ROSTER');
  const k=key(t.publicKeyPem);
  if(!k)return fail('NEO_072_INVALID_SIGNER_KEY');
  const fp=fingerprint(k);
  if(fingerprints.has(fp))return fail('NEO_072_SHARED_SIGNER_KEY');
  fingerprints.add(fp);keys.set(t.custodianId,k);
 }
 // Independent attesters cannot use a reviewer or transition custodian key.
 const separation=verifyHistoricalWitnessKeySeparation072(signerTrust,historyTrust,history);
 if(!separation.ok)return separation;
 let previousHash=genesis.head,lastCount=0,namespace=null;
 const ids=new Set(),verified=[];
 for(let i=0;i<checkpoints.length;i++){
  const c=checkpoints[i];
  if(!exact(c,['body','attestations','hash'])||!validBody(c.body)||
     !hex(c.hash)||!Array.isArray(c.attestations))
   return fail('NEO_072_INVALID_CHECKPOINT');
  const b=c.body;
  if(b.sequence!==i+1||b.previousHash!==previousHash)
   return fail('NEO_072_BROKEN_CHECKPOINT_CHAIN');
  if(ids.has(b.checkpointId))return fail('NEO_072_REPLAYED_CHECKPOINT');
  if(namespace!==null&&namespace!==b.namespace)return fail('NEO_072_NAMESPACE_CHANGED');
  if(b.namespace!==historyTrust.namespace)return fail('NEO_072_NAMESPACE_MISMATCH');
  if(b.historyPosition.count<=lastCount||b.historyPosition.count>historical.candidate.position.count)
   return fail('NEO_072_NONMONOTONIC_HISTORY_POSITION');
  const at=historical.candidate.verified[b.historyPosition.count-1];
  if(b.historyPosition.head!==at.head||b.rosterDigest!==at.proposedRosterDigest)
   return fail('NEO_072_HISTORY_COMMITMENT_MISMATCH');
  if(c.attestations.length!==keys.size)return fail('NEO_072_SIGNER_QUORUM_MISSING');
  const signed=new Set();
  for(const a of c.attestations){
   if(!exact(a,attFields)||!ident(a.custodianId)||!sig(a.signature)||
      signed.has(a.custodianId)||!keys.has(a.custodianId))
    return fail('NEO_072_DUPLICATE_OR_UNKNOWN_SIGNER');
   if(!edVerify(null,custodianHistoryAttestationPayload(b,a.custodianId),
      keys.get(a.custodianId),Buffer.from(a.signature,'base64')))
    return fail('NEO_072_FORGED_ATTESTATION');
   signed.add(a.custodianId);
  }
  if(custodianHistoryAttestationHash(b,c.attestations)!==c.hash)
   return fail('NEO_072_CHECKPOINT_HASH_MISMATCH');
  previousHash=c.hash;lastCount=b.historyPosition.count;namespace=b.namespace;
  ids.add(b.checkpointId);verified.push(Object.freeze({
   checkpointId:b.checkpointId,sequence:b.sequence,head:c.hash,
   historyPosition:b.historyPosition}));
 }
 const pinned=checkpointFloor.count===0?genesis.head:
  verified[checkpointFloor.count-1].head;
 if(pinned!==checkpointFloor.head)return fail('NEO_072_EXTERNAL_CHECKPOINT_FORK');
 if(checkpoints.length===0||lastCount!==historical.candidate.position.count)
  return fail('NEO_072_UNATTESTED_HISTORY_SUFFIX');
 return Object.freeze({ok:true,phase:'CUSTODIAN_HISTORY_ATTESTATIONS_VERIFIED_HOLD',
  reason:'INDEPENDENT_SIGNATURES_NO_AUTHORITY',authorized:false,candidate:Object.freeze({
   position:Object.freeze({count:checkpoints.length,head:previousHash}),
   historyPosition:historical.candidate.position,checkpoints:Object.freeze(verified)
  })});
}

export function verifyHistoricalWitnessKeySeparation072(roster,context,register){
 return scanHistoricalWitnessKeys(72,roster,context,register);
}

export function verifyCustodianHistoryAttestations(history,historyTrust,checkpoints,signerTrust,checkpointFloor){
 return withHistoricalScanBudget(()=>verifyCustodianHistoryAttestationsInternal(history,historyTrust,checkpoints,signerTrust,checkpointFloor));
}
