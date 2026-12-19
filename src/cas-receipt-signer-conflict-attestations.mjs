import {withHistoricalScanBudget,verifyBudgetedHistoricalSignature as verifySignature} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifySignerTransition074} from './cas-receipt-custodian-signer-transition.mjs';
import {signerProposalRegisterEntryHash} from './cas-receipt-signer-proposal-register.mjs';

/** NEO-076: independently signed forensic conflict attestations for competing
 * NEO-074 proposals. Each proposal is verified separately, since NEO-075
 * rightly quarantines a combined conflicting register. Never authorizes.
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
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const claimFields=['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'];
const trustFields=['namespace','custodianId','publicKeyPem','status'];
const endorsementFields=['custodianId','signature'];
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
/** Conflict evidence references the *entire* independently verified claims,
 * sorted by commitment, independent of left/right presentation order.
 */
export function signerTransitionConflictDigest(first,second){
 if(!exact(first,claimFields)||!exact(second,claimFields))
  throw new TypeError('INVALID_NEO_076_CONFLICT_CLAIMS');
 const claims=[first,second].map(c=>{
  const computed=signerProposalRegisterEntryHash(c.sequence,c.previousHash,
   c.proposal,c.newRoster,c.attestations,c.reviewers);
  if(computed!==c.hash)throw new TypeError('INVALID_NEO_076_CLAIM_COMMITMENT');
  return c.hash;
 }).sort();
 if(claims[0]===claims[1])throw new TypeError('IDENTICAL_NEO_076_CLAIMS');
 return digest(['PALACO-NEO-076-CONFLICT-EVIDENCE-v1',claims]);
}
const bodyFields=['schema','namespace','incidentId','conflictDigest','checkpointFloor',
 'previousRosterDigest','proposedRosterDigests','action'];
function validBody(b){
 return exact(b,bodyFields)&&b.schema==='NEO-076-SIGNER-CONFLICT-v1'&&
 ident(b.namespace)&&ident(b.incidentId)&&hex(b.conflictDigest)&&
 pos(b.checkpointFloor)&&hex(b.previousRosterDigest)&&
 Array.isArray(b.proposedRosterDigests)&&b.proposedRosterDigests.length===2&&
 b.proposedRosterDigests.every(hex)&&
 b.proposedRosterDigests[0]<b.proposedRosterDigests[1]&&
 b.action==='QUARANTINE_SIGNER_CONFLICT_HOLD';
}
export function signerConflictAttestationPayload(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_076_SIGNED_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-076-CONFLICT-CUSTODY-v1',
  body.namespace,body.incidentId,body.conflictDigest,
  body.checkpointFloor.count,body.checkpointFloor.head,
  body.previousRosterDigest,body.proposedRosterDigests,body.action,custodianId]),'utf8');
}
function verifySignerTransitionConflictInternal(first,second,context,body,
 custodianTrust,attestations,independentCustodyPin){
 if(!exact(context,['history','historyTrust','checkpoints','signerSnapshots',
       'trustedRosterPin','checkpointFloor'])||
    !validBody(body)||!Array.isArray(custodianTrust)||custodianTrust.length<2||
    custodianTrust.length>16||!Array.isArray(attestations)||
    !exact(independentCustodyPin,['namespace','custodianKeysDigest'])||
    !hex(independentCustodyPin.custodianKeysDigest)||
    body.namespace!==independentCustodyPin.namespace)
  return fail('INVALID_NEO_076_INPUT');
 if(!exact(first,claimFields)||!exact(second,claimFields)||
    first.proposal?.transitionId===second.proposal?.transitionId)
  return fail('NEO_076_REPLAY_OR_MALFORMED_CLAIMS');
 for(const c of [first,second]){
  const v=verifySignerTransition074(context.history,context.historyTrust,
   context.checkpoints,context.signerSnapshots,context.trustedRosterPin,
   context.checkpointFloor,c.proposal,c.newRoster,c.attestations,c.reviewers);
  if(!v.ok)return fail('NEO_074_'+v.reason);
  try{
   if(signerProposalRegisterEntryHash(c.sequence,c.previousHash,c.proposal,
     c.newRoster,c.attestations,c.reviewers)!==c.hash)
    return fail('NEO_076_TAMPERED_PROPOSAL_COMMITMENT');
  }catch{return fail('NEO_076_INVALID_PROPOSAL_COMMITMENT');}
 }
 const a=first.proposal,b=second.proposal;
 if(a.namespace!==b.namespace||a.namespace!==body.namespace||
    a.previousRosterDigest!==b.previousRosterDigest||
    a.checkpointFloor.count!==b.checkpointFloor.count||
    a.checkpointFloor.head!==b.checkpointFloor.head||
    a.proposedRosterDigest===b.proposedRosterDigest)
  return fail('NEO_076_NOT_COMPETING_PROPOSALS');
 let conflictDigest;
 try{conflictDigest=signerTransitionConflictDigest(first,second);}
 catch{return fail('NEO_076_INVALID_CONFLICT_EVIDENCE');}
 const targets=[a.proposedRosterDigest,b.proposedRosterDigest].sort();
 if(body.conflictDigest!==conflictDigest||
    body.checkpointFloor.count!==a.checkpointFloor.count||
    body.checkpointFloor.head!==a.checkpointFloor.head||
    body.previousRosterDigest!==a.previousRosterDigest||
    targets[0]!==body.proposedRosterDigests[0]||
    targets[1]!==body.proposedRosterDigests[1])
  return fail('NEO_076_CONFLICT_BODY_MISMATCH');
 const excluded=new Set();
 const old=context.signerSnapshots[0]||[];
 for(const item of [...old,...first.newRoster,...second.newRoster,
      ...context.historyTrust.reviewerTrust]){
  const k=key(item.publicKeyPem);
  if(!k)return fail('NEO_076_INVALID_SOURCE_KEY');
  excluded.add(fingerprint(k));
 }
 const ids=new Map(),usedKeys=new Set(),sorted=[];
 for(const t of custodianTrust){
  if(!exact(t,trustFields)||t.namespace!==body.namespace||t.status!=='ACTIVE'||
     !ident(t.custodianId)||ids.has(t.custodianId))
   return fail('NEO_076_INVALID_CUSTODIAN');
  const k=key(t.publicKeyPem);
  if(!k)return fail('NEO_076_INVALID_CUSTODIAN_KEY');
  const f=fingerprint(k);
  if(usedKeys.has(f)||excluded.has(f))return fail('NEO_076_NONINDEPENDENT_CUSTODIAN');
  usedKeys.add(f);ids.set(t.custodianId,k);sorted.push([t.custodianId,f]);
 }
 sorted.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const pinned=digest(['PALACO-NEO-076-INDEPENDENT-CONFLICT-CUSTODIANS-v1',
  body.namespace,sorted]);
 if(independentCustodyPin.custodianKeysDigest!==pinned)
  return fail('NEO_076_EXTERNAL_CUSTODY_PIN_MISMATCH');
 if(attestations.length!==ids.size)return fail('NEO_076_ATTESTATION_QUORUM_MISSING');
 const seen=new Set();
 for(const att of attestations){
  if(!exact(att,endorsementFields)||!ident(att.custodianId)||!sig(att.signature)||
     seen.has(att.custodianId)||!ids.has(att.custodianId))
   return fail('NEO_076_INVALID_OR_DUPLICATE_ATTESTATION');
  if(!verifySignature(null,signerConflictAttestationPayload(body,att.custodianId),
    ids.get(att.custodianId),Buffer.from(att.signature,'base64')))
   return fail('NEO_076_FORGED_CUSTODY_ATTESTATION');
  seen.add(att.custodianId);
 }
 return Object.freeze({ok:true,phase:'INDEPENDENT_SIGNER_CONFLICT_ATTESTED_HOLD',
  reason:'COMPETING_SIGNED_PROPOSALS_QUARANTINED_NO_AUTHORITY',
  authorized:false,candidate:Object.freeze({
   incidentId:body.incidentId,conflictDigest,
   checkpointFloor:body.checkpointFloor,
   proposedRosterDigests:Object.freeze(targets)
  })});
}

export function verifySignerTransitionConflict(first,second,context,body,custodianTrust,attestations,independentCustodyPin){
 return withHistoricalScanBudget(()=>verifySignerTransitionConflictInternal(first,second,context,body,custodianTrust,attestations,independentCustodyPin));
}
