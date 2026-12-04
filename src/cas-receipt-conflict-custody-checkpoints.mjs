import {createHash,createPublicKey,verify as edVerify} from 'node:crypto';
import {verifySignerConflictCustodyLedger} from './cas-receipt-signer-conflict-custody-ledger.mjs';

/** NEO-078: read-only, independently signed checkpoints over NEO-077
 * forensic custody ledger. Verification never authorizes or updates roots.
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
export const INITIAL_CONFLICT_CUSTODY_CHECKPOINT_POSITION=genesis;
const bodyFields=['schema','namespace','checkpointId','sequence','previousHash',
 'ledgerPosition','ledgerConflictDigest'];
const trustFields=['namespace','custodianId','publicKeyPem','status'];
const attFields=['custodianId','signature'];
function key(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const k=createPublicKey(pem);return k.asymmetricKeyType==='ed25519'?k:null;
 }catch{return null;}
}
const fingerprint=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
function validBody(b){
 return exact(b,bodyFields)&&b.schema==='NEO-078-CONFLICT-CUSTODY-CHECKPOINT-v1'&&
 ident(b.namespace)&&ident(b.checkpointId)&&Number.isSafeInteger(b.sequence)&&
 b.sequence>=1&&b.sequence<=64&&hex(b.previousHash)&&pos(b.ledgerPosition)&&
 b.ledgerPosition.count>=1&&hex(b.ledgerConflictDigest);
}
/** The digest binds all conflict evidence digests through the covered prefix.
 * The underlying NEO-077 ledger is still independently reverified in full.
 */
export function conflictCustodyPrefixDigest(prefix){
 if(!Array.isArray(prefix)||prefix.length<1||prefix.length>64||
    prefix.some(e=>!plain(e)||!hex(e.conflictDigest)||!hex(e.head)))
  throw new TypeError('INVALID_NEO_078_PREFIX');
 return sha(['PALACO-NEO-078-COVERED-CONFLICT-PREFIX-v1',
  prefix.map(e=>[e.conflictDigest,e.head])]);
}
export function conflictCustodyCheckpointPayload(body,custodianId){
 if(!validBody(body)||!ident(custodianId))
  throw new TypeError('INVALID_NEO_078_CHECKPOINT_PAYLOAD');
 return Buffer.from(JSON.stringify(['PALACO-NEO-078-LEDGER-CHECKPOINT-v1',
  body.namespace,body.checkpointId,body.sequence,body.previousHash,
  body.ledgerPosition.count,body.ledgerPosition.head,
  body.ledgerConflictDigest,custodianId]),'utf8');
}
export function conflictCustodyCheckpointHash(body,attestations){
 conflictCustodyCheckpointPayload(body,'entry-hash');
 if(!Array.isArray(attestations)||attestations.length<2||attestations.length>16||
    attestations.some(a=>!exact(a,attFields)||!ident(a.custodianId)||!sig(a.signature))||
    new Set(attestations.map(a=>a.custodianId)).size!==attestations.length)
  throw new TypeError('INVALID_NEO_078_ATTESTATIONS');
 return sha(['PALACO-NEO-078-CUSTODY-CHECKPOINT-ENTRY-v1',
  conflictCustodyCheckpointPayload(body,'entry-hash').toString('base64'),
  [...attestations].sort((a,b)=>a.custodianId<b.custodianId?-1:1)
    .map(a=>[a.custodianId,a.signature])]);
}
export function conflictCustodyCheckpointSignerDigest(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_078_SIGNER_ROSTER');
 const names=new Set(),keys=new Set(),rows=[];
 for(const t of roster){
  if(!exact(t,trustFields)||!ident(t.custodianId)||t.namespace!==namespace||
     t.status!=='ACTIVE'||names.has(t.custodianId))
   throw new TypeError('INVALID_NEO_078_SIGNER_ROSTER');
  const k=key(t.publicKeyPem);
  if(!k)throw new TypeError('INVALID_NEO_078_SIGNER_KEY');
  const fp=fingerprint(k);
  if(keys.has(fp))throw new TypeError('NONINDEPENDENT_NEO_078_SIGNER');
  names.add(t.custodianId);keys.add(fp);rows.push([t.custodianId,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(['PALACO-NEO-078-EXTERNAL-SIGNER-ROOT-v1',namespace,rows]);
}
/** `trust` and `checkpointFloor` MUST be pinned outside mutable archives.
 * All upstream NEO-077/076/074/... signatures are rechecked before accepting.
 */
export function verifyConflictCustodyCheckpoints(ledger,context,ledgerFloor,
 checkpoints,signerTrust,trust,checkpointFloor){
 if(!Array.isArray(checkpoints)||checkpoints.length>64||
    !Array.isArray(signerTrust)||!pos(checkpointFloor)||
    !exact(trust,['namespace','signerDigest'])||!ident(trust.namespace)||
    !hex(trust.signerDigest)||checkpoints.length<checkpointFloor.count)
  return fail('INVALID_NEO_078_INPUT_OR_ROLLBACK');
 const prior=verifySignerConflictCustodyLedger(ledger,context,ledgerFloor);
 if(!prior.ok)return fail('NEO_077_'+prior.reason);
 const position=prior.candidate.position;
 if(position.count===0)return fail('NEO_078_EMPTY_LEDGER');
 let rosterDigest;
 try{rosterDigest=conflictCustodyCheckpointSignerDigest(trust.namespace,signerTrust);}
 catch{return fail('NEO_078_INVALID_SIGNER_ROOT');}
 if(rosterDigest!==trust.signerDigest)return fail('NEO_078_EXTERNAL_SIGNER_ROOT_MISMATCH');
 const keys=new Map(),fingerprints=new Set();
 for(const t of signerTrust){
  const k=key(t.publicKeyPem),fp=fingerprint(k);
  keys.set(t.custodianId,k);fingerprints.add(fp);
 }
 // Attesters must use keys distinct from all reachable upstream custody,
 // checkpoint signing, proposal signer and reviewer roles.
 const excluded=[];
 for(const row of ledger)for(const t of row.custodianTrust)excluded.push(t.publicKeyPem);
 for(const t of context.signerSnapshots.flat())excluded.push(t.publicKeyPem);
 for(const t of context.historyTrust.reviewerTrust)excluded.push(t.publicKeyPem);
 for(const history of context.history)
  for(const t of [...history.oldRoster,...history.newRoster])excluded.push(t.publicKeyPem);
 for(const row of ledger){
  for(const t of [...row.first.newRoster,...row.second.newRoster])excluded.push(t.publicKeyPem);
 }
 for(const pem of excluded){
  const k=key(pem);
  if(!k)return fail('NEO_078_INVALID_UPSTREAM_KEY');
  if(fingerprints.has(fingerprint(k)))return fail('NEO_078_NONINDEPENDENT_CHECKPOINT_SIGNER');
 }
 let previousHash=genesis.head,lastCount=0,namespace=null;
 const ids=new Set(),verified=[];
 for(let i=0;i<checkpoints.length;i++){
  const entry=checkpoints[i];
  if(!exact(entry,['body','attestations','hash'])||
     !validBody(entry.body)||!hex(entry.hash)||!Array.isArray(entry.attestations))
   return fail('NEO_078_INVALID_CHECKPOINT');
  const b=entry.body;
  if(b.sequence!==i+1||b.previousHash!==previousHash)
   return fail('NEO_078_BROKEN_CHECKPOINT_CHAIN');
  if(ids.has(b.checkpointId))return fail('NEO_078_REPLAYED_CHECKPOINT_ID');
  if((namespace!==null&&namespace!==b.namespace)||b.namespace!==trust.namespace||
     b.namespace!==context.historyTrust.namespace)
   return fail('NEO_078_NAMESPACE_MISMATCH');
  if(b.ledgerPosition.count<=lastCount||b.ledgerPosition.count>position.count)
   return fail('NEO_078_NONMONOTONIC_LEDGER_POSITION');
  const at=prior.candidate.verified[b.ledgerPosition.count-1];
  if(b.ledgerPosition.head!==at.head||
     b.ledgerConflictDigest!==conflictCustodyPrefixDigest(
       prior.candidate.verified.slice(0,b.ledgerPosition.count)))
   return fail('NEO_078_LEDGER_COMMITMENT_MISMATCH');
  if(entry.attestations.length!==keys.size)
   return fail('NEO_078_ATTESTATION_QUORUM_MISSING');
  const used=new Set();
  for(const a of entry.attestations){
   if(!exact(a,attFields)||!ident(a.custodianId)||!sig(a.signature)||
      used.has(a.custodianId)||!keys.has(a.custodianId))
    return fail('NEO_078_INVALID_OR_DUPLICATE_SIGNER');
   if(!edVerify(null,conflictCustodyCheckpointPayload(b,a.custodianId),
      keys.get(a.custodianId),Buffer.from(a.signature,'base64')))
    return fail('NEO_078_FORGED_CHECKPOINT_SIGNATURE');
   used.add(a.custodianId);
  }
  if(conflictCustodyCheckpointHash(b,entry.attestations)!==entry.hash)
   return fail('NEO_078_CHECKPOINT_HASH_MISMATCH');
  previousHash=entry.hash;lastCount=b.ledgerPosition.count;
  namespace=b.namespace;ids.add(b.checkpointId);
  verified.push(Object.freeze({checkpointId:b.checkpointId,sequence:b.sequence,
   head:entry.hash,ledgerPosition:b.ledgerPosition}));
 }
 const pinned=checkpointFloor.count===0?genesis.head:
   verified[checkpointFloor.count-1].head;
 if(pinned!==checkpointFloor.head)return fail('NEO_078_EXTERNAL_CHECKPOINT_FORK');
 if(checkpoints.length===0||lastCount!==position.count)
  return fail('NEO_078_UNATTESTED_LEDGER_SUFFIX');
 return Object.freeze({ok:true,phase:'INDEPENDENT_CONFLICT_CUSTODY_CHECKPOINTS_VERIFIED_HOLD',
  reason:'SIGNED_FORENSIC_LEDGER_NO_AUTHORITY',authorized:false,candidate:Object.freeze({
   position:Object.freeze({count:checkpoints.length,head:previousHash}),
   ledgerPosition:position,checkpoints:Object.freeze(verified)
  })});
}
