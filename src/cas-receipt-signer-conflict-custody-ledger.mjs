import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifySignerTransitionConflict} from './cas-receipt-signer-conflict-attestations.mjs';

/** NEO-077: immutable-inference, read-only register over full NEO-076 conflict
 * evidence. It does NOT store or advance the trusted external floor.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&x.count>=0&&x.count<=64&&hex(x.head);
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const rowFields=['sequence','previousHash','first','second','body',
 'custodianTrust','attestations','independentCustodyPin','hash'];
const attFields=['custodianId','signature'];
const trustFields=['namespace','custodianId','publicKeyPem','status'];
const pinFields=['namespace','custodianKeysDigest'];
export const INITIAL_SIGNER_CONFLICT_CUSTODY_LEDGER_POSITION=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_SIGNER_CONFLICT_CUSTODY_LEDGER_POSITION;
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||!pem.length||pem.length>8192)return null;
  const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** The entry commitment includes the full evidence via the two previously
 * committed proposal heads, independently signed conflict body, signatures,
 * custodian roster fingerprints and custody pin, not merely an incident ID.
 */
export function signerConflictCustodyLedgerEntryHash(sequence,previousHash,
 first,second,body,custodianTrust,attestations,independentCustodyPin){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||!hex(previousHash)||
    !exact(first,['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'])||
    !exact(second,['sequence','previousHash','proposal','newRoster','attestations','reviewers','hash'])||
    !plain(body)||!exact(independentCustodyPin,pinFields)||
    !ident(independentCustodyPin.namespace)||!hex(independentCustodyPin.custodianKeysDigest)||
    !Array.isArray(custodianTrust)||!Array.isArray(attestations))
  throw new TypeError('INVALID_NEO_077_ENTRY');
 const custody=custodianTrust.map(t=>{
  if(!exact(t,trustFields)||!ident(t.custodianId)||t.namespace!==body.namespace||
     t.status!=='ACTIVE')throw new TypeError('INVALID_NEO_077_CUSTODIAN');
  const fp=fingerprint(t.publicKeyPem);
  if(!fp)throw new TypeError('INVALID_NEO_077_CUSTODIAN_KEY');
  return [t.custodianId,fp,t.status];
 }).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const receipts=attestations.map(a=>{
  if(!exact(a,attFields)||!ident(a.custodianId)||typeof a.signature!=='string')
   throw new TypeError('INVALID_NEO_077_RECEIPT');
  return [a.custodianId,a.signature];
 }).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const claims=[first.hash,second.hash].sort();
 return sha(['PALACO-NEO-077-INDEPENDENT-CONFLICT-CUSTODY-LEDGER-v1',
  sequence,previousHash,body,claims,custody,receipts,
  independentCustodyPin.namespace,independentCustodyPin.custodianKeysDigest]);
}
/** `context` and `floor` MUST be independently authenticated (external).
 * Checks *every* original Ed25519 claim via NEO-076, not just stored hashes.
 */
function verifySignerConflictCustodyLedgerInternal(entries,context,floor){
 if(!Array.isArray(entries)||entries.length>64||
    !exact(context,['history','historyTrust','checkpoints','signerSnapshots',
     'trustedRosterPin','checkpointFloor'])||!pos(floor))
  return fail('INVALID_NEO_077_INPUT');
 if(entries.length<floor.count)return fail('NEO_077_LEDGER_ROLLBACK');
 let head=genesis.head;
 const ids=new Set(),conflicts=new Set(),scopes=new Set(),verified=[];
 for(let i=0;i<entries.length;i++){
  const row=entries[i];
  if(!exact(row,rowFields)||row.sequence!==i+1||
     !hex(row.previousHash)||row.previousHash!==head||!hex(row.hash))
   return fail('NEO_077_BROKEN_LEDGER_CHAIN');
  if(!plain(row.body)||!ident(row.body.incidentId))
   return fail('NEO_077_INVALID_INCIDENT');
  if(ids.has(row.body.incidentId))return fail('NEO_077_REPLAYED_INCIDENT_ID');
  const v=verifySignerTransitionConflict(row.first,row.second,context,row.body,
   row.custodianTrust,row.attestations,row.independentCustodyPin);
  if(!v.ok)return fail('NEO_076_'+v.reason);
  const c=v.candidate;
  if(conflicts.has(c.conflictDigest))return fail('NEO_077_REPLAYED_CONFLICT_EVIDENCE');
  const scope=sha(['PALACO-NEO-077-CONFLICT-SCOPE-v1',row.body.namespace,
   c.checkpointFloor.count,c.checkpointFloor.head,row.body.previousRosterDigest]);
  if(scopes.has(scope))return fail('NEO_077_MULTIPLE_CONFLICTS_SAME_CHECKPOINT_HOLD');
  let committed;
  try{committed=signerConflictCustodyLedgerEntryHash(row.sequence,
   row.previousHash,row.first,row.second,row.body,row.custodianTrust,
   row.attestations,row.independentCustodyPin);}
  catch{return fail('NEO_077_INVALID_ENTRY_COMMITMENT');}
  if(committed!==row.hash)return fail('NEO_077_TAMPERED_LEDGER_ENTRY');
  head=row.hash;ids.add(row.body.incidentId);conflicts.add(c.conflictDigest);
  scopes.add(scope);
  verified.push(Object.freeze({sequence:row.sequence,
   incidentId:row.body.incidentId,conflictDigest:c.conflictDigest,head}));
 }
 const pinned=floor.count===0?genesis.head:verified[floor.count-1].head;
 if(pinned!==floor.head)return fail('NEO_077_EXTERNAL_LEDGER_FORK');
 return Object.freeze({ok:true,phase:'INDEPENDENT_CONFLICT_CUSTODY_LEDGER_VERIFIED_HOLD',
  reason:'FORENSIC_HISTORY_ONLY_NO_AUTHORITY',authorized:false,candidate:Object.freeze({
   position:Object.freeze({count:entries.length,head}),
   verified:Object.freeze(verified)
  })});
}

export function verifySignerConflictCustodyLedger(entries,context,floor){
 return withHistoricalScanBudget(()=>verifySignerConflictCustodyLedgerInternal(entries,context,floor));
}
