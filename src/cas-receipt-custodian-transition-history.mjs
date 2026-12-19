import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest} from './cas-receipt-checkpoint-custodian-continuity.mjs';
import {verifyCustodianTransitionEvidence} from './cas-receipt-custodian-transition.mjs';

/** NEO-071: historical review-only succession of NEO-070 transition evidence.
 * External checkpoint pins and history floor must be authenticated separately.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const pos=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
export const INITIAL_CUSTODIAN_TRANSITION_HISTORY_POSITION=
 Object.freeze({count:0,head:'0'.repeat(64)});
const genesis=INITIAL_CUSTODIAN_TRANSITION_HISTORY_POSITION;
function rosterDigest(namespace,roster){
 try{return receiptCheckpointCustodianRosterDigest(namespace,roster);}
 catch{return null;}
}
export function custodianTransitionHistoryEntryHash(sequence,previousHash,body,
 oldRoster,newRoster,attestations){
 if(!Number.isSafeInteger(sequence)||sequence<1||sequence>64||!hex(previousHash)||
    !plain(body)||!Array.isArray(oldRoster)||!Array.isArray(newRoster)||
    !Array.isArray(attestations))throw new TypeError('INVALID_NEO_071_ENTRY');
 const oldDigest=rosterDigest(body.namespace,oldRoster);
 const newDigest=rosterDigest(body.namespace,newRoster);
 if(!oldDigest||!newDigest)throw new TypeError('INVALID_NEO_071_ROSTER');
 const att=attestations.map(a=>{
  if(!exact(a,['role','signerId','signature'])||!ident(a.signerId)||
     typeof a.role!=='string'||typeof a.signature!=='string')
   throw new TypeError('INVALID_NEO_071_ATTESTATION');
  return [a.role,a.signerId,a.signature];
 });
 att.sort((a,b)=>a[0].localeCompare(b[0])||a[1].localeCompare(b[1]));
 return sha(['PALACO-NEO-071-TRANSITION-HISTORY-v1',sequence,previousHash,
  body,oldDigest,newDigest,att]);
}
/** `trusted` contains independently authenticated, ordered per-transition
 * checkpoint floors, a pinned reviewer trust roster, and a monotonic history floor.
 * A caller may not derive these pins from the untrusted history.
 */
function verifyCustodianTransitionHistoryInternal(rows,trusted){
 if(!Array.isArray(rows)||rows.length>64||
    !exact(trusted,['namespace','initialRosterDigest','checkpointFloors',
     'reviewerTrust','historyFloor'])||
    !ident(trusted.namespace)||!hex(trusted.initialRosterDigest)||
    !Array.isArray(trusted.checkpointFloors)||!Array.isArray(trusted.reviewerTrust)||
    !pos(trusted.historyFloor)||rows.length<trusted.historyFloor.count||
    trusted.checkpointFloors.length!==rows.length)
  return fail('INVALID_NEO_071_INPUT_OR_ROLLBACK');
 let head=genesis.head,currentDigest=trusted.initialRosterDigest,previousCheckpointCount=0;
 const ids=new Set(),verified=[];
 for(let i=0;i<rows.length;i++){
  const row=rows[i],floor=trusted.checkpointFloors[i];
  if(!exact(row,['sequence','previousHash','body','oldRoster',
       'newRoster','attestations','hash'])||
     !pos(floor)||floor.count<1||
     row.sequence!==i+1||row.previousHash!==head||!hex(row.hash))
   return fail('NEO_071_BROKEN_ENTRY_OR_ORDER');
  if(i>0&&floor.count<=previousCheckpointCount)
   return fail('NEO_071_NONMONOTONIC_CHECKPOINT');
  if(row.body?.namespace!==trusted.namespace||
     !ident(row.body?.transitionId)||ids.has(row.body.transitionId))
   return fail('NEO_071_NAMESPACE_OR_REPLAY');
  if(row.body.previousRosterDigest!==currentDigest)
   return fail('NEO_071_ROSTER_LINEAGE_FORK');
  const verdict=verifyCustodianTransitionEvidence(row.body,row.oldRoster,
   row.newRoster,row.attestations,trusted.reviewerTrust,{
    namespace:trusted.namespace,checkpointFloor:floor,rosterDigest:currentDigest
   });
  if(!verdict.ok)return fail('NEO_070_'+verdict.reason);
  let hash;
  try{hash=custodianTransitionHistoryEntryHash(row.sequence,row.previousHash,
   row.body,row.oldRoster,row.newRoster,row.attestations);}
  catch{return fail('NEO_071_INVALID_ENTRY_COMMITMENT');}
  if(hash!==row.hash)return fail('NEO_071_ENTRY_TAMPERED');
  ids.add(row.body.transitionId);head=hash;
  currentDigest=row.body.proposedRosterDigest;
  previousCheckpointCount=floor.count;
  verified.push(Object.freeze({sequence:row.sequence,transitionId:row.body.transitionId,
   head,proposedRosterDigest:currentDigest}));
 }
 const pinned=trusted.historyFloor.count===0?genesis.head:
  verified[trusted.historyFloor.count-1].head;
 if(pinned!==trusted.historyFloor.head)
  return fail('NEO_071_TRUSTED_HISTORY_FORK');
 if(rows.length===0)return fail('NEO_071_NO_TRANSITION_EVIDENCE');
 return Object.freeze({ok:true,phase:'CUSTODIAN_TRANSITION_HISTORY_VERIFIED_HOLD',
  reason:'HISTORICAL_EVIDENCE_ONLY_NO_PIN_UPDATE',authorized:false,candidate:Object.freeze({
   position:Object.freeze({count:rows.length,head}),
   proposedRosterDigest:currentDigest,
   verified:Object.freeze(verified)
  })});
}

export function verifyCustodianTransitionHistory(rows,trusted){
 return withHistoricalScanBudget(()=>verifyCustodianTransitionHistoryInternal(rows,trusted));
}
