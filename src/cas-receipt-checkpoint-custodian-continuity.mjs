import {withHistoricalScanBudget} from './historical-witness-key-separation.mjs';
import {createHash,createPublicKey} from 'node:crypto';
import {verifyReceiptTransferIncidentReceiptCheckpointHistory} from './cas-receipt-transfer-incident-receipt-checkpoints.mjs';

/** NEO-069: read-only, strict custodian roster continuity over NEO-068 checkpoints.
 * No roster changes are authorized by this protocol; explicit custody transitions
 * need a separately reviewed and authenticated protocol.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===[...k].sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const good=candidate=>Object.freeze({ok:true,phase:'RECEIPT_CUSTODIAN_ROSTER_CONTINUITY_VERIFIED_HOLD',
 reason:'PINNED_ROSTER_UNCHANGED_NO_AUTHORITY',authorized:false,candidate});
const position=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length>8192)return null;
  const k=createPublicKey(pem);
  if(k.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** The commitment is computed from an independently trusted public-key roster.
 * It MUST NOT be sourced from the mutable rows being verified.
 */
export function receiptCheckpointCustodianRosterDigest(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_069_ROSTER');
 const seenIds=new Set(),seenKeys=new Set(),canonical=[];
 for(const item of roster){
  if(!exact(item,['custodianId','publicKeyPem'])||!ident(item.custodianId))
   throw new TypeError('INVALID_NEO_069_ROSTER');
  const fp=fingerprint(item.publicKeyPem);
  if(!fp||seenIds.has(item.custodianId)||seenKeys.has(fp))
   throw new TypeError('INVALID_NEO_069_ROSTER');
  seenIds.add(item.custodianId);seenKeys.add(fp);
  canonical.push([item.custodianId,fp]);
 }
 canonical.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return createHash('sha256').update(JSON.stringify([
  'PALACO-NEO-069-INDEPENDENT-ROSTER-PIN-v1',namespace,canonical])).digest('hex');
}
function verifyReceiptCheckpointCustodianContinuityInternal(rows,checkpointFloor,trustedRosterPin){
 if(!Array.isArray(rows)||!position(checkpointFloor)||
    !exact(trustedRosterPin,['namespace','digest'])||
    !ident(trustedRosterPin.namespace)||!hex(trustedRosterPin.digest))
  return fail('INVALID_NEO_069_INPUT');
 // Re-run the entire original NEO-067/068 cryptographic proof chain.
 const upstream=verifyReceiptTransferIncidentReceiptCheckpointHistory(rows,checkpointFloor);
 if(!upstream.ok)return fail('NEO_068_'+upstream.reason);
 // No self-pinning: an independently authenticated expected digest is mandatory.
 for(const row of rows){
  if(row.seal.body.namespace!==trustedRosterPin.namespace)
   return fail('NEO_069_NAMESPACE_MISMATCH');
  let digest;
  try{
   digest=receiptCheckpointCustodianRosterDigest(trustedRosterPin.namespace,
    row.custodianTrust.map(t=>({custodianId:t.custodianId,publicKeyPem:t.publicKeyPem})));
  }catch{return fail('NEO_069_INVALID_ROSTER');}
  if(digest!==trustedRosterPin.digest)
   return fail('NEO_069_ROSTER_DRIFT_HOLD');
 }
 if(rows.length===0)return fail('NEO_069_NO_CHECKPOINT_EVIDENCE');
 return good(Object.freeze({
  checkpointPosition:upstream.candidate.position,
  rosterDigest:trustedRosterPin.digest,
  namespace:trustedRosterPin.namespace
 }));
}

export function verifyReceiptCheckpointCustodianContinuity(rows,checkpointFloor,trustedRosterPin){
 return withHistoricalScanBudget(()=>verifyReceiptCheckpointCustodianContinuityInternal(rows,checkpointFloor,trustedRosterPin));
}
