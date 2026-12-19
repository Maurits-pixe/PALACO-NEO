import {createHash,createPublicKey} from 'node:crypto';
import {verifyCustodianHistoryAttestations} from './cas-receipt-custodian-history-attestations.mjs';

/** NEO-073: pin and recheck the complete independently attesting signer roster
 * at EVERY NEO-072 checkpoint; no implicit rotation or key reassignment.
 * The pinned digest MUST arrive from custody outside mutable checkpoint records.
 */
const plain=x=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 (Object.getPrototypeOf(x)===Object.prototype||Object.getPrototypeOf(x)===null);
const exact=(x,k)=>plain(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const ident=x=>typeof x==='string'&&/^[A-Za-z0-9_.:-]{3,64}$/.test(x);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const position=x=>exact(x,['count','head'])&&Number.isSafeInteger(x.count)&&
 x.count>=0&&x.count<=64&&hex(x.head);
const fail=reason=>Object.freeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const rosterFields=['namespace','custodianId','publicKeyPem','status'];
function fingerprint(pem){
 try{
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
  const key=createPublicKey(pem);
  if(key.asymmetricKeyType!=='ed25519')return null;
  return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
/** A canonical key-identity commitment, independent of PEM formatting and order. */
export function custodianHistoricalSignerRosterDigest(namespace,roster){
 if(!ident(namespace)||!Array.isArray(roster)||roster.length<2||roster.length>16)
  throw new TypeError('INVALID_NEO_073_ROSTER');
 const ids=new Set(),keys=new Set(),entries=[];
 for(const item of roster){
  if(!exact(item,rosterFields)||item.namespace!==namespace||
     !ident(item.custodianId)||item.status!=='ACTIVE')
   throw new TypeError('INVALID_NEO_073_ROSTER');
  const fp=fingerprint(item.publicKeyPem);
  if(!fp||ids.has(item.custodianId)||keys.has(fp))
   throw new TypeError('INVALID_NEO_073_ROSTER');
  ids.add(item.custodianId);keys.add(fp);
  entries.push([item.custodianId,fp]);
 }
 entries.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return createHash('sha256').update(JSON.stringify([
  'PALACO-NEO-073-HISTORICAL-SIGNER-ROSTER-v1',namespace,entries])).digest('hex');
}
/** Historical snapshots supplied for EACH signed checkpoint. No transition proof,
 * even a valid NEO-070 proposal, is permitted to change this fixed key roster.
 */
export function verifyCustodianHistoricalSignerContinuity(history,historyTrust,
 checkpoints,signerSnapshots,trustedRosterPin,checkpointFloor){
 if(!Array.isArray(history)||!plain(historyTrust)||!Array.isArray(checkpoints)||
    checkpoints.length<1||checkpoints.length>64||!Array.isArray(signerSnapshots)||
    signerSnapshots.length!==checkpoints.length||
    !exact(trustedRosterPin,['namespace','digest'])||
    !ident(trustedRosterPin.namespace)||!hex(trustedRosterPin.digest)||
    trustedRosterPin.namespace!==historyTrust.namespace||!position(checkpointFloor))
  return fail('INVALID_NEO_073_INPUT');
 const first=signerSnapshots[0],fingerprintOwners=new Map(),identityKeys=new Map();
 for(let i=0;i<signerSnapshots.length;i++){
  const roster=signerSnapshots[i];
  let digest;
  try{digest=custodianHistoricalSignerRosterDigest(trustedRosterPin.namespace,roster);}
  catch{return fail('NEO_073_INVALID_HISTORICAL_ROSTER');}
  // Reject even fully re-signed, internally consistent history from a new roster.
  if(digest!==trustedRosterPin.digest)return fail('NEO_073_UNAPPROVED_SIGNER_ROSTER_CHANGE');
  for(const entry of roster){
   const fp=fingerprint(entry.publicKeyPem);
   if(identityKeys.has(entry.custodianId)&&identityKeys.get(entry.custodianId)!==fp)
    return fail('NEO_073_SILENT_KEY_ROTATION');
   if(fingerprintOwners.has(fp)&&fingerprintOwners.get(fp)!==entry.custodianId)
    return fail('NEO_073_HISTORICAL_KEY_REASSIGNMENT');
   identityKeys.set(entry.custodianId,fp);fingerprintOwners.set(fp,entry.custodianId);
  }
  if(!exact(checkpoints[i],['body','attestations','hash']))
   return fail('NEO_073_INVALID_CHECKPOINT');
  const ids=new Set(roster.map(x=>x.custodianId));
  if(!Array.isArray(checkpoints[i].attestations)||
     checkpoints[i].attestations.length!==ids.size||
     checkpoints[i].attestations.some(a=>!plain(a)||!ids.has(a.custodianId)))
   return fail('NEO_073_SIGNER_ROSTER_ATTESTATION_MISMATCH');
 }
 // The pinned first roster is cryptographically bound to every subsequent
 // NEO-072 signature; NEO-072 recursively replays NEO-071 and NEO-070.
 const verified=verifyCustodianHistoryAttestations(history,historyTrust,
  checkpoints,first,checkpointFloor);
 if(!verified.ok)return fail('NEO_072_'+verified.reason);
 return Object.freeze({ok:true,phase:'HISTORICAL_SIGNER_CONTINUITY_VERIFIED_HOLD',
  reason:'PINNED_HISTORICAL_SIGNER_KEYS_NO_AUTHORITY',authorized:false,
  candidate:Object.freeze({rosterDigest:trustedRosterPin.digest,
   checkpointPosition:verified.candidate.position,
   historyPosition:verified.candidate.historyPosition})});
}
