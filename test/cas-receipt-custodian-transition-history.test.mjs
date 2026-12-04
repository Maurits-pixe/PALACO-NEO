import {custodianHistoryAttestationPayload,custodianHistoryAttestationHash,verifyCustodianHistoryAttestations,INITIAL_CUSTODIAN_HISTORY_ATTESTATION_POSITION as genesis072} from '../src/cas-receipt-custodian-history-attestations.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
import {custodianTransitionPayload} from '../src/cas-receipt-custodian-transition.mjs';
import {custodianTransitionHistoryEntryHash,verifyCustodianTransitionHistory,
 INITIAL_CUSTODIAN_TRANSITION_HISTORY_POSITION as genesis}
 from '../src/cas-receipt-custodian-transition-history.mjs';
const namespace='PALACO-NEO-TEST';
const pem=k=>k.publicKey.export({type:'spki',format:'pem'});
function fixture(){
 const keys=[0,1,2,3].map(()=>generateKeyPairSync('ed25519'));
 const owner=generateKeyPairSync('ed25519'),security=generateKeyPairSync('ed25519');
 const roster=(indices)=>indices.map(n=>({custodianId:'custodian-'+n,publicKeyPem:pem(keys[n])}));
 const old=roster([0,1]),middle=roster([0,2]),next=roster([2,3]);
 const digest=r=>receiptCheckpointCustodianRosterDigest(namespace,r);
 const reviewerTrust=[
  {reviewerId:'owner-071',role:'OWNER',publicKeyPem:pem(owner),status:'ACTIVE'},
  {reviewerId:'security-071',role:'SECURITY',publicKeyPem:pem(security),status:'ACTIVE'}];
 const make=(i,oldRoster,newRoster,oldIndices,newIndices,prev)=>{
  const checkpointFloor={count:i,head:String.fromCharCode(96+i).repeat(64)};
  const body={schema:'NEO-070-CUSTODIAN-TRANSITION-v1',namespace,
   transitionId:'transition-071-'+i,sequence:i+1,checkpointFloor,
   previousRosterDigest:digest(oldRoster),proposedRosterDigest:digest(newRoster),
   action:'PROPOSE_ROSTER_CHANGE_HOLD'};
  const signature=(role,id,key)=>({role,signerId:id,signature:sign(null,
   custodianTransitionPayload(body,role,id),key.privateKey).toString('base64')});
  const attestations=[
   ...oldIndices.map(n=>signature('OLD_CUSTODIAN','custodian-'+n,keys[n])),
   ...newIndices.map(n=>signature('NEW_CUSTODIAN','custodian-'+n,keys[n])),
   signature('OWNER','owner-071',owner),signature('SECURITY','security-071',security)];
  const entry={sequence:i,previousHash:prev,body,oldRoster,newRoster,attestations};
  return {...entry,hash:custodianTransitionHistoryEntryHash(
   i,prev,body,oldRoster,newRoster,attestations)};
 };
 const a=make(1,old,middle,[0,1],[0,2],genesis.head);
 const b=make(2,middle,next,[0,2],[2,3],a.hash);
 const trusted={namespace,initialRosterDigest:digest(old),
  checkpointFloors:[a.body.checkpointFloor,b.body.checkpointFloor],
  reviewerTrust,historyFloor:genesis};
 return {rows:[a,b],trusted,keys,owner,security};
}
const check=f=>verifyCustodianTransitionHistory(f.rows,f.trusted);
test('NEO-071 two successive independently signed roster transitions remain HOLD',()=>{
 const r=check(fixture());
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.position.count,2);
});
test('NEO-071 independently pinned exact first checkpoint succeeds',()=>{
 const f=fixture();f.trusted.historyFloor={count:1,head:f.rows[0].hash};
 assert.equal(check(f).ok,true);
});
test('NEO-071 external history floor detects valid-looking fork',()=>{
 const f=fixture();f.trusted.historyFloor={count:1,head:'f'.repeat(64)};
 assert.equal(check(f).reason,'NEO_071_TRUSTED_HISTORY_FORK');
});
test('NEO-071 anti-truncation rejects missing historical entry',()=>{
 const f=fixture();f.rows.pop();f.trusted.checkpointFloors.pop();
 f.trusted.historyFloor={count:2,head:'f'.repeat(64)};
 assert.equal(check(f).reason,'INVALID_NEO_071_INPUT_OR_ROLLBACK');
});
test('NEO-071 rejects deleted earlier checkpoint record',()=>{
 const f=fixture();f.rows.shift();f.trusted.checkpointFloors.shift();
 assert.equal(check(f).reason,'NEO_071_BROKEN_ENTRY_OR_ORDER');
});
test('NEO-071 rejects changed predecessor without recalculation',()=>{
 const f=fixture();f.rows[1].previousHash='f'.repeat(64);
 assert.equal(check(f).reason,'NEO_071_BROKEN_ENTRY_OR_ORDER');
});
test('NEO-071 rejects old roster digest fork',()=>{
 const f=fixture();f.rows[1].body.previousRosterDigest='f'.repeat(64);
 assert.equal(check(f).reason,'NEO_071_ROSTER_LINEAGE_FORK');
});
test('NEO-071 detects changed signature inside otherwise valid entry',()=>{
 const f=fixture();f.rows[1].attestations[0].signature=
  sign(null,custodianTransitionPayload(f.rows[1].body,'OLD_CUSTODIAN',
  f.rows[1].attestations[0].signerId),generateKeyPairSync('ed25519').privateKey)
  .toString('base64');
 assert.equal(check(f).reason,'NEO_070_NEO_070_FORGED_SIGNATURE');
});
test('NEO-071 rejects missing externally trusted checkpoint floor',()=>{
 const f=fixture();f.trusted.checkpointFloors.pop();
 assert.equal(check(f).reason,'INVALID_NEO_071_INPUT_OR_ROLLBACK');
});
test('NEO-071 rejects invalid external checkpoint head',()=>{
 const f=fixture();f.trusted.checkpointFloors[1]={count:2,head:'f'.repeat(64)};
 assert.equal(check(f).reason,'NEO_070_NEO_070_INDEPENDENT_PIN_MISMATCH');
});
test('NEO-071 refuses repeated transition ID',()=>{
 const f=fixture();f.rows[1].body.transitionId=f.rows[0].body.transitionId;
 assert.equal(check(f).reason,'NEO_071_NAMESPACE_OR_REPLAY');
});
test('NEO-071 refuses nonmonotonic external checkpoint count',()=>{
 const f=fixture();f.trusted.checkpointFloors[1]={count:1,head:'b'.repeat(64)};
 assert.equal(check(f).reason,'NEO_071_NONMONOTONIC_CHECKPOINT');
});
test('NEO-071 refuses conflicting transition namespace',()=>{
 const f=fixture();f.rows[1].body.namespace='FOREIGN-NAMESPACE';
 assert.equal(check(f).reason,'NEO_071_NAMESPACE_OR_REPLAY');
});
test('NEO-071 rejects modified committed historical hash',()=>{
 const f=fixture();f.rows[1].hash='f'.repeat(64);
 assert.equal(check(f).reason,'NEO_071_ENTRY_TAMPERED');
});
test('NEO-071 canonical commitment ignores attestation array order',()=>{
 const f=fixture();f.rows[1].attestations.reverse();
 assert.equal(check(f).ok,true);
});
test('NEO-071 never treats empty evidence as independent authorization',()=>{
 const f=fixture();f.rows=[];f.trusted.checkpointFloors=[];
 assert.equal(check(f).reason,'NEO_071_NO_TRANSITION_EVIDENCE');
});
test('NEO-071 reviewer revocation fails the historical validation',()=>{
 const f=fixture();f.trusted.reviewerTrust[0].status='REVOKED';
 assert.equal(check(f).reason,'NEO_070_NEO_070_INVALID_REVIEWER');
});

function fixture072(){
 const f=fixture(),first=generateKeyPairSync('ed25519'),second=generateKeyPairSync('ed25519');
 const signers=[['external-072-a',first],['external-072-b',second]];
 const signerTrust=signers.map(([custodianId,k])=>({namespace,custodianId,
  publicKeyPem:pem(k),status:'ACTIVE'}));
 const checkpoints=[];let prior=genesis072.head;
 for(let i=0;i<f.rows.length;i++){
  const row=f.rows[i],body={schema:'NEO-072-HISTORY-ATTESTATION-v1',namespace,
   checkpointId:'attestation-072-'+(i+1),sequence:i+1,previousHash:prior,
   historyPosition:{count:i+1,head:row.hash},
   rosterDigest:row.body.proposedRosterDigest};
  const attestations=signers.map(([custodianId,k])=>({custodianId,signature:sign(null,
   custodianHistoryAttestationPayload(body,custodianId),k.privateKey).toString('base64')}));
  const hash=custodianHistoryAttestationHash(body,attestations);
  checkpoints.push({body,attestations,hash});prior=hash;
 }
 return {...f,checkpoints,signerTrust,signers};
}
const check072=f=>verifyCustodianHistoryAttestations(f.rows,f.trusted,
 f.checkpoints,f.signerTrust,f.checkpointFloor||genesis072);
test('NEO-072 independent signed historical checkpoint chain verifies HOLD',()=>{
 const f=fixture072(),r=check072(f);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.position.count,2);
});
test('NEO-072 pinned checkpoint floor verifies exact first hash',()=>{
 const f=fixture072();f.checkpointFloor={count:1,head:f.checkpoints[0].hash};
 assert.equal(check072(f).ok,true);
});
test('NEO-072 independent floor detects checkpoint fork',()=>{
 const f=fixture072();f.checkpointFloor={count:1,head:'f'.repeat(64)};
 assert.equal(check072(f).reason,'NEO_072_EXTERNAL_CHECKPOINT_FORK');
});
test('NEO-072 truncation below independently trusted floor fails closed',()=>{
 const f=fixture072();f.checkpointFloor={count:2,head:f.checkpoints[1].hash};
 f.checkpoints.pop();
 assert.equal(check072(f).reason,'NEO_072_ROLLBACK');
});
test('NEO-072 unattested suffix cannot be accepted',()=>{
 const f=fixture072();f.checkpoints.pop();
 assert.equal(check072(f).reason,'NEO_072_UNATTESTED_HISTORY_SUFFIX');
});
test('NEO-072 predecessor tampering breaks checkpoint linkage',()=>{
 const f=fixture072();f.checkpoints[1].body.previousHash='f'.repeat(64);
 assert.equal(check072(f).reason,'NEO_072_BROKEN_CHECKPOINT_CHAIN');
});
test('NEO-072 original NEO-071 proof tampering is rejected',()=>{
 const f=fixture072();f.rows[0].hash='f'.repeat(64);
 assert.match(check072(f).reason,/^NEO_071_/);
});
test('NEO-072 forged independent attester signature is rejected',()=>{
 const f=fixture072(),body=f.checkpoints[0].body;
 f.checkpoints[0].attestations[0].signature=sign(null,
  custodianHistoryAttestationPayload(body,'external-072-a'),
  generateKeyPairSync('ed25519').privateKey).toString('base64');
 assert.equal(check072(f).reason,'NEO_072_FORGED_ATTESTATION');
});
test('NEO-072 duplicate custodian signature cannot satisfy quorum',()=>{
 const f=fixture072();f.checkpoints[0].attestations[1]=
  {...f.checkpoints[0].attestations[0]};
 assert.equal(check072(f).reason,'NEO_072_DUPLICATE_OR_UNKNOWN_SIGNER');
});
test('NEO-072 existing reviewer key cannot act as independent attester',()=>{
 const f=fixture072();f.signerTrust[0].publicKeyPem=f.trusted.reviewerTrust[0].publicKeyPem;
 assert.equal(check072(f).reason,'NEO_072_NONINDEPENDENT_ATTESTER');
});
test('NEO-072 historical custodian key cannot act as independent attester',()=>{
 const f=fixture072();f.signerTrust[0].publicKeyPem=f.rows[0].oldRoster[0].publicKeyPem;
 assert.equal(check072(f).reason,'NEO_072_NONINDEPENDENT_ATTESTER');
});
test('NEO-072 duplicate checkpoint ID is rejected',()=>{
 const f=fixture072();f.checkpoints[1].body.checkpointId=f.checkpoints[0].body.checkpointId;
 assert.equal(check072(f).reason,'NEO_072_REPLAYED_CHECKPOINT');
});
test('NEO-072 revoked independent attester is denied',()=>{
 const f=fixture072();f.signerTrust[0].status='REVOKED';
 assert.equal(check072(f).reason,'NEO_072_INVALID_SIGNER_ROSTER');
});
test('NEO-072 attestation order does not affect checkpoint commitment',()=>{
 const f=fixture072();f.checkpoints[1].attestations.reverse();
 assert.equal(check072(f).ok,true);
});
test('NEO-072 incorrect history head is refused despite valid signing structure',()=>{
 const f=fixture072();f.checkpoints[1].body.historyPosition.head='f'.repeat(64);
 assert.equal(check072(f).reason,'NEO_072_HISTORY_COMMITMENT_MISMATCH');
});
