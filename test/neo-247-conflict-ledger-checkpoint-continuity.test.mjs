import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest as digest069} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
import {custodianTransitionPayload as payload070,verifyCustodianTransitionEvidence as check070} from '../src/cas-receipt-custodian-transition.mjs';
import {custodianTransitionHistoryEntryHash as hash071,verifyCustodianTransitionHistory as check071} from '../src/cas-receipt-custodian-transition-history.mjs';

// Deterministic PUBLIC test-only keys. Never real trust anchors or custody.
const namespace='neo244-foundation',zero='0'.repeat(64),genesis={count:0,head:zero};
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const pos=(head,count=1)=>({count,head});
function identity(id){
 const seed=sha(['PALACO-NEO-244-PUBLIC-TEST-KEY-v1',id]);
 const privateKey=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey);
 return {id,privateKey,publicKey,pem:publicKey.export({type:'spki',format:'pem'}),fp:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};
}
const pair=id=>[identity(id+'-a'),identity(id+'-b')];
const custodians=[pair('custodian-first'),pair('custodian-second'),pair('custodian-third')];
const review=pair('reviewer'),oldWitness=pair('witness-old'),newWitness=pair('witness-new');
const reviewers=review.map((k,i)=>({reviewerId:k.id,role:i===0?'OWNER':'SECURITY',publicKeyPem:k.pem,status:'ACTIVE'}));
const roster069=g=>g.map(k=>({custodianId:k.id,publicKeyPem:k.pem}));
const roster082=g=>g.map(k=>({namespace,custodianId:k.id,publicKeyPem:k.pem,status:'ACTIVE'}));
const rows=g=>g.map(k=>[k.id,k.fp]).sort((a,b)=>cmp(a[0],b[0]));
const root069=g=>sha(['PALACO-NEO-069-INDEPENDENT-ROSTER-PIN-v1',namespace,rows(g)]);
const root082=g=>sha(['PALACO-NEO-082-INDEPENDENT-WITNESS-ROOT-v1',namespace,rows(g)]);
const signed=(k,msg)=>sign(null,msg,k.privateKey).toString('base64');
const p070=(b,role,id)=>bytes(['PALACO-NEO-070-TRANSITION-ATTESTATION-v1',b.schema,b.namespace,b.transitionId,b.sequence,b.checkpointFloor.count,b.checkpointFloor.head,b.previousRosterDigest,b.proposedRosterDigest,b.action,role,id]);
const signedRoles=(old,next,oldRole,newRole,payload,b)=>[...old.map(k=>[oldRole,k]),...next.map(k=>[newRole,k]),['OWNER',review[0]],['SECURITY',review[1]]].map(([role,k])=>({role,signerId:k.id,signature:signed(k,payload(b,role,k.id))}));
function foundation(){
 // Test-controlled pins are built separately from the history rows. These
 // synthetic checkpoint heads do not establish a real NEO-069 history.
 const floors=[pos(sha(['NEO244-TEST-CHECKPOINT',1]),1),pos(sha(['NEO244-TEST-CHECKPOINT',2]),2)];
 const history=[];
 let previousHash=zero;
 for(let i=0;i<2;i++){
  const old=custodians[i],next=custodians[i+1];
  const body={schema:'NEO-070-CUSTODIAN-TRANSITION-v1',namespace,transitionId:'transition-070-'+(i+1),sequence:floors[i].count+1,checkpointFloor:floors[i],previousRosterDigest:root069(old),proposedRosterDigest:root069(next),action:'PROPOSE_ROSTER_CHANGE_HOLD'};
  const attestations=signedRoles(old,next,'OLD_CUSTODIAN','NEW_CUSTODIAN',p070,body);
  const a=attestations.map(x=>[x.role,x.signerId,x.signature]).sort((a,b)=>a[0].localeCompare(b[0])||a[1].localeCompare(b[1]));
  const hash=sha(['PALACO-NEO-071-TRANSITION-HISTORY-v1',i+1,previousHash,body,root069(old),root069(next),a]);
  history.push({sequence:i+1,previousHash,body,oldRoster:roster069(old),newRoster:roster069(next),attestations,hash});
  previousHash=hash;
 }
 return structuredClone({history,trust:{namespace,initialRosterDigest:root069(custodians[0]),checkpointFloors:floors,reviewerTrust:reviewers,historyFloor:pos(history[0].hash)}});
}
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);};
const hold=r=>{assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.ok(Object.isFrozen(r));};

import * as C72 from '../src/cas-receipt-custodian-history-attestations.mjs';
import * as C73 from '../src/cas-receipt-custodian-signer-continuity.mjs';

// The NEO-244 history fixture is reproduced to keep this test isolated.
// Independently compute the checkpoint wire format, not using verifier helpers.
const p72=(b,id)=>bytes(['PALACO-NEO-072-HISTORY-ATTESTATION-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.historyPosition.count,b.historyPosition.head,b.rosterDigest,id]);
const h72=(b,a)=>sha(['PALACO-NEO-072-ATTESTATION-CHECKPOINT-v1',p72(b,'entry-hash').toString('base64'),a.map(x=>[x.custodianId,x.signature]).sort((a,b)=>cmp(a[0],b[0]))]);
const root73=g=>sha(['PALACO-NEO-073-HISTORICAL-SIGNER-ROSTER-v1',namespace,rows(g)]);
function fixture72(){
 const f=foundation(),checkpoints=[];
 let previousHash=zero;
 for(const [i,e] of f.history.entries()){
  const body={schema:'NEO-072-HISTORY-ATTESTATION-v1',namespace,checkpointId:'checkpoint-072-'+(i+1),sequence:i+1,previousHash,historyPosition:pos(e.hash,i+1),rosterDigest:e.body.proposedRosterDigest};
  const attestations=oldWitness.map(k=>({custodianId:k.id,signature:signed(k,p72(body,k.id))}));
  previousHash=h72(body,attestations);checkpoints.push({body,attestations,hash:previousHash});
 }
 return structuredClone({...f,checkpoints,roster:roster082(oldWitness),snapshots:checkpoints.map(()=>roster082(oldWitness)),pin:{namespace,digest:root73(oldWitness)},floor:pos(checkpoints[0].hash)});
}
const check72=f=>C72.verifyCustodianHistoryAttestations(f.history,f.trust,f.checkpoints,f.roster,f.floor);
const check73=f=>C73.verifyCustodianHistoricalSignerContinuity(f.history,f.trust,f.checkpoints,f.snapshots,f.pin,f.floor);

import * as T74 from '../src/cas-receipt-custodian-signer-transition.mjs';
import * as R75 from '../src/cas-receipt-signer-proposal-register.mjs';
import * as C76 from '../src/cas-receipt-signer-conflict-attestations.mjs';

// Independent public test identities, never production keys.
const rival=pair('rival-246'),custody=pair('conflict-custody-246');
const p74=(b,role,id)=>bytes(['PALACO-NEO-074-SIGNER-TRANSITION-v1',b.schema,b.namespace,b.transitionId,b.checkpointFloor.count,b.checkpointFloor.head,b.previousRosterDigest,b.proposedRosterDigest,b.action,role,id]);
const p75=(e)=>sha(['PALACO-NEO-075-SIGNER-PROPOSAL-REGISTER-v1',e.sequence,e.previousHash,e.proposal,e.proposal.proposedRosterDigest,e.attestations.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2])),e.reviewers.map(r=>[r.role,r.reviewerId,r.status,review.find(k=>k.id===r.reviewerId).fp]).sort((a,b)=>cmp(a[0],b[0]))]);
const p76=(b,id)=>bytes(['PALACO-NEO-076-CONFLICT-CUSTODY-v1',b.namespace,b.incidentId,b.conflictDigest,b.checkpointFloor.count,b.checkpointFloor.head,b.previousRosterDigest,b.proposedRosterDigests,b.action,id]);
const conflictDigest=(a,b)=>sha(['PALACO-NEO-076-CONFLICT-EVIDENCE-v1',[a.hash,b.hash].sort()]);
function claim(f,group,id,sequence=1,previousHash=zero){
 const proposal={schema:'NEO-074-SIGNER-TRANSITION-v1',namespace,transitionId:id,checkpointFloor:pos(f.checkpoints[1].hash,2),previousRosterDigest:f.pin.digest,proposedRosterDigest:root73(group),action:'PROPOSE_SIGNER_TRANSITION_HOLD'};
 const e={sequence,previousHash,proposal,newRoster:roster082(group),attestations:signedRoles(oldWitness,group,'OLD_ATTESTER','NEW_ATTESTER',p74,proposal),reviewers:structuredClone(reviewers)};
 return {...e,hash:p75(e)};
}
function fixture246(){
 const f=fixture72();
 const context={history:f.history,historyTrust:f.trust,checkpoints:f.checkpoints,signerSnapshots:f.snapshots,trustedRosterPin:f.pin,checkpointFloor:f.floor};
 const a=claim(f,newWitness,'transition-246-a'),b=claim(f,rival,'transition-246-b',2,a.hash);
 const body={schema:'NEO-076-SIGNER-CONFLICT-v1',namespace,incidentId:'incident-246',conflictDigest:conflictDigest(a,b),checkpointFloor:a.proposal.checkpointFloor,previousRosterDigest:a.proposal.previousRosterDigest,proposedRosterDigests:[a.proposal.proposedRosterDigest,b.proposal.proposedRosterDigest].sort(),action:'QUARANTINE_SIGNER_CONFLICT_HOLD'};
 const trust=roster082(custody),attestations=custody.map(k=>({custodianId:k.id,signature:signed(k,p76(body,k.id))}));
 const pin={namespace,custodianKeysDigest:sha(['PALACO-NEO-076-INDEPENDENT-CONFLICT-CUSTODIANS-v1',namespace,rows(custody)])};
 return structuredClone({f,context,a,b,body,trust,attestations,pin});
}
const t74=(x,e=x.a)=>T74.verifySignerTransition074(x.context.history,x.context.historyTrust,x.context.checkpoints,x.context.signerSnapshots,x.context.trustedRosterPin,x.context.checkpointFloor,e.proposal,e.newRoster,e.attestations,e.reviewers);
const r75=(x,entries=[x.a],floor=pos(x.a.hash))=>R75.verifySignerProposalRegister(entries,x.context,floor);
const c76=x=>C76.verifySignerTransitionConflict(x.a,x.b,x.context,x.body,x.trust,x.attestations,x.pin);

import * as L77 from '../src/cas-receipt-signer-conflict-custody-ledger.mjs';
import * as C78 from '../src/cas-receipt-conflict-custody-checkpoints.mjs';
import {verifyHistoricalConflictCheckpointSigners as history079} from '../src/cas-receipt-conflict-checkpoint-signer-continuity.mjs';

// Independent public test-only checkpoint identities.
const checkpointSigners=pair('checkpoint-247');
const p77=e=>sha(['PALACO-NEO-077-INDEPENDENT-CONFLICT-CUSTODY-LEDGER-v1',e.sequence,e.previousHash,e.body,[e.first.hash,e.second.hash].sort(),e.custodianTrust.map(t=>[t.custodianId,custody.find(k=>k.id===t.custodianId).fp,t.status]).sort((a,b)=>cmp(a[0],b[0])),e.attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0])),e.independentCustodyPin.namespace,e.independentCustodyPin.custodianKeysDigest]);
const p78=(b,id)=>bytes(['PALACO-NEO-078-LEDGER-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.ledgerPosition.count,b.ledgerPosition.head,b.ledgerConflictDigest,id]);
const h78=(b,a)=>sha(['PALACO-NEO-078-CUSTODY-CHECKPOINT-ENTRY-v1',p78(b,'entry-hash').toString('base64'),a.map(x=>[x.custodianId,x.signature]).sort((a,b)=>cmp(a[0],b[0]))]);
const root78=g=>sha(['PALACO-NEO-078-EXTERNAL-SIGNER-ROOT-v1',namespace,rows(g)]);
function fixture247(){
 const x=fixture246();
 const e={sequence:1,previousHash:zero,first:x.a,second:x.b,body:x.body,custodianTrust:x.trust,attestations:x.attestations,independentCustodyPin:x.pin};
 e.hash=p77(e);
 const body={schema:'NEO-078-CONFLICT-CUSTODY-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-247',sequence:1,previousHash:zero,ledgerPosition:pos(e.hash),ledgerConflictDigest:sha(['PALACO-NEO-078-COVERED-CONFLICT-PREFIX-v1',[[e.body.conflictDigest,e.hash]]])};
 const attestations=checkpointSigners.map(k=>({custodianId:k.id,signature:signed(k,p78(body,k.id))}));
 const cp={body,attestations,hash:h78(body,attestations)};
 return structuredClone({context:x.context,e,cp,roster:roster082(checkpointSigners),pin:{namespace,signerDigest:root78(checkpointSigners)},floor:pos(cp.hash)});
}
const l77=(f,entries=[f.e],floor=pos(f.e.hash))=>L77.verifySignerConflictCustodyLedger(entries,f.context,floor);
const c78=f=>C78.verifyConflictCustodyCheckpoints([f.e],f.context,pos(f.e.hash),[f.cp],f.roster,f.pin,f.floor);
const h79=f=>history079([f.e],f.context,pos(f.e.hash),[f.cp],[f.roster],f.pin,f.floor);
test('NEO-247 deterministic ledger and independent checkpoint replay fixture',()=>assert.deepEqual(fixture247(),fixture247()));
test('NEO-247 independent nonempty NEO-077 ledger commitment matches helper',()=>{
 const {e}=fixture247();assert.equal(L77.signerConflictCustodyLedgerEntryHash(e.sequence,e.previousHash,e.first,e.second,e.body,e.custodianTrust,e.attestations,e.independentCustodyPin),e.hash);
});
test('NEO-247 positive full NEO-070–077 historical conflict replay HOLD only',()=>{
 const f=fixture247(),r=l77(f);hold(r);assert.deepEqual(r.candidate.position,pos(f.e.hash));assert.equal(r.candidate.verified[0].conflictDigest,f.e.body.conflictDigest);
});
test('NEO-247 NEO-077 external ledger fork denied',()=>{const f=fixture247();denied(l77(f,[f.e],pos(zero)),'NEO_077_EXTERNAL_LEDGER_FORK');});
test('NEO-247 NEO-077 external ledger rollback denied',()=>{const f=fixture247();denied(l77(f,[],pos(f.e.hash)),'NEO_077_LEDGER_ROLLBACK');});
test('NEO-247 NEO-077 tampered ledger hash denied',()=>{const f=fixture247();f.e.hash=zero;denied(l77(f),'NEO_077_TAMPERED_LEDGER_ENTRY');});
test('NEO-247 NEO-077 replays original custody signatures rather than trusting entry hash',()=>{
 const f=fixture247();f.e.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(l77(f),'NEO_076_NEO_076_FORGED_CUSTODY_ATTESTATION');
});
test('NEO-247 NEO-077 rejects duplicate incident replay',()=>{
 const f=fixture247(),e=structuredClone(f.e);e.sequence=2;e.previousHash=f.e.hash;e.hash=p77(e);denied(l77(f,[f.e,e],genesis),'NEO_077_REPLAYED_INCIDENT_ID');
});
test('NEO-247 independent 078 prefix, signer root, signature bytes and hash match helpers',()=>{
 const f=fixture247();assert.equal(C78.conflictCustodyPrefixDigest([{conflictDigest:f.e.body.conflictDigest,head:f.e.hash}]),f.cp.body.ledgerConflictDigest);
 assert.equal(C78.conflictCustodyCheckpointSignerDigest(namespace,f.roster),f.pin.signerDigest);
 for(const [i,a] of f.cp.attestations.entries()){
  const p=p78(f.cp.body,a.custodianId);assert.deepEqual(C78.conflictCustodyCheckpointPayload(f.cp.body,a.custodianId),p);
  assert.equal(verify(null,p,checkpointSigners[i].publicKey,Buffer.from(a.signature,'base64')),true);
 }
 assert.equal(C78.conflictCustodyCheckpointHash(f.cp.body,f.cp.attestations),f.cp.hash);
});
test('NEO-247 positive full NEO-070–078 checkpoint verification HOLD only',()=>{
 const f=fixture247(),r=c78(f);hold(r);assert.deepEqual(r.candidate.position,pos(f.cp.hash));assert.deepEqual(r.candidate.ledgerPosition,pos(f.e.hash));
});
test('NEO-247 positive full NEO-070–079 historical continuity HOLD only',()=>{
 const f=fixture247(),r=h79(f);hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(f.cp.hash));assert.deepEqual(r.candidate.ledgerPosition,pos(f.e.hash));
});
test('NEO-247 NEO-078 forged checkpoint signature denied',()=>{
 const f=fixture247();f.cp.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(c78(f),'NEO_078_FORGED_CHECKPOINT_SIGNATURE');
});
test('NEO-247 NEO-078 missing independent signer denied',()=>{
 const f=fixture247();f.cp.attestations.pop();denied(c78(f),'NEO_078_ATTESTATION_QUORUM_MISSING');
});
test('NEO-247 NEO-078 external signer root substitution denied',()=>{
 const f=fixture247();f.pin.signerDigest=zero;denied(c78(f),'NEO_078_EXTERNAL_SIGNER_ROOT_MISMATCH');
});
test('NEO-247 NEO-078 checkpoint floor fork denied',()=>{const f=fixture247();f.floor.head=zero;denied(c78(f),'NEO_078_EXTERNAL_CHECKPOINT_FORK');});
test('NEO-247 NEO-078 historical commitment substitution denied',()=>{
 const f=fixture247();f.cp.body.ledgerConflictDigest=zero;denied(c78(f),'NEO_078_LEDGER_COMMITMENT_MISMATCH');
});
test('NEO-247 NEO-079 unapproved signer substitution denied',()=>{
 const f=fixture247();f.roster[0].publicKeyPem=review[0].pem;denied(h79(f),'NEO_079_UNAPPROVED_SIGNER_ROSTER_CHANGE');
});
test('NEO-247 NEO-078 independent checkpoint keys may not reuse conflict custody keys even with recomputed test pin',()=>{
 const f=fixture247();f.roster=roster082(custody);f.pin.signerDigest=root78(custody);
 denied(c78(f),'NEO_078_NONINDEPENDENT_CHECKPOINT_SIGNER');
});
