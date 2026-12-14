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
test('NEO-246 deterministic independent proposal and custody wire commitments',()=>{
 const x=fixture246();assert.deepEqual(x,fixture246());
 for(const e of [x.a,x.b]){
  for(const a of e.attestations){
   const k=[...oldWitness,...newWitness,...rival,...review].find(k=>k.id===a.signerId);
   assert.deepEqual(T74.signerTransition074Payload(e.proposal,a.role,a.signerId),p74(e.proposal,a.role,a.signerId));
   assert.equal(verify(null,p74(e.proposal,a.role,a.signerId),k.publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(R75.signerProposalRegisterEntryHash(e.sequence,e.previousHash,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
 }
 assert.equal(C76.signerTransitionConflictDigest(x.a,x.b),x.body.conflictDigest);
 for(const [i,a] of x.attestations.entries()){
  assert.deepEqual(C76.signerConflictAttestationPayload(x.body,a.custodianId),p76(x.body,a.custodianId));
  assert.equal(verify(null,p76(x.body,a.custodianId),custody[i].publicKey,Buffer.from(a.signature,'base64')),true);
 }
});
test('NEO-246 both competing transitions independently verify HOLD only',()=>{
 const x=fixture246();for(const e of [x.a,x.b]){const r=t74(x,e);hold(r);assert.equal(r.candidate.proposedRosterDigest,e.proposal.proposedRosterDigest);}
});
test('NEO-246 transition binds actual terminal checkpoint, not merely prefix floor',()=>{
 const x=fixture246();x.a.proposal.checkpointFloor=x.context.checkpointFloor;denied(t74(x),'NEO_074_INDEPENDENT_ANCHOR_MISMATCH');
});
test('NEO-246 missing transition endorsement denied',()=>{const x=fixture246();x.a.attestations.pop();denied(t74(x),'NEO_074_ATTESTATION_QUORUM_MISSING');});
test('NEO-246 forged transition endorsement denied',()=>{const x=fixture246();x.a.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(t74(x),'NEO_074_FORGED_ATTESTATION');});
test('NEO-246 substituted reviewer key denied against pinned trust',()=>{const x=fixture246();x.a.reviewers[0].publicKeyPem=custody[0].pem;denied(t74(x),'NEO_074_REVIEWER_PIN_MISMATCH');});
test('NEO-246 activation action is rejected',()=>{const x=fixture246();x.a.proposal.action='ACTIVATE';denied(t74(x),'INVALID_NEO_074_INPUT');});
test('NEO-246 nonempty proposal register verifies pinned entry HOLD only',()=>{const x=fixture246();const r=r75(x);hold(r);assert.deepEqual(r.candidate.position,pos(x.a.hash));});
test('NEO-246 repeated target with distinct IDs remains proposal-only',()=>{const x=fixture246();const e=claim(x.f,newWitness,'transition-246-repeat-target',2,x.a.hash);const r=r75(x,[x.a,e],pos(e.hash,2));hold(r);assert.equal(r.candidate.entries.length,2);});
test('NEO-246 signed competing targets cause register quarantine',()=>{const x=fixture246();denied(r75(x,[x.a,x.b],genesis),'NEO_075_CONFLICTING_SIGNED_PROPOSALS_HOLD');});
test('NEO-246 register floor rollback denied',()=>{const x=fixture246();denied(r75(x,[],pos(x.a.hash)),'NEO_075_REGISTER_ROLLBACK');});
test('NEO-246 register floor fork denied',()=>{const x=fixture246();denied(r75(x,[x.a],pos(zero)),'NEO_075_EXTERNAL_REGISTER_FORK');});
test('NEO-246 tampered register commitment denied',()=>{const x=fixture246();x.a.hash=zero;denied(r75(x,[x.a],genesis),'NEO_075_TAMPERED_REGISTER_ENTRY');});
test('NEO-246 independent conflict custody verifies HOLD only',()=>{const x=fixture246();const r=c76(x);hold(r);assert.equal(r.candidate.conflictDigest,x.body.conflictDigest);});
test('NEO-246 conflict proof is independent of claim presentation order',()=>{const x=fixture246();[x.a,x.b]=[x.b,x.a];hold(c76(x));});
test('NEO-246 same target is not a competing proposal',()=>{const x=fixture246();x.b=claim(x.f,newWitness,'transition-246-same',2,x.a.hash);denied(c76(x),'NEO_076_NOT_COMPETING_PROPOSALS');});
test('NEO-246 changed conflict commitment denied',()=>{const x=fixture246();x.body.conflictDigest=zero;denied(c76(x),'NEO_076_CONFLICT_BODY_MISMATCH');});
test('NEO-246 reviewer key cannot act as independent conflict custodian',()=>{const x=fixture246();x.trust[0].publicKeyPem=review[0].pem;denied(c76(x),'NEO_076_NONINDEPENDENT_CUSTODIAN');});
test('NEO-246 external custody pin substitution denied',()=>{const x=fixture246();x.pin.custodianKeysDigest=zero;denied(c76(x),'NEO_076_EXTERNAL_CUSTODY_PIN_MISMATCH');});
test('NEO-246 missing custody signature denied',()=>{const x=fixture246();x.attestations.pop();denied(c76(x),'NEO_076_ATTESTATION_QUORUM_MISSING');});
test('NEO-246 forged custody signature denied',()=>{const x=fixture246();x.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(c76(x),'NEO_076_FORGED_CUSTODY_ATTESTATION');});
