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

import * as T80 from '../src/cas-receipt-conflict-checkpoint-signer-succession.mjs';
import * as R81 from '../src/cas-receipt-conflict-checkpoint-signer-succession-register.mjs';
import * as C82 from '../src/cas-receipt-signer-succession-register-checkpoints.mjs';
import {verifyHistoricalSuccessionCheckpointWitnesses083 as history083} from '../src/cas-receipt-signer-succession-checkpoint-witness-continuity.mjs';
import * as T84 from '../src/cas-receipt-signer-succession-witness-transition.mjs';
import * as R85 from '../src/cas-receipt-signer-succession-witness-register.mjs';

// Six fresh deterministic PUBLIC test identities, not operational keys.
const next80=pair('successor-248-080'),witness82=pair('witness-248-082'),next84=pair('successor-248-084');
const p80=(b,role,id)=>bytes(['PALACO-NEO-080-CHECKPOINT-SIGNER-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.previousSignerDigest,b.proposedSignerDigest,b.action,role,id]);
const p82=(b,id)=>bytes(['PALACO-NEO-082-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const p84=(b,role,id)=>bytes(['PALACO-NEO-084-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
const attRows=a=>a.map(x=>[x.role,x.signerId,x.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
const reviewRows=()=>reviewers.map(r=>[r.role,r.reviewerId,r.status,review.find(k=>k.id===r.reviewerId).fp]).sort((a,b)=>cmp(a[0],b[0]));
const h81=e=>sha(['PALACO-NEO-081-SIGNER-SUCCESSION-PROPOSAL-LEDGER-v1',e.sequence,e.previousHash,e.proposal,e.proposal.proposedSignerDigest,attRows(e.attestations),reviewRows()]);
const h85=e=>sha(['PALACO-NEO-085-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',e.sequence,e.previousHash,e.proposal,e.proposal.proposedWitnessDigest,attRows(e.attestations),reviewRows()]);
function fixture248(){
 const f=fixture247();
 const b80={schema:'NEO-080-CHECKPOINT-SIGNER-SUCCESSION-v1',namespace,transitionId:'transition-248-080',checkpointPosition:pos(f.cp.hash),previousSignerDigest:root78(checkpointSigners),proposedSignerDigest:root78(next80),action:'PROPOSE_CHECKPOINT_SIGNER_SUCCESSION_HOLD'};
 const e81={sequence:1,previousHash:zero,proposal:b80,newRoster:roster082(next80),attestations:signedRoles(checkpointSigners,next80,'OLD_CHECKPOINT_SIGNER','NEW_CHECKPOINT_SIGNER',p80,b80),reviewers:structuredClone(reviewers)};
 e81.hash=h81(e81);
 const c081={ledger:[f.e],upstream:f.context,ledgerFloor:pos(f.e.hash),checkpoints:[f.cp],signerSnapshots:[f.roster],trustedPin:f.pin,checkpointFloor:f.floor};
 const b82={schema:'NEO-082-SIGNER-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-248-082',sequence:1,previousHash:zero,registerPosition:pos(e81.hash),registerHistoryDigest:sha(['PALACO-NEO-082-SUCCESSION-HISTORY-PREFIX-v1',[[1,b80.transitionId,e81.hash,b80.proposedSignerDigest]]]),action:'ATTEST_PROPOSAL_HISTORY_HOLD'};
 const a82=witness82.map(k=>({custodianId:k.id,signature:signed(k,p82(b82,k.id))}));
 const cp82={body:b82,attestations:a82,hash:sha(['PALACO-NEO-082-SIGNED-CHECKPOINT-ENTRY-v1',p82(b82,'checkpoint-hash').toString('base64'),a82.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
 const c085={register:[e81],upstream:c081,registerFloor:pos(e81.hash),checkpoints:[cp82],witnessSnapshots:[roster082(witness82)],externalWitnessPin:{namespace,witnessDigest:root082(witness82)},checkpointFloor:pos(cp82.hash)};
 const b84={schema:'NEO-084-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-248-084',checkpointPosition:pos(cp82.hash),registerPosition:pos(e81.hash),previousWitnessDigest:root082(witness82),proposedWitnessDigest:root082(next84),action:'PROPOSE_WITNESS_SUCCESSION_HOLD'};
 const e85={sequence:1,previousHash:zero,proposal:b84,newRoster:roster082(next84),attestations:signedRoles(witness82,next84,'OLD_WITNESS','NEW_WITNESS',p84,b84),reviewers:structuredClone(reviewers)};
 e85.hash=h85(e85);
 return structuredClone({c081,c085,e81,e85,cp82});
}
const args80=f=>{const c=f.c081;return [c.ledger,c.upstream,c.ledgerFloor,c.checkpoints,c.signerSnapshots,c.trustedPin,c.checkpointFloor];};
const args83=f=>{const c=f.c085;return [c.register,c.upstream,c.registerFloor,c.checkpoints,c.witnessSnapshots,c.externalWitnessPin,c.checkpointFloor];};
const t80=f=>T80.verifyCheckpointSignerSuccession080(...args80(f),f.e81.proposal,f.e81.newRoster,f.e81.attestations,f.e81.reviewers);
const r81=f=>R81.verifyCheckpointSignerSuccessionRegister([f.e81],f.c081,pos(f.e81.hash));
const c82=f=>{const a=args83(f);a[4]=a[4][0];return C82.verifySuccessionRegisterCheckpoints082(...a);};
const h83=f=>history083(...args83(f));
const t84=f=>T84.verifyWitnessSuccession084(...args83(f),f.e85.proposal,f.e85.newRoster,f.e85.attestations,f.e85.reviewers);
const r85=f=>R85.verifyWitnessSuccessionRegister085([f.e85],f.c085,pos(f.e85.hash));

import * as C86 from '../src/cas-receipt-signer-succession-witness-checkpoints.mjs';
import {verifyHistoricalWitnessSuccessionCheckpointSigners087 as history087} from '../src/cas-receipt-signer-succession-witness-checkpoint-continuity.mjs';
import * as T88 from '../src/cas-receipt-signer-succession-checkpoint-signer-transition.mjs';
import * as R89 from '../src/cas-receipt-signer-succession-checkpoint-signer-register.mjs';

// Independent public deterministic test identities, not real custody.
const signer86=pair('signer-250-086'),next88=pair('successor-250-088'),rival88=pair('rival-250-088');
const root86=g=>sha(['PALACO-NEO-086-INDEPENDENT-SIGNER-ROOT-v1',namespace,rows(g)]);
const p86=(b,id)=>bytes(['PALACO-NEO-086-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const h86=(b,a)=>sha(['PALACO-NEO-086-SIGNED-WITNESS-CHECKPOINT-v1',p86(b,'checkpoint-hash').toString('base64'),a.map(x=>[x.custodianId,x.signature]).sort((a,b)=>cmp(a[0],b[0]))]);
const p88=(b,role,id)=>bytes(['PALACO-NEO-088-CHECKPOINT-SIGNER-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousSignerDigest,b.proposedSignerDigest,b.action,role,id]);
const h89=e=>sha(['PALACO-NEO-089-CHECKPOINT-SIGNER-SUCCESSION-PROPOSAL-LEDGER-v1',e.sequence,e.previousHash,e.proposal,e.proposal.proposedSignerDigest,attRows(e.attestations),reviewRows()]);
function entry89(cp,group,id,sequence=1,previousHash=zero){
 const proposal={schema:'NEO-088-CHECKPOINT-SIGNER-SUCCESSION-v1',namespace,transitionId:id,checkpointPosition:pos(cp.hash),registerPosition:cp.body.registerPosition,previousSignerDigest:root86(signer86),proposedSignerDigest:root86(group),action:'PROPOSE_CHECKPOINT_SIGNER_SUCCESSION_HOLD'};
 const e={sequence,previousHash,proposal,newRoster:roster082(group),attestations:signedRoles(signer86,group,'OLD_CHECKPOINT_SIGNER','NEW_CHECKPOINT_SIGNER',p88,proposal),reviewers:structuredClone(reviewers)};
 return {...e,hash:h89(e)};
}
function fixture250(){
 const f=fixture248(),e=f.e85;
 const body={schema:'NEO-086-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-250-086',sequence:1,previousHash:zero,registerPosition:pos(e.hash),registerHistoryDigest:sha(['PALACO-NEO-086-WITNESS-SUCCESSION-PREFIX-v1',[[1,e.proposal.transitionId,e.hash,e.proposal.proposedWitnessDigest]]]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const attestations=signer86.map(k=>({custodianId:k.id,signature:signed(k,p86(body,k.id))}));
 const cp={body,attestations,hash:h86(body,attestations)};
 const context={register:[e],upstream:f.c085,registerFloor:pos(e.hash),checkpoints:[cp],signerSnapshots:[roster082(signer86)],externalSignerPin:{namespace,signerDigest:root86(signer86)},checkpointFloor:pos(cp.hash)};
 const a=entry89(cp,next88,'transition-250-a');
 return structuredClone({context,cp,a});
}
const args87=x=>{const c=x.context;return [c.register,c.upstream,c.registerFloor,c.checkpoints,c.signerSnapshots,c.externalSignerPin,c.checkpointFloor];};
const c86=x=>{const a=args87(x);a[4]=a[4][0];return C86.verifyWitnessSuccessionRegisterCheckpoints086(...a);};
const h87=x=>history087(...args87(x));
const t88=(x,e=x.a)=>T88.verifyCheckpointSignerSuccession088(...args87(x),e.proposal,e.newRoster,e.attestations,e.reviewers);
const r89=(x,entries=[x.a],floor=pos(x.a.hash))=>R89.verifyCheckpointSignerSuccessionProposalRegister089(entries,x.context,floor);
test('NEO-250 deterministic full staged fixture',()=>assert.deepEqual(fixture250(),fixture250()));
test('NEO-250 independent checkpoint root prefix payload signatures and hash match',()=>{
 const x=fixture250(),e=x.context.register[0],cp=x.cp;
 assert.equal(C86.witnessSuccessionPrefixDigest086([{sequence:1,transitionId:e.proposal.transitionId,head:e.hash,proposedWitnessDigest:e.proposal.proposedWitnessDigest}]),cp.body.registerHistoryDigest);
 assert.equal(C86.witnessSuccessionCheckpointSignerDigest086(namespace,x.context.signerSnapshots[0]),x.context.externalSignerPin.signerDigest);
 for(const [i,a] of cp.attestations.entries()){
  const p=p86(cp.body,a.custodianId);assert.deepEqual(C86.witnessSuccessionCheckpointPayload086(cp.body,a.custodianId),p);
  assert.equal(verify(null,p,signer86[i].publicKey,Buffer.from(a.signature,'base64')),true);
 }
 assert.equal(C86.witnessSuccessionCheckpointHash086(cp.body,cp.attestations),cp.hash);
});
test('NEO-250 positive 086 verifies nonempty 085 register HOLD only',()=>{
 const x=fixture250(),r=c86(x);hold(r);assert.deepEqual(r.candidate.position,pos(x.cp.hash));assert.deepEqual(r.candidate.registerPosition,x.context.registerFloor);
});
test('NEO-250 positive 087 historical signer continuity HOLD only',()=>{
 const x=fixture250(),r=h87(x);hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(x.cp.hash));
});
test('NEO-250 086 forged checkpoint signature denied',()=>{const x=fixture250();x.cp.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(c86(x),'NEO_086_FORGED_SIGNER_SIGNATURE');});
test('NEO-250 086 independent signer root substitution denied',()=>{const x=fixture250();x.context.externalSignerPin.signerDigest=zero;denied(c86(x),'NEO_086_EXTERNAL_SIGNER_PIN_MISMATCH');});
test('NEO-250 086 checkpoint floor fork denied',()=>{const x=fixture250();x.context.checkpointFloor.head=zero;denied(c86(x),'NEO_086_EXTERNAL_CHECKPOINT_FORK');});
test('NEO-250 086 historical witness keys cannot be reused even with replacement pin',()=>{
 const x=fixture250();x.context.signerSnapshots[0]=roster082(witness82);x.context.externalSignerPin.signerDigest=root86(witness82);denied(c86(x),'NEO_086_NONINDEPENDENT_SIGNER_KEY');
});
test('NEO-250 087 unapproved signer substitution denied',()=>{const x=fixture250();x.context.signerSnapshots[0][0].publicKeyPem=next88[0].pem;denied(h87(x),'NEO_087_UNAPPROVED_SIGNER_ROSTER_CHANGE');});
test('NEO-250 independent 088 role payloads and 089 ledger commitment match',()=>{
 const {a:e}=fixture250();
 for(const a of e.attestations){
  const k=[...signer86,...next88,...review].find(k=>k.id===a.signerId),p=p88(e.proposal,a.role,a.signerId);
  assert.deepEqual(T88.checkpointSignerSuccessionPayload088(e.proposal,a.role,a.signerId),p);
  assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
 }
 assert.equal(R89.checkpointSignerSuccessionProposalEntryHash089(e.sequence,e.previousHash,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
});
test('NEO-250 positive 088 resolves historically pinned NEO-071 reviewers',()=>{const x=fixture250(),r=t88(x);hold(r);assert.equal(r.candidate.proposedSignerDigest,x.a.proposal.proposedSignerDigest);});
test('NEO-250 positive nonempty 089 register replays actual 070–089 history',()=>{const x=fixture250(),r=r89(x);hold(r);assert.deepEqual(r.candidate.position,pos(x.a.hash));});
test('NEO-250 088 altered register anchor denied',()=>{const x=fixture250();x.a.proposal.registerPosition={count:1,head:zero};denied(t88(x),'NEO_088_INDEPENDENT_ANCHOR_MISMATCH');});
test('NEO-250 088 reviewer substitution denied',()=>{const x=fixture250();x.a.reviewers[0].publicKeyPem=rival88[0].pem;denied(t88(x),'NEO_088_REVIEWER_PIN_MISMATCH');});
test('NEO-250 088 forged endorsement denied',()=>{const x=fixture250();x.a.attestations[0].signature=Buffer.alloc(64).toString('base64');denied(t88(x),'NEO_088_FORGED_ATTESTATION');});
test('NEO-250 088 missing endorsement denied',()=>{const x=fixture250();x.a.attestations.pop();denied(t88(x),'NEO_088_ATTESTATION_QUORUM_MISSING');});
test('NEO-250 089 register rollback denied',()=>{const x=fixture250();denied(r89(x,[],pos(x.a.hash)),'NEO_089_REGISTER_ROLLBACK');});
test('NEO-250 089 register fork denied',()=>{const x=fixture250();denied(r89(x,[x.a],pos(zero)),'NEO_089_EXTERNAL_REGISTER_FORK');});
test('NEO-250 089 repeated signed target denied',()=>{const x=fixture250(),b=entry89(x.cp,next88,'transition-250-repeat',2,x.a.hash);hold(t88(x,b));denied(r89(x,[x.a,b],genesis),'NEO_089_DUPLICATE_SIGNED_SUCCESSION_PROPOSAL');});
test('NEO-250 089 competing signed targets quarantined',()=>{const x=fixture250(),b=entry89(x.cp,rival88,'transition-250-rival',2,x.a.hash);hold(t88(x,b));denied(r89(x,[x.a,b],genesis),'NEO_089_CONFLICTING_SIGNED_SUCCESSION_PROPOSALS_HOLD');});
