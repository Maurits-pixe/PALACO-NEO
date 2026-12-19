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

import * as C90 from '../src/cas-receipt-signer-succession-checkpoint-signer-checkpoints.mjs';
import {verifyHistoricalCheckpointSignerSuccessionWitnesses091 as history091} from '../src/cas-receipt-signer-succession-checkpoint-signer-witness-continuity.mjs';
import * as T92 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition.mjs';
import * as R93 from '../src/cas-receipt-signer-succession-checkpoint-witness-register.mjs';
import * as C94 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses095 as history095} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity.mjs';

// Six fresh deterministic PUBLIC test keys; never production custody.
const witness90=pair('witness-251-090'),next92=pair('successor-251-092'),witness94=pair('witness-251-094');
const root251=(v,g)=>sha(['PALACO-NEO-'+v+'-INDEPENDENT-WITNESS-ROOT-v1',namespace,rows(g)]);
const p251=(v,b,id)=>bytes(['PALACO-NEO-'+v+'-'+(v==='090'?'SIGNER':'WITNESS')+'-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
function cp251(v,g,e,digest){
 const kind=v==='090'?'SIGNER':'WITNESS';
 const body={schema:'NEO-'+v+'-'+kind+'-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-251-'+v,sequence:1,previousHash:zero,registerPosition:pos(e.hash),registerHistoryDigest:sha(['PALACO-NEO-'+v+'-'+kind+'-SUCCESSION-PREFIX-v1',[[1,e.proposal.transitionId,e.hash,digest]]]),action:'ATTEST_'+kind+'_PROPOSAL_HISTORY_HOLD'};
 const attestations=g.map(k=>({custodianId:k.id,signature:signed(k,p251(v,body,k.id))}));
 return {body,attestations,hash:sha(['PALACO-NEO-'+v+'-SIGNED-CHECKPOINT-v1',p251(v,body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
}
const p92=(b,role,id)=>bytes(['PALACO-NEO-092-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
function fixture251(){
 const x=fixture250();
 const cp90=cp251('090',witness90,x.a,x.a.proposal.proposedSignerDigest);
 const c093={register:[x.a],upstream:x.context,registerFloor:pos(x.a.hash),checkpoints:[cp90],witnessSnapshots:[roster082(witness90)],externalWitnessPin:{namespace,witnessDigest:root251('090',witness90)},checkpointFloor:pos(cp90.hash)};
 const proposal={schema:'NEO-092-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-251-092',checkpointPosition:pos(cp90.hash),registerPosition:pos(x.a.hash),previousWitnessDigest:root251('090',witness90),proposedWitnessDigest:root251('090',next92),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
 const attestations=signedRoles(witness90,next92,'OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS',p92,proposal);
 const e93={sequence:1,previousHash:zero,proposal,newRoster:roster082(next92),attestations,reviewers:structuredClone(reviewers),hash:sha(['PALACO-NEO-093-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,proposal.proposedWitnessDigest,attRows(attestations),reviewRows()])};
 const cp94=cp251('094',witness94,e93,e93.proposal.proposedWitnessDigest);
 return structuredClone({c093,e93,cp90,cp94,roster94:roster082(witness94),pin94:{namespace,witnessDigest:root251('094',witness94)}});
}
const args91=f=>{const c=f.c093;return [c.register,c.upstream,c.registerFloor,c.checkpoints,c.witnessSnapshots,c.externalWitnessPin,c.checkpointFloor];};
const args95=f=>[[f.e93],f.c093,pos(f.e93.hash),[f.cp94],[f.roster94],f.pin94,pos(f.cp94.hash)];
const single251=a=>{a[4]=a[4][0];return a;};
const t92=f=>T92.verifyCheckpointWitnessSuccession092(...args91(f),f.e93.proposal,f.e93.newRoster,f.e93.attestations,f.e93.reviewers);
const r93=(f,floor=pos(f.e93.hash))=>R93.verifyCheckpointWitnessSuccessionProposalRegister093([f.e93],f.c093,floor);

import * as T96 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-096.mjs';
import * as R97 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-097.mjs';
import * as C98 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-098.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses099 as history099} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-099.mjs';

// Public deterministic test identities, distinct from all earlier rosters.
const next96=pair('successor-252-096'),rival96=pair('rival-252-096'),witness98=pair('witness-252-098');
const p96=(b,role,id)=>bytes(['PALACO-NEO-096-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
const h97=e=>sha(['PALACO-NEO-097-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',e.sequence,e.previousHash,e.proposal,e.proposal.proposedWitnessDigest,attRows(e.attestations),reviewRows()]);
function entry97(f,g,id,sequence=1,previousHash=zero){
 const proposal={schema:'NEO-096-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:id,checkpointPosition:pos(f.cp94.hash),registerPosition:pos(f.e93.hash),previousWitnessDigest:root251('094',witness94),proposedWitnessDigest:root251('094',g),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
 const e={sequence,previousHash,proposal,newRoster:roster082(g),attestations:signedRoles(witness94,g,'OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS',p96,proposal),reviewers:structuredClone(reviewers)};
 return {...e,hash:h97(e)};
}
function fixture252(){
 const f=fixture251();
 const context={register:[f.e93],upstream:f.c093,registerFloor:pos(f.e93.hash),checkpoints:[f.cp94],witnessSnapshots:[f.roster94],externalWitnessPin:f.pin94,checkpointFloor:pos(f.cp94.hash)};
 const e=entry97(f,next96,'transition-252-a');
 const cp=cp251('098',witness98,e,e.proposal.proposedWitnessDigest);
 return structuredClone({f,context,e,cp,roster:roster082(witness98),pin:{namespace,witnessDigest:root251('098',witness98)}});
}
const t96=(x,e=x.e)=>T96.verifyCheckpointWitnessSuccession096(...args95(x.f),e.proposal,e.newRoster,e.attestations,e.reviewers);
const r97=(x,entries=[x.e],floor=pos(x.e.hash))=>R97.verifyCheckpointWitnessSuccessionProposalRegister097(entries,x.context,floor);
const c98=(x,floor=pos(x.cp.hash))=>C98.verifyCheckpointWitnessSuccessionCheckpoints098([x.e],x.context,pos(x.e.hash),[x.cp],x.roster,x.pin,floor);
const h99=x=>history099([x.e],x.context,pos(x.e.hash),[x.cp],[x.roster],x.pin,pos(x.cp.hash));

import * as C102 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-102.mjs';
import * as C106 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-106.mjs';
import * as C110 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-110.mjs';
import * as C114 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-114.mjs';
import * as C118 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-118.mjs';
import * as C122 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-122.mjs';
import * as C126 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-126.mjs';
import * as C130 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-130.mjs';
import * as C134 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-134.mjs';
import * as C138 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-138.mjs';
import * as C142 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';
import * as C146 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-146.mjs';
import * as C150 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-150.mjs';
import * as C154 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-154.mjs';
import * as C158 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-158.mjs';
import * as C162 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-162.mjs';
import * as C166 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-166.mjs';
import * as C170 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-170.mjs';
import * as C174 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-174.mjs';
import * as C178 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-178.mjs';
import * as C182 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-182.mjs';
import * as C186 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-186.mjs';
import * as C190 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-190.mjs';
import * as C194 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-194.mjs';
import * as C198 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-198.mjs';
import * as C202 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-202.mjs';
import * as C206 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import * as C210 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import * as H103 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-103.mjs';
import * as H107 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-107.mjs';
import * as H111 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-111.mjs';
import * as H115 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-115.mjs';
import * as H119 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-119.mjs';
import * as H123 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-123.mjs';
import * as H127 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-127.mjs';
import * as H131 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-131.mjs';
import * as H135 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-135.mjs';
import * as H139 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-139.mjs';
import * as H143 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-143.mjs';
import * as H147 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-147.mjs';
import * as H151 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-151.mjs';
import * as H155 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-155.mjs';
import * as H159 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-159.mjs';
import * as H163 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-163.mjs';
import * as H167 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-167.mjs';
import * as H171 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-171.mjs';
import * as H175 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-175.mjs';
import * as H179 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-179.mjs';
import * as H183 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-183.mjs';
import * as H187 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-187.mjs';
import * as H191 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-191.mjs';
import * as H195 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-195.mjs';
import * as H199 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-199.mjs';
import * as H203 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-203.mjs';
import * as H207 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';
import * as H211 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
import * as T100 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-100.mjs';
import * as T104 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-104.mjs';
import * as T108 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-108.mjs';
import * as T112 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-112.mjs';
import * as T116 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-116.mjs';
import * as T120 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-120.mjs';
import * as T124 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-124.mjs';
import * as T128 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-128.mjs';
import * as T132 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-132.mjs';
import * as T136 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-136.mjs';
import * as T140 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-140.mjs';
import * as T144 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-144.mjs';
import * as T148 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-148.mjs';
import * as T152 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-152.mjs';
import * as T156 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-156.mjs';
import * as T160 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-160.mjs';
import * as T164 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-164.mjs';
import * as T168 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-168.mjs';
import * as T172 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-172.mjs';
import * as T176 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-176.mjs';
import * as T180 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-180.mjs';
import * as T184 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-184.mjs';
import * as T188 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-188.mjs';
import * as T192 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-192.mjs';
import * as T196 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-196.mjs';
import * as T200 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-200.mjs';
import * as T204 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-204.mjs';
import * as T208 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import * as R101 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-101.mjs';
import * as R105 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-105.mjs';
import * as R109 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-109.mjs';
import * as R113 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-113.mjs';
import * as R117 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-117.mjs';
import * as R121 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-121.mjs';
import * as R125 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-125.mjs';
import * as R129 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-129.mjs';
import * as R133 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-133.mjs';
import * as R137 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-137.mjs';
import * as R141 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-141.mjs';
import * as R145 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-145.mjs';
import * as R149 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-149.mjs';
import * as R153 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-153.mjs';
import * as R157 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-157.mjs';
import * as R161 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-161.mjs';
import * as R165 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-165.mjs';
import * as R169 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-169.mjs';
import * as R173 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-173.mjs';
import * as R177 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-177.mjs';
import * as R181 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-181.mjs';
import * as R185 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-185.mjs';
import * as R189 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-189.mjs';
import * as R193 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-193.mjs';
import * as R197 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-197.mjs';
import * as R201 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-201.mjs';
import * as R205 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';
import * as R209 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
const versions253=[98,102,106,110,114,118,122,126,130,134,138,142,146,150,154,158,162,166,170,174,178,182,186,190,194,198,202,206,210];
const checkpoints253={98:C98,102:C102,106:C106,110:C110,114:C114,118:C118,122:C122,126:C126,130:C130,134:C134,138:C138,142:C142,146:C146,150:C150,154:C154,158:C158,162:C162,166:C166,170:C170,174:C174,178:C178,182:C182,186:C186,190:C190,194:C194,198:C198,202:C202,206:C206,210:C210};
const histories253={98:history099,102:H103.verifyHistoricalCheckpointWitnessSuccessionWitnesses103,106:H107.verifyHistoricalCheckpointWitnessSuccessionWitnesses107,110:H111.verifyHistoricalCheckpointWitnessSuccessionWitnesses111,114:H115.verifyHistoricalCheckpointWitnessSuccessionWitnesses115,118:H119.verifyHistoricalCheckpointWitnessSuccessionWitnesses119,122:H123.verifyHistoricalCheckpointWitnessSuccessionWitnesses123,126:H127.verifyHistoricalCheckpointWitnessSuccessionWitnesses127,130:H131.verifyHistoricalCheckpointWitnessSuccessionWitnesses131,134:H135.verifyHistoricalCheckpointWitnessSuccessionWitnesses135,138:H139.verifyHistoricalCheckpointWitnessSuccessionWitnesses139,142:H143.verifyHistoricalCheckpointWitnessSuccessionWitnesses143,146:H147.verifyHistoricalCheckpointWitnessSuccessionWitnesses147,150:H151.verifyHistoricalCheckpointWitnessSuccessionWitnesses151,154:H155.verifyHistoricalCheckpointWitnessSuccessionWitnesses155,158:H159.verifyHistoricalCheckpointWitnessSuccessionWitnesses159,162:H163.verifyHistoricalCheckpointWitnessSuccessionWitnesses163,166:H167.verifyHistoricalCheckpointWitnessSuccessionWitnesses167,170:H171.verifyHistoricalCheckpointWitnessSuccessionWitnesses171,174:H175.verifyHistoricalCheckpointWitnessSuccessionWitnesses175,178:H179.verifyHistoricalCheckpointWitnessSuccessionWitnesses179,182:H183.verifyHistoricalCheckpointWitnessSuccessionWitnesses183,186:H187.verifyHistoricalCheckpointWitnessSuccessionWitnesses187,190:H191.verifyHistoricalCheckpointWitnessSuccessionWitnesses191,194:H195.verifyHistoricalCheckpointWitnessSuccessionWitnesses195,198:H199.verifyHistoricalCheckpointWitnessSuccessionWitnesses199,202:H203.verifyHistoricalCheckpointWitnessSuccessionWitnesses203,206:H207.verifyHistoricalCheckpointWitnessSuccessionWitnesses207,210:H211.verifyHistoricalCheckpointWitnessSuccessionWitnesses211};
const transitions253={100:T100,104:T104,108:T108,112:T112,116:T116,120:T120,124:T124,128:T128,132:T132,136:T136,140:T140,144:T144,148:T148,152:T152,156:T156,160:T160,164:T164,168:T168,172:T172,176:T176,180:T180,184:T184,188:T188,192:T192,196:T196,200:T200,204:T204,208:T208};
const registers253={101:R101,105:R105,109:R109,113:R113,117:R117,121:R121,125:R125,129:R129,133:R133,137:R137,141:R141,145:R145,149:R149,153:R153,157:R157,161:R161,165:R165,169:R169,173:R173,177:R177,181:R181,185:R185,189:R189,193:R193,197:R197,201:R201,205:R205,209:R209};

import {performance} from 'node:perf_hooks';
const fmt253=v=>String(v).padStart(3,'0');
const root253=(v,g)=>sha(['PALACO-NEO-'+fmt253(v)+'-INDEPENDENT-WITNESS-ROOT-v1',namespace,rows(g)]);
const p253=(v,b,id)=>bytes(['PALACO-NEO-'+fmt253(v)+'-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const tr253=(v,b,role,id)=>bytes(['PALACO-NEO-'+fmt253(v)+'-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
function compile253(){
 const f=fixture252(),layers=[],fingerprints=[];
 let entries=[f.e],context=f.context,floor=pos(f.e.hash);
 for(const v of versions253){
  const old=v===98?witness98:pair('neo253-witness-'+v);
  if(v!==98)fingerprints.push(...old.map(k=>k.fp));
  const e=entries[0],prior={sequence:1,transitionId:e.proposal.transitionId,head:e.hash,proposedWitnessDigest:e.proposal.proposedWitnessDigest};
  const body={schema:'NEO-'+fmt253(v)+'-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-253-'+v,sequence:1,previousHash:zero,registerPosition:pos(e.hash),registerHistoryDigest:sha(['PALACO-NEO-'+fmt253(v)+'-WITNESS-SUCCESSION-PREFIX-v1',[[1,prior.transitionId,prior.head,prior.proposedWitnessDigest]]]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
  const a=old.map(k=>({custodianId:k.id,signature:signed(k,p253(v,body,k.id))}));
  const cp=v===98?f.cp:{body,attestations:a,hash:sha(['PALACO-NEO-'+fmt253(v)+'-SIGNED-CHECKPOINT-v1',p253(v,body,'checkpoint-hash').toString('base64'),a.map(x=>[x.custodianId,x.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
  const layer={v,prior,entries,context,floor,cp,roster:roster082(old),pin:{namespace,witnessDigest:root253(v,old)},old};
  layers.push(layer);
  if(v===210)break;
  const t=v+2,r=v+3,next=pair('neo253-successor-'+t);
  fingerprints.push(...next.map(k=>k.fp));
  const proposal={schema:'NEO-'+fmt253(t)+'-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-253-'+t,checkpointPosition:pos(cp.hash),registerPosition:pos(e.hash),previousWitnessDigest:root253(v,old),proposedWitnessDigest:root253(v,next),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
  // Preserve actual original reviewer identities; explicit pins are separate copies.
  const attestations=signedRoles(old,next,'OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS',(b,role,id)=>tr253(t,b,role,id),proposal);
  const entry={sequence:1,previousHash:zero,proposal,newRoster:roster082(next),attestations,reviewers:structuredClone(reviewers),hash:sha(['PALACO-NEO-'+fmt253(r)+'-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,root253(v,next),attRows(attestations),reviewRows()])};
  context={register:entries,upstream:context,registerFloor:floor,checkpoints:[cp],witnessSnapshots:[layer.roster],externalWitnessPin:layer.pin,checkpointFloor:pos(cp.hash)};
  if(r>=133)context.trustedReviewers=structuredClone(reviewers);
  Object.assign(layer,{entry,nextContext:context,keys:[...old,...next,...review]});
  entries=[entry];floor=pos(entry.hash);
 }
 return {layers,fingerprints};
}
const compiled253=compile253();
const args253=l=>[l.entries,l.context,l.floor,[l.cp],[l.roster],l.pin,pos(l.cp.hash)];
const run253=l=>histories253[l.v](...args253(l));
const budget253=/(?:^|_)NEO_(?:219_TOTAL_(?:SCANS|FIELDS|PARSES|BYTES)_LIMIT|220_SIGNATURE_LIMIT|230_(?:TOTAL_PREFLIGHT_(?:FIELDS|BYTES)|PREFLIGHT_(?:FIELDS|BYTES|DEPTH|ARRAY))_LIMIT|232_(?:TOTAL_)?(?:EXPANDED_WORK|SERIALIZATION_BYTES)_LIMIT|233_(?:TOTAL_RUNTIME_(?:BYTES|CALLS)|RUNTIME_(?:BYTES|WORK))_LIMIT|218_KEY_(?:BYTES|PARSE)_LIMIT|213_HISTORY_SCAN_LIMIT|\d{3}_HISTORY_SCAN_LIMIT)$/;
test('NEO-253 all 29 checkpoint generations link to actual nonempty NEO-097 foundation',()=>{
 const {layers,fingerprints}=compiled253;
 assert.equal(layers.length,29);assert.equal(fingerprints.length,112);assert.equal(new Set(fingerprints).size,112);
 assert.equal(layers[0].entries.length,1);assert.equal(layers[0].entries[0].hash,layers[0].cp.body.registerPosition.head);
 assert.equal(layers.reduce((n,l)=>n+l.cp.attestations.length+(l.entry?.attestations.length??0),0),226);
 for(let i=1;i<layers.length;i++){
  const prev=layers[i-1],cur=layers[i];
  assert.equal(cur.entries[0].hash,prev.entry.hash);
  assert.equal(cur.cp.body.registerPosition.head,prev.entry.hash);
  assert.equal(cur.context.checkpointFloor.head,prev.cp.hash);
  assert.equal(Object.hasOwn(cur.context,'trustedReviewers'),cur.v-1>=133);
 }
});
test('NEO-253 every checkpoint and successor commitment and native signature matches actual helpers',()=>{
 for(const l of compiled253.layers){
  const v=l.v,m=checkpoints253[v],t=v+2,r=v+3;
  assert.equal(m['checkpointWitnessSuccessionWitnessDigest'+fmt253(v)](namespace,l.roster),l.pin.witnessDigest);
  assert.equal(m['checkpointWitnessSuccessionPrefixDigest'+fmt253(v)]([l.prior]),l.cp.body.registerHistoryDigest);
  for(const a of l.cp.attestations){
   const p=p253(v,l.cp.body,a.custodianId),k=l.old.find(k=>k.id===a.custodianId);
   assert.deepEqual(m['checkpointWitnessSuccessionPayload'+fmt253(v)](l.cp.body,a.custodianId),p);
   assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(m['checkpointWitnessSuccessionHash'+fmt253(v)](l.cp.body,l.cp.attestations),l.cp.hash);
  if(l.entry){
   const e=l.entry;
   for(const a of e.attestations){
    const p=tr253(t,e.proposal,a.role,a.signerId),k=l.keys.find(k=>k.id===a.signerId);
    assert.deepEqual(transitions253[t]['checkpointWitnessSuccessionPayload'+fmt253(t)](e.proposal,a.role,a.signerId),p);
    assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
   }
   assert.equal(registers253[r]['checkpointWitnessSuccessionProposalEntryHash'+fmt253(r)](1,zero,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
  }
 }
});
test('NEO-253 first new successor and checkpoint 102 replay full foundation HOLD only',()=>{
 const l=compiled253.layers.find(x=>x.v===102),r=run253(l);hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(l.cp.hash));
});
test('NEO-253 terminal 210 signed envelope remains evidence only',()=>{
 const l=compiled253.layers.at(-1),r=checkpoints253[210].verifyCheckpointWitnessEnvelope210(l.cp,l.roster,l.pin);
 hold(r);assert.equal(r.candidate,null);
});
test('NEO-253 full historical capacity staircase distinguishes explicit resource denial from other failure',t=>{
 const results=[],unexpected=[];
 for(const v of [98,102,110,126,130,134,150,170,190,210]){
  const l=compiled253.layers.find(x=>x.v===v),start=performance.now(),r=run253(l),ms=performance.now()-start;
  const result={version:v+1,generations:(v-94)/4+1,ms,ok:r.ok,reason:r.reason};
  results.push(result);t.diagnostic('NEO253_REPLAY_STEP '+JSON.stringify(result));
  assert.equal(r.authorized,false);
  if(r.ok)assert.deepEqual(r.candidate.checkpointPosition,pos(l.cp.hash));
  else {
   assert.equal(r.candidate,null);
   if(v<=102||!budget253.test(r.reason))unexpected.push(result);
  }
 }
 t.diagnostic('NEO253_FULL_REPLAY_CAPACITY '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,results}));
 assert.deepEqual(unexpected,[],'unexpected verification failures (not accepted as capacity results)');
});
// NEO-254: strengthen the unified compiler audit without duplicating its fixture.
 const layer254=v=>compiled253.layers.find(l=>l.v===v);
 const freshArgs254=()=>structuredClone(args253(layer254(102)));
 const replay254=a=>histories253[102](...a);
 test('NEO-254 every generalized active and proposed key is distinct from historical foundation identities',()=>{
  const baseKeys=[...custodians.flat(),...review,...oldWitness,...newWitness,...rival,...custody,...checkpointSigners,...next80,...witness82,...next84,...signer86,...next88,...witness90,...next92,...witness94,...next96,...witness98].map(k=>k.fp);
  assert.equal(new Set(baseKeys).size,baseKeys.length);
  const fresh=compiled253.fingerprints;
  assert.equal(new Set([...baseKeys,...fresh]).size,baseKeys.length+fresh.length);
 });
 test('NEO-254 every modern reviewer pin is a separate copy of the historical trust',()=>{
  const pins=[];
  for(const l of compiled253.layers){
   if(!l.entry||l.v+3<133)continue;
   const pin=l.nextContext.trustedReviewers;
   assert.deepEqual(pin,reviewers);assert.notEqual(pin,l.entry.reviewers);
   for(let i=0;i<pin.length;i++)assert.notEqual(pin[i],l.entry.reviewers[i]);
   pins.push(pin);
  }
  assert.equal(pins.length,20);assert.equal(new Set(pins).size,pins.length);
 });
 test('NEO-254 every generalized checkpoint preserves exact independent floor and predecessor roster',()=>{
  for(const l of compiled253.layers){
   assert.deepEqual(l.floor,pos(l.entries[0].hash));
   assert.deepEqual(l.cp.body.registerPosition,l.floor);
   if(!l.entry)continue;
   assert.deepEqual(l.nextContext.registerFloor,l.floor);
   assert.deepEqual(l.nextContext.checkpointFloor,pos(l.cp.hash));
   assert.deepEqual(l.nextContext.externalWitnessPin,l.pin);
   assert.deepEqual(l.nextContext.witnessSnapshots,[l.roster]);
   assert.deepEqual(l.entry.proposal.previousWitnessDigest,l.pin.witnessDigest);
  }
 });
 test('NEO-254 first additional continuity layer rejects forged checkpoint signature',()=>{
  const a=freshArgs254();a[3][0].attestations[0].signature=Buffer.alloc(64).toString('base64');
  denied(replay254(a),'NEO_102_NEO_102_FORGED_WITNESS_SIGNATURE');
 });
 test('NEO-254 first additional continuity layer rejects independent checkpoint floor fork',()=>{
  const a=freshArgs254();a[6].head=zero;
  denied(replay254(a),'NEO_102_NEO_102_EXTERNAL_CHECKPOINT_FORK');
 });
 test('NEO-254 first additional continuity layer rechecks original signed successor',()=>{
  const a=freshArgs254();a[0][0].attestations[0].signature=Buffer.alloc(64).toString('base64');
  const r=replay254(a);assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
  assert.match(r.reason,/NEO_100_FORGED_ATTESTATION$/);
 });
 test('NEO-254 rejected independent input does not poison original fixture or next verification scope',()=>{
  const a=freshArgs254();a[5].witnessDigest=zero;
  denied(replay254(a),'NEO_103_UNAPPROVED_WITNESS_ROSTER_CHANGE');
  const l=layer254(102),r=run253(l);hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(l.cp.hash));
 });


// NEO-255: complementary custody anchor and aggregate budget assurance.
import {withHistoricalScanBudget as scope255,scanHistoricalWitnessKeys as scan255,verifyBudgetedHistoricalSignature as budgetVerify255} from '../src/historical-witness-key-separation.mjs';
const replacement255=pair('replacement-custody-255');
const aggregate255=/^NEO_(?:219_TOTAL_(?:SCANS|FIELDS|PARSES|BYTES)_LIMIT|220_SIGNATURE_LIMIT|230_TOTAL_PREFLIGHT_(?:FIELDS|BYTES)_LIMIT|232_TOTAL_(?:EXPANDED_WORK|SERIALIZATION_BYTES)_LIMIT|233_TOTAL_RUNTIME_(?:BYTES|CALLS)_LIMIT)$/;
function replace255(){
 const f=fixture247(),e=f.e,oldLedgerFloor=pos(e.hash),oldCheckpointFloor=structuredClone(f.floor);
 e.custodianTrust=roster082(replacement255);
 e.independentCustodyPin={namespace,custodianKeysDigest:sha(['PALACO-NEO-076-INDEPENDENT-CONFLICT-CUSTODIANS-v1',namespace,rows(replacement255)])};
 e.attestations=replacement255.map(k=>({custodianId:k.id,signature:signed(k,p76(e.body,k.id))}));
 e.hash=sha(['PALACO-NEO-077-INDEPENDENT-CONFLICT-CUSTODY-LEDGER-v1',e.sequence,e.previousHash,e.body,[e.first.hash,e.second.hash].sort(),replacement255.map(k=>[k.id,k.fp,'ACTIVE']).sort((a,b)=>cmp(a[0],b[0])),e.attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0])),namespace,e.independentCustodyPin.custodianKeysDigest]);
 const b=f.cp.body;b.ledgerPosition=pos(e.hash);b.ledgerConflictDigest=sha(['PALACO-NEO-078-COVERED-CONFLICT-PREFIX-v1',[[e.body.conflictDigest,e.hash]]]);
 f.cp.attestations=checkpointSigners.map(k=>({custodianId:k.id,signature:signed(k,p78(b,k.id))}));
 f.cp.hash=h78(b,f.cp.attestations);
 return {f,oldLedgerFloor,oldCheckpointFloor};
}
const checkpoint255=(f,ledgerFloor,checkpointFloor)=>C78.verifyConflictCustodyCheckpoints([f.e],f.context,ledgerFloor,[f.cp],f.roster,f.pin,checkpointFloor);
test('NEO-255 fully reissued custody and checkpoint commitments cannot replace original ledger floor',()=>{
 const {f,oldLedgerFloor}=replace255();assert.notEqual(f.e.hash,oldLedgerFloor.head);
 denied(checkpoint255(f,oldLedgerFloor,genesis),'NEO_077_NEO_077_EXTERNAL_LEDGER_FORK');
});
test('NEO-255 original external checkpoint floor independently rejects fully reissued history',()=>{
 const {f,oldCheckpointFloor}=replace255();assert.notEqual(f.cp.hash,oldCheckpointFloor.head);
 denied(checkpoint255(f,genesis,oldCheckpointFloor),'NEO_078_EXTERNAL_CHECKPOINT_FORK');
});
test('NEO-255 reissued test evidence without either old floor remains HOLD only',()=>{
 const {f}=replace255(),r=checkpoint255(f,genesis,genesis);hold(r);assert.deepEqual(r.candidate.position,pos(f.cp.hash));
});
test('NEO-255 exact cumulative 128 scan boundary remains sticky across nested scopes',()=>{
 const roster=roster082(checkpointSigners),result=scope255(()=>{
  for(let i=0;i<128;i++)hold(scope255(()=>scan255(78,roster,{},[])));
  denied(scan255(78,roster,{},[]),'NEO_219_TOTAL_SCANS_LIMIT');
  let entered=false;
  denied(scope255(()=>{entered=true;return {ok:true};}),'NEO_219_TOTAL_SCANS_LIMIT');
  assert.equal(entered,false);
  const k=checkpointSigners[0],msg=Buffer.from('neo255-budget');
  assert.equal(budgetVerify255(null,msg,k.publicKey,sign(null,msg,k.privateKey)),false);
  return {ok:true,authorized:false,candidate:null};
 });
 denied(result,'NEO_219_TOTAL_SCANS_LIMIT');hold(scope255(()=>scan255(78,roster,{},[])));
});
test('NEO-255 repeated actual 079 replay consumes one aggregate budget, new independent scope recovers',t=>{
 const f=fixture247(),start=performance.now();let accepted=0,terminal=null;
 const result=scope255(()=>{
  for(let i=0;i<129;i++){
   const r=h79(f);
   if(!r.ok){terminal=r;break;}
   hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(f.cp.hash));accepted++;
  }
  assert.ok(accepted>0&&accepted<=128);assert.ok(terminal);
  assert.match(terminal.reason,/^NEO_078_NEO_/);
  assert.match(terminal.reason.slice('NEO_078_'.length),aggregate255);assert.equal(terminal.authorized,false);assert.equal(terminal.candidate,null);
  denied(h79(f),terminal.reason);
  return terminal;
 });
 assert.ok(terminal);denied(result,terminal.reason.slice('NEO_078_'.length));
 const elapsedMs=performance.now()-start;
 const fresh=h79(f);hold(fresh);assert.deepEqual(fresh.candidate.checkpointPosition,pos(f.cp.hash));
 t.diagnostic('NEO255_SHARED_REPLAY_BUDGET '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,accepted,reason:result.reason,elapsedMs,freshScopeAccepted:true}));
});

// NEO-256: verify the exact historical NEO-128 reviewer boundary.
function args256(){
 const l=layer254(126),e=l.entry;
 return structuredClone([...args253(l),e.proposal,e.newRoster,e.attestations,e.reviewers]);
}
test('NEO-256 NEO-128 resolves the original NEO-071 reviewers through exactly twelve links',()=>{
 const a=args256();let ancestor=a[1];
 for(let i=0;i<12;i++){assert.ok(ancestor.upstream);ancestor=ancestor.upstream;}
 assert.deepEqual(ancestor.historyTrust.reviewerTrust,reviewers);
 const r=T128.verifyCheckpointWitnessSuccession128(...a);hold(r);
 assert.equal(r.candidate.proposedWitnessDigest,a[7].proposedWitnessDigest);
});
test('NEO-256 NEO-128 denies a replacement reviewer after authentic upstream replay',()=>{
 const a=args256();a[10][0].publicKeyPem=rival96[0].pem;
 denied(T128.verifyCheckpointWitnessSuccession128(...a),'NEO_128_REVIEWER_PIN_MISMATCH');
});


// NEO-257: independently signed reviewer substitution across the legacy/explicit boundary.
const replacement257=pair('replacement-reviewer-257')[0];
function transitionArgs257(v){
 const l=layer254(v-2),e=l.entry;
 const a=structuredClone([...args253(l),e.proposal,e.newRoster,e.attestations,e.reviewers]);
 if(v>=132)a.push(structuredClone(l.nextContext.trustedReviewers));
 return a;
}
function replaceOwner257(a,v){
 const owner=a[10].find(r=>r.role==='OWNER');
 const endorsement=a[9].find(r=>r.role==='OWNER');
 owner.publicKeyPem=replacement257.pem;
 const payload=tr253(v,a[7],'OWNER',owner.reviewerId);
 endorsement.signature=signed(replacement257,payload);
 assert.equal(verify(null,payload,replacement257.publicKey,Buffer.from(endorsement.signature,'base64')),true);
}
test('NEO-257 legacy 128 rejects cryptographically valid replacement reviewer endorsement',()=>{
 const a=transitionArgs257(128);replaceOwner257(a,128);
 denied(T128.verifyCheckpointWitnessSuccession128(...a),'NEO_128_REVIEWER_PIN_MISMATCH');
});
test('NEO-257 nonempty register 129 and continuity 131 positively replay repaired historical trust',()=>{
 const l=layer254(126),e=l.entry;
 const r=R129.verifyCheckpointWitnessSuccessionProposalRegister129([e],l.nextContext,pos(e.hash));
 hold(r);assert.deepEqual(r.candidate.position,pos(e.hash));
 const next=layer254(130),h=run253(next);hold(h);assert.deepEqual(h.candidate.checkpointPosition,pos(next.cp.hash));
});
test('NEO-257 explicit 132 reviewer pin verifies after the repaired legacy transition',()=>{
 const a=transitionArgs257(132);
 assert.deepEqual(a[10],a[11]);assert.notEqual(a[10],a[11]);
 const r=T132.verifyCheckpointWitnessSuccession132(...a);hold(r);
 assert.equal(r.candidate.proposedWitnessDigest,a[7].proposedWitnessDigest);
});
test('NEO-257 explicit 132 pin rejects valid replacement endorsement without changing pinned trust',()=>{
 const a=transitionArgs257(132),pin=structuredClone(a[11]);
 replaceOwner257(a,132);assert.deepEqual(a[11],pin);
 denied(T132.verifyCheckpointWitnessSuccession132(...a),'NEO_132_REVIEWER_PIN_MISMATCH');
});
test('NEO-257 modern 135 continuity positively verifies the first explicit reviewer register',()=>{
 const l=layer254(134),r=run253(l);hold(r);assert.deepEqual(r.candidate.checkpointPosition,pos(l.cp.hash));
});

// NEO-258: mandatory terminal acceptance and independently signed tampering.
const terminal258=()=>structuredClone(args253(layer254(210)));
const replay258=a=>H211.verifyHistoricalCheckpointWitnessSuccessionWitnesses211(...a);
function signTerminal258(a,group){
 const cp=a[3][0],b=cp.body;
 cp.attestations=group.map(k=>({custodianId:k.id,signature:signed(k,p253(210,b,k.id))}));
 cp.hash=sha(['PALACO-NEO-210-SIGNED-CHECKPOINT-v1',p253(210,b,'checkpoint-hash').toString('base64'),cp.attestations.map(x=>[x.custodianId,x.signature]).sort((a,b)=>cmp(a[0],b[0]))]);
 for(const [i,s] of cp.attestations.entries())assert.equal(verify(null,p253(210,b,s.custodianId),group[i].publicKey,Buffer.from(s.signature,'base64')),true);
}
test('NEO-258 terminal 211 full positive replay is mandatory, not a budget-denial substitute',()=>{
 const a=terminal258(),r=replay258(a);hold(r);
 assert.deepEqual(r.candidate.checkpointPosition,a[6]);assert.deepEqual(r.candidate.registerPosition,a[2]);
 assert.equal(r.candidate.witnessDigest,a[5].witnessDigest);assert.ok(Object.isFrozen(r.candidate));
});
test('NEO-258 terminal 211 rejects re-signed checkpoint with altered historical register commitment',()=>{
 const a=terminal258(),group=layer254(210).old;
 a[3][0].body.registerHistoryDigest=zero;signTerminal258(a,group);
 hold(C210.verifyCheckpointWitnessEnvelope210(a[3][0],a[4][0],a[5]));
 denied(replay258(a),'NEO_210_NEO_210_REGISTER_COMMITMENT_MISMATCH');
});
test('NEO-258 terminal 211 rejects valid replacement witness roster against original pin',()=>{
 const a=terminal258(),group=pair('replacement-terminal-258');
 a[4][0]=roster082(group);signTerminal258(a,group);
 denied(replay258(a),'NEO_211_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-258 terminal 211 rejects valid replacement witness history against original checkpoint floor even with changed pin',()=>{
 const a=terminal258(),group=pair('replacement-terminal-258');
 a[4][0]=roster082(group);a[5].witnessDigest=root253(210,group);signTerminal258(a,group);
 hold(C210.verifyCheckpointWitnessEnvelope210(a[3][0],a[4][0],a[5]));
 denied(replay258(a),'NEO_210_NEO_210_EXTERNAL_CHECKPOINT_FORK');
});
test('NEO-258 terminal 211 independently rejects original register floor fork',()=>{
 const a=terminal258();a[2].head=zero;
 denied(replay258(a),'NEO_210_NEO_209_NEO_209_EXTERNAL_REGISTER_FORK');
});
test('NEO-258 terminal 211 repeated full replay shares a finite budget and fresh scope recovers',t=>{
 const a=terminal258(),start=performance.now();let accepted=0,terminal=null;
 const result=scope255(()=>{
  for(let i=0;i<129;i++){
   const r=replay258(a);
   if(!r.ok){terminal=r;break;}
   hold(r);assert.deepEqual(r.candidate.checkpointPosition,a[6]);accepted++;
  }
  assert.ok(accepted>0&&accepted<=128);assert.ok(terminal);
  assert.equal(terminal.authorized,false);assert.equal(terminal.candidate,null);
  assert.match(terminal.reason,budget253);
  return terminal;
 });
 assert.match(result.reason,aggregate255);denied(result,result.reason);
 assert.ok(terminal.reason.endsWith(result.reason));
 const fresh=replay258(a);hold(fresh);assert.deepEqual(fresh.candidate.checkpointPosition,a[6]);
 t.diagnostic('NEO258_TERMINAL_SHARED_BUDGET '+JSON.stringify({node:process.version,accepted,reason:result.reason,elapsedMs:performance.now()-start,freshScopeAccepted:true}));
});

// NEO-259: exercise maximum terminal quorum and two signed competing register rows.
const quorum259=Array.from({length:17},(_,i)=>identity('terminal-quorum-259-'+String(i+1).padStart(2,'0')));
function wide259(n=16){
 const a=terminal258(),group=quorum259.slice(0,n);
 a[4][0]=roster082(group);
 a[5].witnessDigest=root253(210,group);
 signTerminal258(a,group);
 a[6]=pos(a[3][0].hash);
 return a;
}
test('NEO-259 full terminal replay accepts all sixteen independently signed witnesses under HOLD',t=>{
 const a=wide259(),start=performance.now(),r=replay258(a);
 hold(r);assert.equal(a[3][0].attestations.length,16);
 assert.deepEqual(r.candidate.checkpointPosition,a[6]);assert.deepEqual(r.candidate.registerPosition,a[2]);
 assert.equal(r.candidate.witnessDigest,a[5].witnessDigest);
 t.diagnostic('NEO259_MAXIMUM_QUORUM '+JSON.stringify({node:process.version,witnesses:16,elapsedMs:performance.now()-start,authorized:r.authorized}));
});
test('NEO-259 sixteen-witness roster and signature order cannot change the accepted commitments',()=>{
 const a=wide259();a[4][0].reverse();a[3][0].attestations.reverse();
 assert.equal(C210.checkpointWitnessSuccessionWitnessDigest210(namespace,a[4][0]),a[5].witnessDigest);
 assert.equal(C210.checkpointWitnessSuccessionHash210(a[3][0].body,a[3][0].attestations),a[6].head);
 const r=replay258(a);hold(r);assert.deepEqual(r.candidate.checkpointPosition,a[6]);
});
test('NEO-259 one missing signature from sixteen witnesses denies full replay',()=>{
 const a=wide259();a[3][0].attestations.pop();
 denied(replay258(a),'NEO_211_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-259 forged final endorsement denies full sixteen-witness replay',()=>{
 const a=wide259();a[3][0].attestations.at(-1).signature=Buffer.alloc(64).toString('base64');
 denied(replay258(a),'NEO_210_NEO_210_FORGED_WITNESS_SIGNATURE');
});
test('NEO-259 seventeen independently signed witnesses exceed the constitutional roster limit',()=>{
 const a=wide259(17);
 denied(replay258(a),'NEO_211_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-259 sixteen distinct IDs cannot conceal a duplicate witness key',()=>{
 const a=wide259();
 a[4][0][15].publicKeyPem=a[4][0][0].publicKeyPem;
 denied(replay258(a),'NEO_211_INVALID_HISTORICAL_WITNESS_ROSTER');
});
function alternative209259(group,id){
 const l=layer254(206),first=structuredClone(l.entry);
 const proposal=structuredClone(first.proposal);
 proposal.transitionId=id;proposal.proposedWitnessDigest=root253(206,group);
 const attestations=signedRoles(l.old,group,'OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS',(b,role,keyId)=>tr253(208,b,role,keyId),proposal);
 const e={sequence:2,previousHash:first.hash,proposal,newRoster:roster082(group),attestations,reviewers:structuredClone(reviewers)};
 e.hash=sha(['PALACO-NEO-209-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',e.sequence,e.previousHash,proposal,proposal.proposedWitnessDigest,attRows(attestations),reviewRows()]);
 // Check the independently generated second commitment and all signatures.
 assert.equal(R209.checkpointWitnessSuccessionProposalEntryHash209(e.sequence,e.previousHash,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
 for(const a of attestations){
  const k=[...l.old,...group,...review].find(k=>k.id===a.signerId);
  assert.equal(verify(null,tr253(208,proposal,a.role,a.signerId),k.publicKey,Buffer.from(a.signature,'base64')),true);
 }
 const args=transitionArgs257(208);args.splice(7,4,e.proposal,e.newRoster,e.attestations,e.reviewers);
 const check=T208.verifyCheckpointWitnessSuccession208(...args);hold(check);
 assert.equal(check.candidate.proposedWitnessDigest,proposal.proposedWitnessDigest);
 return {entries:[first,e],context:structuredClone(l.nextContext),floor:pos(first.hash)};
}
test('NEO-259 two individually valid signed proposals for the same scope and target are denied',()=>{
 const l=layer254(206),group=l.keys.filter(k=>l.entry.newRoster.some(r=>r.custodianId===k.id));
 const {entries,context,floor}=alternative209259(group,'transition-259-repeated-target');
 denied(R209.verifyCheckpointWitnessSuccessionProposalRegister209(entries,context,floor),'NEO_209_DUPLICATE_SIGNED_WITNESS_PROPOSAL');
});
test('NEO-259 two individually valid signed proposals for the same scope and different targets are quarantined',()=>{
 const {entries,context,floor}=alternative209259(pair('alternative-target-259'),'transition-259-competing-target');
 denied(R209.verifyCheckpointWitnessSuccessionProposalRegister209(entries,context,floor),'NEO_209_CONFLICTING_SIGNED_WITNESS_PROPOSALS_HOLD');
 const fresh=replay258(terminal258());hold(fresh);
});

// NEO-260: acceptance is never reused across distinct inputs in one warm scope.
test('NEO-260 valid maximum quorum cannot mask a forged signature in the same scope',()=>{
 const original=wide259(),changed=structuredClone(original);
 changed[3][0].attestations.at(-1).signature=Buffer.alloc(64).toString('base64');
 const result=scope255(()=>{
  const valid=replay258(original);hold(valid);
  denied(replay258(changed),'NEO_210_NEO_210_FORGED_WITNESS_SIGNATURE');
  return valid;
 });
 hold(result);assert.deepEqual(result.candidate.checkpointPosition,original[6]);
 hold(replay258(original));
});
test('NEO-260 narrow and wide independently pinned evidence remain distinct in a warm scope',()=>{
 const narrow=terminal258(),wide=wide259();
 assert.notEqual(narrow[5].witnessDigest,wide[5].witnessDigest);
 const result=scope255(()=>{
  const first=replay258(narrow),second=replay258(wide);
  hold(first);hold(second);
  assert.deepEqual(first.candidate.checkpointPosition,narrow[6]);
  assert.deepEqual(second.candidate.checkpointPosition,wide[6]);
  assert.equal(first.candidate.witnessDigest,narrow[5].witnessDigest);
  assert.equal(second.candidate.witnessDigest,wide[5].witnessDigest);
  assert.notEqual(first.candidate,second.candidate);
  return second;
 });
 hold(result);
});

// NEO-261: complete stage and terminal benchmark (observational, never a latency gate).
function measure261(work){
 const mem0=process.memoryUsage(),cpu0=process.cpuUsage(),start=performance.now();
 const result=work(),elapsedMs=performance.now()-start,cpu=process.cpuUsage(cpu0),mem1=process.memoryUsage();
 const sample={elapsedMs,userCpuUs:cpu.user,systemCpuUs:cpu.system,
  heapDeltaBytes:mem1.heapUsed-mem0.heapUsed,rssDeltaBytes:mem1.rss-mem0.rss};
 assert.ok(Number.isFinite(sample.elapsedMs)&&sample.elapsedMs>=0);
 assert.ok(sample.userCpuUs>=0&&sample.systemCpuUs>=0);
 return {result,sample};
}
const median261=values=>[...values].sort((a,b)=>a-b)[Math.floor(values.length/2)];
function summary261(samples){
 return {samples:samples.length,medianElapsedMs:median261(samples.map(x=>x.elapsedMs)),
  medianCpuUs:median261(samples.map(x=>x.userCpuUs+x.systemCpuUs)),
  minHeapDeltaBytes:Math.min(...samples.map(x=>x.heapDeltaBytes)),
  maxHeapDeltaBytes:Math.max(...samples.map(x=>x.heapDeltaBytes)),
  minRssDeltaBytes:Math.min(...samples.map(x=>x.rssDeltaBytes)),
  maxRssDeltaBytes:Math.max(...samples.map(x=>x.rssDeltaBytes))};
}
test('NEO-261 all twenty-nine nonempty checkpoint generations independently replay under HOLD',t=>{
 assert.equal(compiled253.layers.length,29);
 const stages=[];
 for(const [i,l] of compiled253.layers.entries()){
  const m=measure261(()=>run253(l));
  hold(m.result);
  assert.deepEqual(m.result.candidate.checkpointPosition,pos(l.cp.hash));
  assert.deepEqual(m.result.candidate.registerPosition,l.floor);
  stages.push({version:l.v+1,compiledGeneration:i+1,...m.sample});
 }
 assert.equal(stages.at(-1).version,211);
 t.diagnostic('NEO261_STAGE_PROFILE '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,stages}));
});
function terminalProfile261(witnesses,t){
 const a=witnesses===2?terminal258():wide259(),fresh=[],first=[],second=[];
 function checked(m){
  hold(m.result);
  assert.deepEqual(m.result.candidate.checkpointPosition,a[6]);
  assert.deepEqual(m.result.candidate.registerPosition,a[2]);
  assert.equal(m.result.candidate.witnessDigest,a[5].witnessDigest);
  return m.sample;
 }
 // Each round alternates an independent root call and two calls sharing one scope.
 // No timing or memory threshold: CI scheduling and GC are not deterministic.
 for(let i=0;i<3;i++){
  fresh.push(checked(measure261(()=>replay258(a))));
  const root=scope255(()=>{
   const x=measure261(()=>replay258(a));first.push(checked(x));
   const y=measure261(()=>replay258(a));second.push(checked(y));
   assert.notEqual(x.result.candidate,y.result.candidate);
   return y.result;
  });
  hold(root);
 }
 t.diagnostic('NEO261_TERMINAL_PROFILE '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,witnesses,
  fixtureJsonBytes:Buffer.byteLength(JSON.stringify(a),'utf8'),fresh:summary261(fresh),sharedFirst:summary261(first),sharedSecond:summary261(second),raw:{fresh,first,second}}));
}
test('NEO-261 two-witness full historical replay profiles fresh and shared scopes',t=>terminalProfile261(2,t));
test('NEO-261 sixteen-witness full historical replay profiles fresh and shared scopes',t=>terminalProfile261(16,t));
