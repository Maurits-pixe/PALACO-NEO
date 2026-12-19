import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest as digest069} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
import {custodianTransitionPayload as payload070,verifyCustodianTransitionEvidence as check070} from '../src/cas-receipt-custodian-transition.mjs';
import {custodianTransitionHistoryEntryHash as hash071,verifyCustodianTransitionHistory as check071} from '../src/cas-receipt-custodian-transition-history.mjs';
import {verifyCheckpointSignerSuccessionRegister as register081} from '../src/cas-receipt-conflict-checkpoint-signer-succession-register.mjs';
import * as C82 from '../src/cas-receipt-signer-succession-register-checkpoints.mjs';
import {verifyHistoricalSuccessionCheckpointWitnesses083 as history083} from '../src/cas-receipt-signer-succession-checkpoint-witness-continuity.mjs';
import * as T84 from '../src/cas-receipt-signer-succession-witness-transition.mjs';
import * as R85 from '../src/cas-receipt-signer-succession-witness-register.mjs';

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
test('NEO-245 independent checkpoint bytes, signatures and hashes match',()=>{
 const f=fixture72();assert.deepEqual(f,fixture72());
 for(const c of f.checkpoints){
  for(const [i,a] of c.attestations.entries()){
   const p=p72(c.body,a.custodianId);assert.deepEqual(C72.custodianHistoryAttestationPayload(c.body,a.custodianId),p);
   assert.equal(verify(null,p,oldWitness[i].publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(C72.custodianHistoryAttestationHash(c.body,c.attestations),c.hash);
 }
 assert.equal(C73.custodianHistoricalSignerRosterDigest(namespace,f.roster),f.pin.digest);
});
test('NEO-245 NEO-072 verifies complete two-checkpoint history HOLD only',()=>{
 const f=fixture72(),r=check72(f);hold(r);assert.deepEqual(r.candidate.position,pos(f.checkpoints[1].hash,2));assert.deepEqual(r.candidate.historyPosition,pos(f.history[1].hash,2));
});
test('NEO-245 NEO-073 verifies every pinned signer snapshot HOLD only',()=>{
 const f=fixture72(),r=check73(f);hold(r);assert.equal(r.candidate.rosterDigest,f.pin.digest);assert.deepEqual(r.candidate.checkpointPosition,pos(f.checkpoints[1].hash,2));
});
test('NEO-245 exact terminal checkpoint floor verifies',()=>{
 const f=fixture72();f.floor=pos(f.checkpoints[1].hash,2);hold(check72(f));hold(check73(f));
});
test('NEO-245 checkpoint floor fork is denied',()=>{
 const f=fixture72();f.floor.head=zero;denied(check72(f),'NEO_072_EXTERNAL_CHECKPOINT_FORK');
});
test('NEO-245 checkpoint rollback is denied',()=>{
 const f=fixture72();f.floor=pos(f.checkpoints[1].hash,2);f.checkpoints.pop();denied(check72(f),'NEO_072_ROLLBACK');
});
test('NEO-245 unattested terminal history suffix is denied',()=>{
 const f=fixture72();f.checkpoints.pop();denied(check72(f),'NEO_072_UNATTESTED_HISTORY_SUFFIX');
});
test('NEO-245 missing checkpoint signer is denied',()=>{
 const f=fixture72();f.checkpoints[1].attestations.pop();denied(check72(f),'NEO_072_SIGNER_QUORUM_MISSING');
});
test('NEO-245 forged checkpoint signature is denied',()=>{
 const f=fixture72();f.checkpoints[1].attestations[0].signature=Buffer.alloc(64).toString('base64');denied(check72(f),'NEO_072_FORGED_ATTESTATION');
});
test('NEO-245 checkpoint history commitment substitution is denied',()=>{
 const f=fixture72();f.checkpoints[1].body.rosterDigest=zero;denied(check72(f),'NEO_072_HISTORY_COMMITMENT_MISMATCH');
});
test('NEO-245 changed external signer pin is denied',()=>{
 const f=fixture72();f.pin.digest=zero;denied(check73(f),'NEO_073_UNAPPROVED_SIGNER_ROSTER_CHANGE');
});
test('NEO-245 silent signer key substitution in second snapshot is denied',()=>{
 const f=fixture72();f.snapshots[1][0].publicKeyPem=newWitness[0].pem;denied(check73(f),'NEO_073_UNAPPROVED_SIGNER_ROSTER_CHANGE');
});
test('NEO-245 revoked historical signer is denied',()=>{
 const f=fixture72();f.snapshots[1][0].status='REVOKED';denied(check73(f),'NEO_073_INVALID_HISTORICAL_ROSTER');
});
test('NEO-245 checkpoint signer roster order is irrelevant',()=>{
 const f=fixture72();f.snapshots[1].reverse();hold(check73(f));
});
test('NEO-245 reviewer key cannot act as independent checkpoint signer',()=>{
 const f=fixture72();f.roster[0].publicKeyPem=review[0].pem;denied(check72(f),'NEO_072_NONINDEPENDENT_ATTESTER');
});
