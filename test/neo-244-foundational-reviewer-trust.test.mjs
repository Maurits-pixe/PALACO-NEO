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
test('NEO-244 deterministic foundation uses twelve distinct public test identities',()=>{
 assert.deepEqual(foundation(),foundation());
 assert.equal(new Set([...custodians.flat(),...review,...oldWitness,...newWitness].map(k=>k.fp)).size,12);
});
test('NEO-244 independent 069 roots and 070 bytes and 071 hashes match production helpers',()=>{
 const f=foundation();
 for(const [i,e] of f.history.entries()){
  assert.equal(digest069(namespace,e.oldRoster),root069(custodians[i]));
  assert.equal(digest069(namespace,e.newRoster),root069(custodians[i+1]));
  for(const a of e.attestations){
   const k=[...custodians.flat(),...review].find(k=>k.id===a.signerId);
   const p=p070(e.body,a.role,a.signerId);
   assert.deepEqual(payload070(e.body,a.role,a.signerId),p);
   assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(hash071(e.sequence,e.previousHash,e.body,e.oldRoster,e.newRoster,e.attestations),e.hash);
 }
});
test('NEO-244 actual NEO-070 accepts each independently pinned test transition HOLD only',()=>{
 const f=foundation();
 for(const [i,e] of f.history.entries()){
  const r=check070(e.body,e.oldRoster,e.newRoster,e.attestations,f.trust.reviewerTrust,{namespace,checkpointFloor:f.trust.checkpointFloors[i],rosterDigest:root069(custodians[i])});
  hold(r);assert.equal(r.candidate.proposedRosterDigest,root069(custodians[i+1]));
 }
});
test('NEO-244 actual NEO-071 verifies two signed transitions and pinned historical prefix',()=>{
 const f=foundation(),r=check071(f.history,f.trust);
 hold(r);assert.deepEqual(r.candidate.position,pos(f.history[1].hash,2));assert.equal(r.candidate.proposedRosterDigest,root069(custodians[2]));assert.equal(r.candidate.verified.length,2);
});
test('NEO-244 complete external test floor verifies',()=>{
 const f=foundation();f.trust.historyFloor=pos(f.history[1].hash,2);hold(check071(f.history,f.trust));
});
test('NEO-244 independent history floor substitution fails',()=>{
 const f=foundation();f.trust.historyFloor.head=zero;denied(check071(f.history,f.trust),'NEO_071_TRUSTED_HISTORY_FORK');
});
test('NEO-244 history truncation below pinned count fails',()=>{
 const f=foundation();f.trust.historyFloor=pos(f.history[1].hash,2);f.history.pop();f.trust.checkpointFloors.pop();denied(check071(f.history,f.trust),'INVALID_NEO_071_INPUT_OR_ROLLBACK');
});
test('NEO-244 reviewer key substitution cannot validate historical signatures',()=>{
 const f=foundation();f.trust.reviewerTrust[0].publicKeyPem=oldWitness[0].pem;denied(check071(f.history,f.trust),'NEO_070_NEO_070_FORGED_SIGNATURE');
});
test('NEO-244 absent reviewer quorum fails',()=>{
 const f=foundation();f.trust.reviewerTrust.pop();denied(check071(f.history,f.trust),'NEO_070_NEO_070_REVIEW_QUORUM_MISSING');
});
test('NEO-244 historical roster pin substitution fails before endorsements',()=>{
 const f=foundation();f.trust.initialRosterDigest=zero;denied(check071(f.history,f.trust),'NEO_071_ROSTER_LINEAGE_FORK');
});
test('NEO-244 historical checkpoint pin substitution fails',()=>{
 const f=foundation();f.trust.checkpointFloors[0]={count:1,head:zero};denied(check071(f.history,f.trust),'NEO_070_NEO_070_INDEPENDENT_PIN_MISMATCH');
});
test('NEO-244 changing signed history without changing hash fails',()=>{
 const f=foundation();f.history[1].attestations[0].signature=Buffer.alloc(64).toString('base64');denied(check071(f.history,f.trust),'NEO_070_NEO_070_FORGED_SIGNATURE');
});

const p082=(b,id)=>bytes(['PALACO-NEO-082-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const p084=(b,role,id)=>bytes(['PALACO-NEO-084-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
function bridge(){
 const f=foundation();
 const prior={sequence:1,transitionId:'missing-081',head:sha(['MISSING-081']),proposedSignerDigest:sha(['MISSING-081-SUCCESSOR'])};
 const body={schema:'NEO-082-SIGNER-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-082',sequence:1,previousHash:zero,registerPosition:pos(prior.head),registerHistoryDigest:sha(['PALACO-NEO-082-SUCCESSION-HISTORY-PREFIX-v1',[[1,prior.transitionId,prior.head,prior.proposedSignerDigest]]]),action:'ATTEST_PROPOSAL_HISTORY_HOLD'};
 const attestations=oldWitness.map(k=>({custodianId:k.id,signature:signed(k,p082(body,k.id))}));
 const cp={body,attestations,hash:sha(['PALACO-NEO-082-SIGNED-CHECKPOINT-ENTRY-v1',p082(body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature])])};
 const proposal={schema:'NEO-084-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-084',checkpointPosition:pos(cp.hash),registerPosition:pos(prior.head),previousWitnessDigest:root082(oldWitness),proposedWitnessDigest:root082(newWitness),action:'PROPOSE_WITNESS_SUCCESSION_HOLD'};
 const sigs=signedRoles(oldWitness,newWitness,'OLD_WITNESS','NEW_WITNESS',p084,proposal);
 const att=sigs.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
 const pinned=reviewers.map((r,i)=>[r.role,r.reviewerId,r.status,review[i].fp]);
 const e={sequence:1,previousHash:zero,proposal,newRoster:roster082(newWitness),attestations:sigs,reviewers,hash:sha(['PALACO-NEO-085-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,root082(newWitness),att,pinned])};
 // 081 is deliberately empty. Real 071 evidence is present but does not
 // substitute for missing 072–081 evidence.
 const c081={ledger:[],upstream:{history:f.history,historyTrust:f.trust},ledgerFloor:genesis,checkpoints:[],signerSnapshots:[],trustedPin:{namespace,signerDigest:sha(['MISSING-078-PIN'])},checkpointFloor:genesis};
 const c085={register:[],upstream:c081,registerFloor:genesis,checkpoints:[cp],witnessSnapshots:[roster082(oldWitness)],externalWitnessPin:{namespace,witnessDigest:root082(oldWitness)},checkpointFloor:pos(cp.hash)};
 return structuredClone({prior,cp,e,c081,c085});
}
const b=bridge();
const args082=()=>[[],b.c081,genesis,[b.cp],b.c085.witnessSnapshots[0],b.c085.externalWitnessPin,b.c085.checkpointFloor];
const args083=()=>[[],b.c081,genesis,[b.cp],b.c085.witnessSnapshots,b.c085.externalWitnessPin,b.c085.checkpointFloor];
test('NEO-244 independent 082 checkpoint payload root prefix and commitment match',()=>{
 assert.equal(C82.successionCheckpointWitnessDigest082(namespace,roster082(oldWitness)),root082(oldWitness));
 assert.equal(C82.successionRegisterPrefixDigest([b.prior]),b.cp.body.registerHistoryDigest);
 for(const [i,a] of b.cp.attestations.entries()){
  const p=p082(b.cp.body,a.custodianId);assert.deepEqual(C82.successionCheckpointPayload082(b.cp.body,a.custodianId),p);assert.equal(verify(null,p,oldWitness[i].publicKey,Buffer.from(a.signature,'base64')),true);
 }
 assert.equal(C82.successionCheckpointHash082(b.cp.body,b.cp.attestations),b.cp.hash);
});
test('NEO-244 independent 084 role payloads and 085 register hash match',()=>{
 const e=b.e;
 for(const a of e.attestations){
  const k=[...oldWitness,...newWitness,...review].find(k=>k.id===a.signerId),p=p084(e.proposal,a.role,a.signerId);
  assert.deepEqual(T84.witnessSuccessionPayload084(e.proposal,a.role,a.signerId),p);assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
 }
 assert.equal(R85.witnessSuccessionRegisterEntryHash085(1,zero,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
});
test('NEO-244 actual 081 empty register does not establish nonempty source history',()=>{
 const r=register081([],b.c081,genesis);hold(r);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-244 actual 082 rejects empty 081 even with valid signed checkpoint',()=>denied(C82.verifySuccessionRegisterCheckpoints082(...args082()),'NEO_082_EMPTY_REGISTER'));
test('NEO-244 actual 083 propagates missing 081 proof',()=>denied(history083(...args083()),'NEO_082_NEO_082_EMPTY_REGISTER'));
test('NEO-244 actual 084 rejects missing 081 despite signed reviewer endorsements',()=>{
 const e=b.e;denied(T84.verifyWitnessSuccession084(...args083(),e.proposal,e.newRoster,e.attestations,e.reviewers),'NEO_083_NEO_082_NEO_082_EMPTY_REGISTER');
});
test('NEO-244 actual nonempty 085 register propagates missing 081 proof',()=>denied(R85.verifyWitnessSuccessionRegister085([b.e],b.c085,pos(b.e.hash)),'NEO_084_NEO_083_NEO_082_NEO_082_EMPTY_REGISTER'));
test('NEO-244 actual 081 legacy context rejects newer context field injection',()=>denied(register081([],{...b.c081,trustedReviewers:reviewers},genesis),'INVALID_NEO_081_INPUT'));
