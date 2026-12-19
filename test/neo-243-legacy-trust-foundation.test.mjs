import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {verifyWitnessSuccessionRegister085 as register085} from '../src/cas-receipt-signer-succession-witness-register.mjs';
import * as C86 from '../src/cas-receipt-signer-succession-witness-checkpoints.mjs';
import {verifyHistoricalWitnessSuccessionCheckpointSigners087 as history087} from '../src/cas-receipt-signer-succession-witness-checkpoint-continuity.mjs';
import * as T88 from '../src/cas-receipt-signer-succession-checkpoint-signer-transition.mjs';
import * as R89 from '../src/cas-receipt-signer-succession-checkpoint-signer-register.mjs';
import * as C90 from '../src/cas-receipt-signer-succession-checkpoint-signer-checkpoints.mjs';
import {verifyHistoricalCheckpointSignerSuccessionWitnesses091 as history091} from '../src/cas-receipt-signer-succession-checkpoint-signer-witness-continuity.mjs';
import * as T92 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition.mjs';
import * as R93 from '../src/cas-receipt-signer-succession-checkpoint-witness-register.mjs';
import * as C94 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses095 as history095} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity.mjs';

// Public deterministic test identities. Never custody keys.
const namespace='neo243-foundation',zero='0'.repeat(64),genesis={count:0,head:zero};
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const pos=head=>({count:1,head});
function identity(id){
 const seed=sha(['PALACO-NEO-243-PUBLIC-TEST-KEY-v1',id]);
 const privateKey=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey);
 return {id,privateKey,publicKey,pem:publicKey.export({type:'spki',format:'pem'}),fp:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};
}
const pair=id=>[identity(id+'-a'),identity(id+'-b')];
const groups=[pair('signer-086'),pair('successor-088'),pair('witness-090'),pair('successor-092'),pair('witness-094'),pair('reviewer')];
const [g86,g88,g90,g92,g94,review]=groups;
const roster=g=>g.map(k=>({namespace,custodianId:k.id,publicKeyPem:k.pem,status:'ACTIVE'}));
const reviewers=review.map((k,i)=>({reviewerId:k.id,role:i===0?'OWNER':'SECURITY',publicKeyPem:k.pem,status:'ACTIVE'}));
const root=(v,g)=>sha(['PALACO-NEO-'+v+'-INDEPENDENT-'+(v==='086'?'SIGNER':'WITNESS')+'-ROOT-v1',namespace,g.map(k=>[k.id,k.fp]).sort((a,b)=>cmp(a[0],b[0]))]);
const signed=(k,msg)=>sign(null,msg,k.privateKey).toString('base64');
const cpPayload=(v,b,id)=>bytes(['PALACO-NEO-'+v+'-'+(v==='090'?'SIGNER':'WITNESS')+'-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
function checkpoint(v,g,head,transitionId,digest){
 const kind=v==='090'?'SIGNER':'WITNESS';
 const body={schema:'NEO-'+v+'-'+kind+'-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-'+v,sequence:1,previousHash:zero,registerPosition:pos(head),registerHistoryDigest:sha(['PALACO-NEO-'+v+'-'+kind+'-SUCCESSION-PREFIX-v1',[[1,transitionId,head,digest]]]),action:'ATTEST_'+kind+'_PROPOSAL_HISTORY_HOLD'};
 const attestations=g.map(k=>({custodianId:k.id,signature:signed(k,cpPayload(v,body,k.id))}));
 return {body,attestations,hash:sha(['PALACO-NEO-'+v+'-SIGNED-'+(v==='086'?'WITNESS-':'')+'CHECKPOINT-v1',cpPayload(v,body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
}
function transitionPayload(v,b,role,id){
 const kind=v==='088'?'SIGNER':'WITNESS';
 return bytes(['PALACO-NEO-'+v+'-CHECKPOINT-'+kind+'-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b['previous'+(kind==='SIGNER'?'Signer':'Witness')+'Digest'],b['proposed'+(kind==='SIGNER'?'Signer':'Witness')+'Digest'],b.action,role,id]);
}
function entry(v,cp,old,next){
 const kind=v==='088'?'SIGNER':'WITNESS',suffix=kind==='SIGNER'?'Signer':'Witness',r=v==='088'?'089':'093',cv=v==='088'?'086':'090';
 const proposal={schema:'NEO-'+v+'-CHECKPOINT-'+kind+'-SUCCESSION-v1',namespace,transitionId:'transition-'+v,checkpointPosition:pos(cp.hash),registerPosition:cp.body.registerPosition,['previous'+suffix+'Digest']:root(cv,old),['proposed'+suffix+'Digest']:root(cv,next),action:'PROPOSE_CHECKPOINT_'+kind+'_SUCCESSION_HOLD'};
 const signers=[...old.map(k=>['OLD_CHECKPOINT_'+kind,k]),...next.map(k=>['NEW_CHECKPOINT_'+kind,k]),['OWNER',review[0]],['SECURITY',review[1]]];
 const attestations=signers.map(([role,k])=>({role,signerId:k.id,signature:signed(k,transitionPayload(v,proposal,role,k.id))}));
 const rows=attestations.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
 const pinned=reviewers.map((x,i)=>[x.role,x.reviewerId,x.status,review[i].fp]);
 return {sequence:1,previousHash:zero,proposal,newRoster:roster(next),attestations,reviewers,hash:sha(['PALACO-NEO-'+r+'-CHECKPOINT-'+kind+'-SUCCESSION-PROPOSAL-'+(r==='089'?'LEDGER':'REGISTER')+'-v1',1,zero,proposal,root(cv,next),rows,pinned])};
}
function fixture(){
 // The nonempty 085 history is intentionally missing, not self-certified.
 const missing=sha(['MISSING-085']),missingDigest=sha(['MISSING-085-SUCCESSOR']);
 const c085={register:[],upstream:{},registerFloor:genesis,checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace,witnessDigest:sha(['MISSING-082-PIN'])},checkpointFloor:genesis};
 const cp86=checkpoint('086',g86,missing,'missing-085',missingDigest);
 const c089={register:[],upstream:c085,registerFloor:genesis,checkpoints:[cp86],signerSnapshots:[roster(g86)],externalSignerPin:{namespace,signerDigest:root('086',g86)},checkpointFloor:pos(cp86.hash)};
 const e89=entry('088',cp86,g86,g88);
 const cp90=checkpoint('090',g90,e89.hash,e89.proposal.transitionId,e89.proposal.proposedSignerDigest);
 const c093={register:[e89],upstream:c089,registerFloor:pos(e89.hash),checkpoints:[cp90],witnessSnapshots:[roster(g90)],externalWitnessPin:{namespace,witnessDigest:root('090',g90)},checkpointFloor:pos(cp90.hash)};
 const e93=entry('092',cp90,g90,g92);
 const cp94=checkpoint('094',g94,e93.hash,e93.proposal.transitionId,e93.proposal.proposedWitnessDigest);
 return structuredClone({c085,c089,c093,e89,e93,cp86,cp90,cp94,pin94:{namespace,witnessDigest:root('094',g94)},roster94:roster(g94),missing,missingDigest});
}
const f=fixture();
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);};
const gap86='NEO_086_EMPTY_REGISTER',gap89='NEO_088_NEO_087_NEO_086_'+gap86,gap90='NEO_089_'+gap89,gap93='NEO_092_NEO_091_NEO_090_'+gap90,gap94='NEO_093_'+gap93;
test('NEO-243 deterministic legacy fixture and 12 distinct identities',()=>{
 assert.deepEqual(f,fixture());assert.equal(new Set(groups.flat().map(k=>k.fp)).size,12);
});
test('NEO-243 actual NEO-085 empty register verifies as empty evidence only',()=>{
 const r=register085([],f.c085,genesis);assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
const configs=[
 {v:'086',cp:f.cp86,g:g86,prior:{sequence:1,transitionId:'missing-085',head:f.missing,proposedWitnessDigest:f.missingDigest},digest:C86.witnessSuccessionCheckpointSignerDigest086,prefix:C86.witnessSuccessionPrefixDigest086,payload:C86.witnessSuccessionCheckpointPayload086,hash:C86.witnessSuccessionCheckpointHash086,check:C86.verifyWitnessSuccessionRegisterCheckpoints086,history:history087,entries:[],context:f.c085,floor:genesis,pin:f.c089.externalSignerPin,gap:gap86},
 {v:'090',cp:f.cp90,g:g90,prior:{sequence:1,transitionId:f.e89.proposal.transitionId,head:f.e89.hash,proposedSignerDigest:f.e89.proposal.proposedSignerDigest},digest:C90.checkpointSignerSuccessionWitnessDigest090,prefix:C90.checkpointSignerSuccessionPrefixDigest090,payload:C90.checkpointSignerSuccessionPayload090,hash:C90.checkpointSignerSuccessionHash090,check:C90.verifyCheckpointSignerSuccessionCheckpoints090,history:history091,entries:[f.e89],context:f.c089,floor:pos(f.e89.hash),pin:f.c093.externalWitnessPin,gap:gap90},
 {v:'094',cp:f.cp94,g:g94,prior:{sequence:1,transitionId:f.e93.proposal.transitionId,head:f.e93.hash,proposedWitnessDigest:f.e93.proposal.proposedWitnessDigest},digest:C94.checkpointWitnessSuccessionWitnessDigest094,prefix:C94.checkpointWitnessSuccessionPrefixDigest094,payload:C94.checkpointWitnessSuccessionPayload094,hash:C94.checkpointWitnessSuccessionHash094,check:C94.verifyCheckpointWitnessSuccessionCheckpoints094,history:history095,entries:[f.e93],context:f.c093,floor:pos(f.e93.hash),pin:f.pin94,gap:gap94}
];
const args=(c,history=false)=>[c.entries,c.context,c.floor,[c.cp],history?[roster(c.g)]:roster(c.g),c.pin,pos(c.cp.hash)];
for(const c of configs){
 test('NEO-243 independent '+c.v+' checkpoint, root, prefix and signatures match',()=>{
  assert.equal(c.digest(namespace,roster(c.g)),root(c.v,c.g));assert.equal(c.prefix([c.prior]),c.cp.body.registerHistoryDigest);
  for(const [i,a] of c.cp.attestations.entries()){
   const p=cpPayload(c.v,c.cp.body,a.custodianId);assert.deepEqual(c.payload(c.cp.body,a.custodianId),p);
   assert.equal(verify(null,p,c.g[i].publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(c.hash(c.cp.body,c.cp.attestations),c.cp.hash);
 });
 test('NEO-243 checkpoint '+c.v+' rejects missing 085 evidence',()=>denied(c.check(...args(c)),c.gap));
 test('NEO-243 continuity '+c.v+' rejects missing 085 evidence',()=>denied(c.history(...args(c,true)),'NEO_'+c.v+'_'+c.gap));
}
for(const c of [
 {v:'088',e:f.e89,payload:T88.checkpointSignerSuccessionPayload088,hash:R89.checkpointSignerSuccessionProposalEntryHash089,check:T88.verifyCheckpointSignerSuccession088,register:R89.verifyCheckpointSignerSuccessionProposalRegister089,context:f.c089,source:configs[0],gap:gap89},
 {v:'092',e:f.e93,payload:T92.checkpointWitnessSuccessionPayload092,hash:R93.checkpointWitnessSuccessionProposalEntryHash093,check:T92.verifyCheckpointWitnessSuccession092,register:R93.verifyCheckpointWitnessSuccessionProposalRegister093,context:f.c093,source:configs[1],gap:gap93}
]){
 test('NEO-243 independent '+c.v+' role payloads, six signatures and register commitment match',()=>{
  for(const a of c.e.attestations){
   const k=groups.flat().find(k=>k.id===a.signerId),p=transitionPayload(c.v,c.e.proposal,a.role,a.signerId);
   assert.deepEqual(c.payload(c.e.proposal,a.role,a.signerId),p);
   assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(c.hash(1,zero,c.e.proposal,c.e.newRoster,c.e.attestations,c.e.reviewers),c.e.hash);
 });
 test('NEO-243 actual '+c.v+' transition cannot bypass source history',()=>{
  const e=c.e;denied(c.check(...args(c.source,true),e.proposal,e.newRoster,e.attestations,e.reviewers),c.gap.slice(8));
 });
 test('NEO-243 actual register after '+c.v+' propagates exact missing 085 proof',()=>denied(c.register([c.e],c.context,pos(c.e.hash)),c.gap));
}
test('NEO-243 legacy signer and witness pins are not interchangeable',()=>{
 denied(C86.verifyWitnessSuccessionRegisterCheckpoints086(...args({...configs[0],pin:f.c093.externalWitnessPin})),'INVALID_NEO_086_INPUT_OR_ROLLBACK');
 denied(C90.verifyCheckpointSignerSuccessionCheckpoints090(...args({...configs[1],pin:f.c089.externalSignerPin})),'INVALID_NEO_090_INPUT_OR_ROLLBACK');
});
test('NEO-243 legacy register context rejects explicit reviewer extension rather than trusting it',()=>{
 denied(R89.verifyCheckpointSignerSuccessionProposalRegister089([f.e89],{...f.c089,trustedReviewers:reviewers},pos(f.e89.hash)),'INVALID_NEO_089_INPUT');
 denied(R93.verifyCheckpointWitnessSuccessionProposalRegister093([f.e93],{...f.c093,trustedReviewers:reviewers},pos(f.e93.hash)),'INVALID_NEO_093_INPUT');
});
