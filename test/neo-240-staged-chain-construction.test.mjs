import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {verifyCheckpointWitnessSuccessionProposalRegister205 as register205} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';
import {checkpointWitnessSuccessionHash206 as hash206,checkpointWitnessSuccessionWitnessDigest206 as digest206,verifyCheckpointWitnessSuccessionCheckpoints206 as check206} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses207 as check207} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';
import {checkpointWitnessSuccessionPayload208 as payload208,verifyCheckpointWitnessSuccession208 as check208} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import {checkpointWitnessSuccessionProposalEntryHash209 as hash209,verifyCheckpointWitnessSuccessionProposalRegister209 as register209} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
import {checkpointWitnessSuccessionHash210 as hash210,verifyCheckpointWitnessEnvelope210 as envelope210,verifyCheckpointWitnessSuccessionCheckpoints210 as check210} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses211 as check211} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';

// Deterministic PUBLIC test-only seeds. Never use as real custody keys.
const namespace='neo240-fixture',zero='0'.repeat(64),genesis={count:0,head:zero};
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
function identity(id){
 const seed=sha(['PALACO-NEO-240-PUBLIC-TEST-KEY-v1',id]);
 const privateKey=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey);
 return {id,privateKey,publicKey,pem:publicKey.export({type:'spki',format:'pem'}),fp:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};
}
const groups=['old','new','owner','security','independent'].map(g=>g==='owner'||g==='security'?[identity(g+'-test')]:[identity(g+'-a'),identity(g+'-b')]);
const [old,next,owner,security,independent]=groups;
const roster=g=>g.map(k=>({namespace,custodianId:k.id,publicKeyPem:k.pem,status:'ACTIVE'}));
const root=(v,g)=>sha(['PALACO-NEO-'+v+'-INDEPENDENT-WITNESS-ROOT-v1',namespace,g.map(k=>[k.id,k.fp]).sort((a,b)=>cmp(a[0],b[0]))]);
const reviewers=[{reviewerId:owner[0].id,role:'OWNER',publicKeyPem:owner[0].pem,status:'ACTIVE'},{reviewerId:security[0].id,role:'SECURITY',publicKeyPem:security[0].pem,status:'ACTIVE'}];
const pin=(v,g)=>({namespace,witnessDigest:root(v,g)});
const pos=head=>({count:1,head});
const payload=(v,b,id)=>bytes(['PALACO-NEO-'+v+'-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const proposalPayload=(b,role,id)=>bytes(['PALACO-NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
const signed=(key,msg)=>sign(null,msg,key.privateKey).toString('base64');
function checkpoint(v,g,entryHead,transitionId,proposedDigest){
 const body={schema:'NEO-'+v+'-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-'+v,sequence:1,previousHash:zero,registerPosition:pos(entryHead),registerHistoryDigest:sha(['PALACO-NEO-'+v+'-WITNESS-SUCCESSION-PREFIX-v1',[[1,transitionId,entryHead,proposedDigest]]]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const attestations=g.map(k=>({custodianId:k.id,signature:signed(k,payload(v,body,k.id))}));
 return {body,attestations,hash:sha(['PALACO-NEO-'+v+'-SIGNED-CHECKPOINT-v1',payload(v,body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
}
function fixture(){
 // Deliberate gap: synthetic NEO-205 head, no nonempty NEO-205 proof.
 const synthetic205=sha(['NEO-240-MISSING-205']);
 const e206=checkpoint(206,old,synthetic205,'synthetic-205',sha(['synthetic-successor']));
 const proposal={schema:'NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-208',checkpointPosition:pos(e206.hash),registerPosition:pos(synthetic205),previousWitnessDigest:root(206,old),proposedWitnessDigest:root(206,next),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
 const signers=[...old.map(k=>['OLD_CHECKPOINT_WITNESS',k]),...next.map(k=>['NEW_CHECKPOINT_WITNESS',k]),['OWNER',owner[0]],['SECURITY',security[0]]];
 const attestations=signers.map(([role,k])=>({role,signerId:k.id,signature:signed(k,proposalPayload(proposal,role,k.id))}));
 const sorted=attestations.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
 const pinned=reviewers.map((r,i)=>[r.role,r.reviewerId,r.status,[owner[0],security[0]][i].fp]);
 const e209={sequence:1,previousHash:zero,proposal,newRoster:roster(next),attestations,reviewers,hash:sha(['PALACO-NEO-209-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,root(206,next),sorted,pinned])};
 const e210=checkpoint(210,independent,e209.hash,proposal.transitionId,proposal.proposedWitnessDigest);
 // Only a valid EMPTY 205 register, not an accepted historical foundation.
 const c205={register:[],upstream:{},registerFloor:genesis,checkpoints:[],witnessSnapshots:[],externalWitnessPin:pin(202,old),checkpointFloor:genesis,trustedReviewers:reviewers};
 const c209={register:[],upstream:c205,registerFloor:genesis,checkpoints:[e206],witnessSnapshots:[roster(old)],externalWitnessPin:pin(206,old),checkpointFloor:pos(e206.hash),trustedReviewers:reviewers};
 return structuredClone({e206,e209,e210,c205,c209,roster210:roster(independent),pin210:pin(210,independent)});
}
const args206=f=>[f.c209.register,f.c205,genesis,[f.e206],f.c209.witnessSnapshots[0],f.c209.externalWitnessPin,f.c209.checkpointFloor];
const args207=f=>[f.c209.register,f.c205,genesis,[f.e206],f.c209.witnessSnapshots,f.c209.externalWitnessPin,f.c209.checkpointFloor];
const args208=f=>[...args207(f),f.e209.proposal,f.e209.newRoster,f.e209.attestations,f.e209.reviewers,f.c209.trustedReviewers];
const args210=f=>[[f.e209],f.c209,pos(f.e209.hash),[f.e210],f.roster210,f.pin210,pos(f.e210.hash)];
const args211=f=>[[f.e209],f.c209,pos(f.e209.hash),[f.e210],[f.roster210],f.pin210,pos(f.e210.hash)];
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);};
const gap='NEO_206_EMPTY_REGISTER';
test('NEO-240 deterministic public fixture is stable and all eight identities distinct',()=>{
 assert.deepEqual(fixture(),fixture());assert.equal(new Set(groups.flat().map(k=>k.fp)).size,8);
});
test('NEO-240 independently generated NEO-206 checkpoint signatures and hash match',()=>{
 const f=fixture();assert.equal(digest206(namespace,roster(old)),root(206,old));
 for(const [i,a] of f.e206.attestations.entries())assert.equal(verify(null,payload(206,f.e206.body,a.custodianId),old[i].publicKey,Buffer.from(a.signature,'base64')),true);
 assert.equal(hash206(f.e206.body,f.e206.attestations),f.e206.hash);
});
test('NEO-240 six role-bound NEO-208 signatures match independently constructed bytes',()=>{
 const {e209:e}=fixture();
 for(const a of e.attestations){const k=groups.flat().find(k=>k.id===a.signerId);const p=proposalPayload(e.proposal,a.role,a.signerId);
 assert.deepEqual(payload208(e.proposal,a.role,a.signerId),p);
 assert.equal(verify(null,p,k.publicKey,Buffer.from(a.signature,'base64')),true);}
});
test('NEO-240 independent NEO-209 nonempty entry hash matches production helper',()=>{
 const {e209:e}=fixture();assert.equal(hash209(e.sequence,e.previousHash,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
});
test('NEO-240 independently signed NEO-210 envelope verifies without authority',()=>{
 const f=fixture();assert.equal(hash210(f.e210.body,f.e210.attestations),f.e210.hash);
 const r=envelope210(f.e210,f.roster210,f.pin210);assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
});
test('NEO-240 genuine empty NEO-205 register passes only as empty evidence',()=>{
 const f=fixture(),r=register205([],f.c205,genesis);assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-240 checkpoint 206 refuses missing nonempty 205 register',()=>denied(check206(...args206(fixture())),gap));
test('NEO-240 continuity 207 propagates the exact 205 evidence gap',()=>denied(check207(...args207(fixture())),'NEO_206_'+gap));
test('NEO-240 six signed endorsements cannot bypass missing source history',()=>denied(check208(...args208(fixture())),'NEO_207_NEO_206_'+gap));
test('NEO-240 signed 209 register propagates missing source evidence',()=>{
 const f=fixture();denied(register209([f.e209],f.c209,pos(f.e209.hash)),'NEO_208_NEO_207_NEO_206_'+gap);
});
test('NEO-240 signed 210 checkpoint cannot establish missing upstream trust',()=>denied(check210(...args210(fixture())),'NEO_209_NEO_208_NEO_207_NEO_206_'+gap));
test('NEO-240 full 211 entrypoint reaches exact upstream gap without activation',()=>denied(check211(...args211(fixture())),'NEO_210_NEO_209_NEO_208_NEO_207_NEO_206_'+gap));
