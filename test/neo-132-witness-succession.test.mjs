import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload132 as payload,
 verifyCheckpointWitnessSuccession132 as check}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-132.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-132-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo132',transitionId:'transition-132',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const reviewer=(id,role,key)=>({reviewerId:id,role,
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const reviewers=()=>[reviewer('owner-001','OWNER',keys[0]),
 reviewer('security-001','SECURITY',keys[1])];
const invoke=(p=proposal(),r=reviewers(),trusted=reviewers())=>
 check([],{},null,[],[],{namespace:'neo132',witnessDigest:a},null,p,[],[],r,trusted);
const denied=x=>{assert.equal(x.ok,false);assert.equal(x.phase,'HOLD');
 assert.equal(x.authorized,false);assert.equal(x.candidate,null);};

test('NEO-132 Ed25519 signing domain is deterministic',()=>{
 assert.deepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-001'));
 assert.match(payload(proposal(),'OWNER','owner-001').toString(),/PALACO-NEO-132/);
});
test('NEO-132 signature is role-specific',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-132 signature is signer-specific',()=>{
 assert.notDeepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-002'));
});
for(const [name,mutate] of [
 ['wrong schema',p=>{p.schema='NEO-128-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation attempt',p=>{p.action='ACTIVATE';}],
 ['same witness roots',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra activation flag',p=>{p.activate=true;}],
 ['negative checkpoint count',p=>{p.checkpointPosition.count=-1;}],
 ['malformed checkpoint hash',p=>{p.checkpointPosition.head='invalid';}],
 ['noncanonical proposed root',p=>{p.proposedWitnessDigest='B'.repeat(64);}],
 ['bad namespace',p=>{p.namespace='';}],
 ['invalid transition ID',p=>{p.transitionId='with spaces';}]
 ])test('NEO-132 refuses '+name,()=>{const p=proposal();mutate(p);denied(invoke(p));});
test('NEO-132 refuses absent independently supplied reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-132 refuses partial reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),reviewers().slice(0,1)));
});
test('NEO-132 refuses partial reviewer evidence',()=>{
 denied(invoke(proposal(),reviewers().slice(0,1),reviewers()));
});
test('NEO-132 rejects invalid signing role',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_132_SIGNING_PAYLOAD/);
});
test('NEO-132 refuses absent NEO-131 checkpoint proof',()=>{
 denied(invoke());
});
test('NEO-132 refuses invalid witness root pin',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});
test('NEO-132 refuses missing endorsements',()=>{
 denied(check([],{},null,[],[],{namespace:'neo132',witnessDigest:a},
 null,proposal(),[],null,reviewers(),reviewers()));
});
