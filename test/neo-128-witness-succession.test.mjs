import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload128,verifyCheckpointWitnessSuccession128} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-128.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-128-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo128',transitionId:'transition-128',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const deny=(p,more={})=>verifyCheckpointWitnessSuccession128(
 [],{},null,[],[],{namespace:'neo128',witnessDigest:a},null,p,[],
 [],[],...more);
const denied=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-128 payload domain-separated, deterministic and role-bound',()=>{
 const p=proposal();
 const x=checkpointWitnessSuccessionPayload128(p,'OWNER','reviewer-one');
 assert.deepEqual(x,checkpointWitnessSuccessionPayload128(p,'OWNER','reviewer-one'));
 assert.notDeepEqual(x,checkpointWitnessSuccessionPayload128(p,'SECURITY','reviewer-one'));
 assert.notDeepEqual(x,checkpointWitnessSuccessionPayload128(p,'OWNER','reviewer-two'));
 assert.match(x.toString(),/PALACO-NEO-128/);
});
test('NEO-128 signing bytes verify with Ed25519 and reject payload substitution',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519'),p=proposal();
 const bytes=checkpointWitnessSuccessionPayload128(p,'OWNER','reviewer-one');
 const signature=sign(null,bytes,privateKey);
 assert.equal(verify(null,bytes,publicKey,signature),true);
 assert.equal(verify(null,checkpointWitnessSuccessionPayload128(p,'SECURITY','reviewer-one'),publicKey,signature),false);
});
for(const [name,mutate] of [
 ['unknown schema',p=>{p.schema='NEO-124-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation action',p=>{p.action='ACTIVATE';}],
 ['same old and successor digest',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra untrusted field',p=>{p.activate=true;}],
 ['malformed external checkpoint',p=>{p.checkpointPosition.head='xyz';}],
 ['negative register count',p=>{p.registerPosition.count=-1;}],
 ['noncanonical digest',p=>{p.previousWitnessDigest='A'.repeat(64);}],
 ['noncanonical transition ID',p=>{p.transitionId='invalid transition';}],
 ['invalid namespace',p=>{p.namespace='';}],
 ])test('NEO-128 fail closed: '+name,()=>{const p=proposal();mutate(p);
 denied(deny(p));});
test('NEO-128 valid proposal cannot bypass absent NEO-127 history',()=>{
 denied(deny(proposal()));
});
test('NEO-128 rejects missing independent witness pin',()=>{
 const p=proposal(),r=verifyCheckpointWitnessSuccession128([],{},null,[],[],null,null,p,[],[],[]);
 denied(r);
});
test('NEO-128 rejects missing signed endorsements',()=>{
 const p=proposal(),r=verifyCheckpointWitnessSuccession128([],{},null,[],[],
 {namespace:'neo128',witnessDigest:a},null,p,[],null,[]);
 denied(r);
});
test('NEO-128 rejects reviewer quorum deficiency',()=>{
 const p=proposal(),r=verifyCheckpointWitnessSuccession128([],{},null,[],[],
 {namespace:'neo128',witnessDigest:a},null,p,[],[],[{role:'OWNER'}]);
 denied(r);
});
test('NEO-128 signing rejects invalid role',()=>{
 assert.throws(()=>checkpointWitnessSuccessionPayload128(proposal(),'ADMIN','reviewer-one'),/INVALID_NEO_128_SIGNING_PAYLOAD/);
});
