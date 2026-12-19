import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload130 as payload,
 checkpointWitnessSuccessionHash130 as hash,
 checkpointWitnessSuccessionWitnessDigest130 as digest,
 checkpointWitnessSuccessionPrefixDigest130 as prefix,
 verifyCheckpointWitnessSuccessionCheckpoints130 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_130 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-130.mjs';

const z='0'.repeat(64),a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const row=(id,k)=>({namespace:'neo130',custodianId:id,
 publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'});
const keys=[kp(),kp()];
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const body=()=>({schema:'NEO-130-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo130',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'});
const deny=(checkpoints=[],floor=genesis,pin={namespace:'neo130',witnessDigest:digest('neo130',roster())})=>
 check([],{},genesis,checkpoints,roster(),pin,floor);
const hold=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-130 immutable genesis anchor',()=>{assert.equal(genesis.count,0);
 assert.equal(genesis.head,z);assert.equal(Object.isFrozen(genesis),true);});
test('NEO-130 canonical Ed25519 witness root ignores roster order',()=>{
 assert.equal(digest('neo130',roster()),digest('neo130',roster().reverse()));
});
test('NEO-130 distinct witness keys produce different root',()=>{
 const r=roster();r[1]=row('witness-b',kp());
 assert.notEqual(digest('neo130',r),digest('neo130',roster()));
});
test('NEO-130 refuses public key reuse',()=>{
 const r=roster();r[1]=row('witness-b',keys[0]);
 assert.throws(()=>digest('neo130',r),/SHARED_NEO_130_WITNESS_KEY/);
});
test('NEO-130 refuses revoked witness',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo130',r),/INVALID_NEO_130_WITNESS_ROSTER/);
});
test('NEO-130 refuses duplicate witness identity',()=>{
 const r=roster();r[1].custodianId='witness-a';
 assert.throws(()=>digest('neo130',r),/INVALID_NEO_130_WITNESS_ROSTER/);
});
test('NEO-130 refuses wrong witness namespace',()=>{
 assert.throws(()=>digest('other',roster()),/INVALID_NEO_130_WITNESS_ROSTER/);
});
test('NEO-130 signed payload is domain-separated and signer-bound',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
 assert.match(payload(b,'witness-a').toString(),/PALACO-NEO-130/);
});
test('NEO-130 Ed25519 attestation verifies exact signed bytes',()=>{
 const b=body(),bytes=payload(b,'witness-a'),signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-130 checkpoint hash deterministic under attestation permutation',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-130 refuses duplicate attester on checkpoint hash',()=>{
 const b=body(),one={custodianId:'witness-a',signature:sign(null,payload(b,'witness-a'),keys[0].privateKey).toString('base64')};
 assert.throws(()=>hash(b,[one,one]),/INVALID_NEO_130_ATTESTATIONS/);
});
test('NEO-130 refuses an activation action',()=>{
 const b=body();b.action='ACTIVATE';assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_130_SIGNING_PAYLOAD/);
});
test('NEO-130 refuses malformed checkpoint position',()=>{
 const b=body();b.registerPosition.count=-1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_130_SIGNING_PAYLOAD/);
});
test('NEO-130 prefix digest validates exact evidence schema',()=>{
 assert.throws(()=>prefix([{sequence:1,transitionId:'transition-1',head:a,proposedWitnessDigest:a,activate:true}]),/INVALID_NEO_130_PREFIX/);
});
test('NEO-130 refuses checkpoint rollback against external floor',()=>hold(deny([],{count:1,head:a})));
test('NEO-130 rejects tampered independently pinned witness root',()=>hold(deny([],genesis,{namespace:'neo130',witnessDigest:a})));
test('NEO-130 refuses unverifiable upstream proposal history',()=>hold(deny()));
test('NEO-130 refuses missing external checkpoint floor',()=>hold(deny([],null)));
