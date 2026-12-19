import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload134 as payload,
 checkpointWitnessSuccessionHash134 as hash,
 checkpointWitnessSuccessionWitnessDigest134 as digest,
 checkpointWitnessSuccessionPrefixDigest134 as prefix,
 verifyCheckpointWitnessSuccessionCheckpoints134 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_134 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-134.mjs';

const z='0'.repeat(64),a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const row=(id,k)=>({namespace:'neo134',custodianId:id,
 publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'});
const keys=[kp(),kp()];
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const body=()=>({schema:'NEO-134-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo134',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'});
const deny=(checkpoints=[],floor=genesis,pin={namespace:'neo134',witnessDigest:digest('neo134',roster())})=>
 check([],{},genesis,checkpoints,roster(),pin,floor);
const hold=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-134 immutable genesis anchor',()=>{assert.equal(genesis.count,0);
 assert.equal(genesis.head,z);assert.equal(Object.isFrozen(genesis),true);});
test('NEO-134 canonical Ed25519 witness root ignores roster order',()=>{
 assert.equal(digest('neo134',roster()),digest('neo134',roster().reverse()));
});
test('NEO-134 distinct witness keys produce different root',()=>{
 const r=roster();r[1]=row('witness-b',kp());
 assert.notEqual(digest('neo134',r),digest('neo134',roster()));
});
test('NEO-134 refuses public key reuse',()=>{
 const r=roster();r[1]=row('witness-b',keys[0]);
 assert.throws(()=>digest('neo134',r),/SHARED_NEO_134_WITNESS_KEY/);
});
test('NEO-134 refuses revoked witness',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo134',r),/INVALID_NEO_134_WITNESS_ROSTER/);
});
test('NEO-134 refuses duplicate witness identity',()=>{
 const r=roster();r[1].custodianId='witness-a';
 assert.throws(()=>digest('neo134',r),/INVALID_NEO_134_WITNESS_ROSTER/);
});
test('NEO-134 refuses wrong witness namespace',()=>{
 assert.throws(()=>digest('other',roster()),/INVALID_NEO_134_WITNESS_ROSTER/);
});
test('NEO-134 signed payload is domain-separated and signer-bound',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
 assert.match(payload(b,'witness-a').toString(),/PALACO-NEO-134/);
});
test('NEO-134 Ed25519 attestation verifies exact signed bytes',()=>{
 const b=body(),bytes=payload(b,'witness-a'),signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-134 checkpoint hash deterministic under attestation permutation',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-134 refuses duplicate attester on checkpoint hash',()=>{
 const b=body(),one={custodianId:'witness-a',signature:sign(null,payload(b,'witness-a'),keys[0].privateKey).toString('base64')};
 assert.throws(()=>hash(b,[one,one]),/INVALID_NEO_134_ATTESTATIONS/);
});
test('NEO-134 refuses an activation action',()=>{
 const b=body();b.action='ACTIVATE';assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_134_SIGNING_PAYLOAD/);
});
test('NEO-134 refuses malformed checkpoint position',()=>{
 const b=body();b.registerPosition.count=-1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_134_SIGNING_PAYLOAD/);
});
test('NEO-134 prefix digest validates exact evidence schema',()=>{
 assert.throws(()=>prefix([{sequence:1,transitionId:'transition-1',head:a,proposedWitnessDigest:a,activate:true}]),/INVALID_NEO_134_PREFIX/);
});
test('NEO-134 refuses checkpoint rollback against external floor',()=>hold(deny([],{count:1,head:a})));
test('NEO-134 rejects tampered independently pinned witness root',()=>hold(deny([],genesis,{namespace:'neo134',witnessDigest:a})));
test('NEO-134 refuses unverifiable upstream proposal history',()=>hold(deny()));
test('NEO-134 refuses missing external checkpoint floor',()=>hold(deny([],null)));
