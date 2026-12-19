import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionWitnessDigest138 as digest}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-138.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses139 as verify}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-139.mjs';

const z='0'.repeat(64), a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const keys=[kp(),kp(),kp()];
const row=(id,k)=>({namespace:'neo139',custodianId:id,
 publicKeyPem:k.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const checkpoint=()=>({body:{schema:'NEO-138-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo139',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'},attestations:[
 {custodianId:'witness-a',signature:'invalid'},
 {custodianId:'witness-b',signature:'invalid'}],hash:a});
const basis=()=>{const r=roster();return {
 checkpoints:[checkpoint()],snapshots:[r],
 pin:{namespace:'neo139',witnessDigest:digest('neo139',r)},
 floor:{count:0,head:z}};};
const check=b=>verify([],{},null,b.checkpoints,b.snapshots,b.pin,b.floor);
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 if(reason)assert.equal(r.reason,reason);};

test('NEO-139 rejects missing checkpoints',()=>{const b=basis();b.checkpoints=[];b.snapshots=[];
 denied(check(b),'INVALID_NEO_139_INPUT');});
test('NEO-139 rejects missing historical snapshots',()=>{const b=basis();b.snapshots=[];
 denied(check(b),'INVALID_NEO_139_INPUT');});
test('NEO-139 rejects missing independently pinned witness root',()=>{const b=basis();b.pin=null;
 denied(check(b),'INVALID_NEO_139_INPUT');});
test('NEO-139 rejects noncanonical independent root',()=>{const b=basis();b.pin.witnessDigest='A'.repeat(64);
 denied(check(b),'INVALID_NEO_139_INPUT');});
test('NEO-139 rejects unexpected pin fields',()=>{const b=basis();b.pin.activate=true;
 denied(check(b),'INVALID_NEO_139_INPUT');});
test('NEO-139 refuses historical witness key swap',()=>{const b=basis();b.snapshots[0][0]=row('witness-a',keys[2]);
 denied(check(b),'NEO_139_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-139 refuses witness ID reassignment',()=>{const b=basis();b.snapshots[0]=[row('witness-b',keys[0]),row('witness-a',keys[1])];
 denied(check(b),'NEO_139_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-139 refuses missing historical witness',()=>{const b=basis();b.snapshots[0].pop();
 denied(check(b),'NEO_139_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-139 refuses a revoked historical witness',()=>{const b=basis();b.snapshots[0][0].status='REVOKED';
 denied(check(b),'NEO_139_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-139 refuses shared historical Ed25519 keys',()=>{const b=basis();b.snapshots[0][1].publicKeyPem=b.snapshots[0][0].publicKeyPem;
 denied(check(b),'NEO_139_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-139 refuses untrusted witness identity addition',()=>{const b=basis();b.snapshots[0].push(row('witness-c',keys[2]));
 denied(check(b),'NEO_139_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-139 refuses checkpoint witness quorum omission',()=>{const b=basis();b.checkpoints[0].attestations.pop();
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-139 refuses unknown checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='unknown';
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-139 refuses duplicate checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='witness-a';
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-139 refuses altered checkpoint envelope',()=>{const b=basis();b.checkpoints[0].activate=true;
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-139 cannot bypass NEO-138 with fabricated signatures',()=>{const b=basis();
 denied(check(b));});

test('NEO-139 refuses historical snapshot count mismatch across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 denied(check(b),'INVALID_NEO_139_INPUT');
});
test('NEO-139 rejects unauthorized key change in later snapshot',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.snapshots.push(roster());b.snapshots[1][1]=row('witness-b',keys[2]);
 denied(check(b),'NEO_139_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-139 permits canonical roster order before upstream verification',()=>{
 const b=basis();b.snapshots[0].reverse();
 denied(check(b));
});

test('NEO-139 rejects injected attestation metadata before upstream verification',()=>{
 const b=basis();b.checkpoints[0].attestations[0].authorized=true;
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-139 rejects missing signer signature before upstream verification',()=>{
 const b=basis();delete b.checkpoints[0].attestations[1].signature;
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-139 rejects injected checkpoint body authority flag',()=>{
 const b=basis();b.checkpoints[0].body.authorize=true;
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-139 rejects missing checkpoint body action',()=>{
 const b=basis();delete b.checkpoints[0].body.action;
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-139 rejects swapped historical signer across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.checkpoints[1].attestations[1].custodianId='unknown';
 b.snapshots.push(roster());
 denied(check(b),'NEO_139_CHECKPOINT_WITNESS_ID_MISMATCH');
});
