import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionWitnessDigest154 as digest}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-154.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses155 as verify}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-155.mjs';

const z='0'.repeat(64), a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const keys=[kp(),kp(),kp()];
const row=(id,k)=>({namespace:'neo155',custodianId:id,
 publicKeyPem:k.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const checkpoint=()=>({body:{schema:'NEO-154-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo155',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'},attestations:[
 {custodianId:'witness-a',signature:Buffer.alloc(64).toString('base64')},
 {custodianId:'witness-b',signature:Buffer.alloc(64).toString('base64')}],hash:a});
const basis=()=>{const r=roster();return {
 checkpoints:[checkpoint()],snapshots:[r],
 pin:{namespace:'neo155',witnessDigest:digest('neo155',r)},
 floor:{count:0,head:z}};};
const check=b=>verify([],{},null,b.checkpoints,b.snapshots,b.pin,b.floor);
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 if(reason)assert.equal(r.reason,reason);};

test('NEO-155 rejects missing checkpoints',()=>{const b=basis();b.checkpoints=[];b.snapshots=[];
 denied(check(b),'INVALID_NEO_155_INPUT');});
test('NEO-155 rejects missing historical snapshots',()=>{const b=basis();b.snapshots=[];
 denied(check(b),'INVALID_NEO_155_INPUT');});
test('NEO-155 rejects missing independently pinned witness root',()=>{const b=basis();b.pin=null;
 denied(check(b),'INVALID_NEO_155_INPUT');});
test('NEO-155 rejects noncanonical independent root',()=>{const b=basis();b.pin.witnessDigest='A'.repeat(64);
 denied(check(b),'INVALID_NEO_155_INPUT');});
test('NEO-155 rejects unexpected pin fields',()=>{const b=basis();b.pin.activate=true;
 denied(check(b),'INVALID_NEO_155_INPUT');});
test('NEO-155 refuses historical witness key swap',()=>{const b=basis();b.snapshots[0][0]=row('witness-a',keys[2]);
 denied(check(b),'NEO_155_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-155 refuses witness ID reassignment',()=>{const b=basis();b.snapshots[0]=[row('witness-b',keys[0]),row('witness-a',keys[1])];
 denied(check(b),'NEO_155_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-155 refuses missing historical witness',()=>{const b=basis();b.snapshots[0].pop();
 denied(check(b),'NEO_155_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-155 refuses a revoked historical witness',()=>{const b=basis();b.snapshots[0][0].status='REVOKED';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-155 refuses shared historical Ed25519 keys',()=>{const b=basis();b.snapshots[0][1].publicKeyPem=b.snapshots[0][0].publicKeyPem;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-155 refuses untrusted witness identity addition',()=>{const b=basis();b.snapshots[0].push(row('witness-c',keys[2]));
 denied(check(b),'NEO_155_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-155 refuses checkpoint witness quorum omission',()=>{const b=basis();b.checkpoints[0].attestations.pop();
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-155 refuses unknown checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='unknown';
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-155 refuses duplicate checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='witness-a';
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-155 refuses altered checkpoint envelope',()=>{const b=basis();b.checkpoints[0].activate=true;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-155 cannot bypass NEO-154 with fabricated signatures',()=>{const b=basis();
 denied(check(b));});

test('NEO-155 refuses historical snapshot count mismatch across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 denied(check(b),'INVALID_NEO_155_INPUT');
});
test('NEO-155 rejects unauthorized key change in later snapshot',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.snapshots.push(roster());b.snapshots[1][1]=row('witness-b',keys[2]);
 denied(check(b),'NEO_155_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-155 permits canonical roster order before upstream verification',()=>{
 const b=basis();b.snapshots[0].reverse();
 denied(check(b));
});

test('NEO-155 rejects injected attestation metadata before upstream verification',()=>{
 const b=basis();b.checkpoints[0].attestations[0].authorized=true;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-155 rejects missing signer signature before upstream verification',()=>{
 const b=basis();delete b.checkpoints[0].attestations[1].signature;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-155 rejects injected checkpoint body authority flag',()=>{
 const b=basis();b.checkpoints[0].body.authorize=true;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-155 rejects missing checkpoint body action',()=>{
 const b=basis();delete b.checkpoints[0].body.action;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-155 rejects swapped historical signer across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.checkpoints[1].body.sequence=2;b.checkpoints[1].body.checkpointId='checkpoint-two';
 b.checkpoints[1].attestations[1].custodianId='unknown';
 b.snapshots.push(roster());
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});

test('NEO-155 rejects wrong historical checkpoint schema before upstream replay',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-138-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_155_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-155 rejects mismatched checkpoint namespace',()=>{
 const b=basis();b.checkpoints[0].body.namespace='other-namespace';
 denied(check(b),'NEO_155_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-155 rejects checkpoint replayed sequence',()=>{
 const b=basis();b.checkpoints[0].body.sequence=2;
 denied(check(b),'NEO_155_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-155 rejects unauthorized checkpoint action',()=>{
 const b=basis();b.checkpoints[0].body.action='ACTIVATE';
 denied(check(b),'NEO_155_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-155 rejects noncanonical signature base64 before upstream replay',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature='x';
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-155 rejects noncanonical Ed25519 signature length',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=Buffer.alloc(63).toString('base64');
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-155 does not mistake canonical shape for a verified signature',()=>{
 const b=basis();denied(check(b));
});

test('NEO-155 rejects missing historical checkpoint predecessor hash',()=>{
 const b=basis();delete b.checkpoints[0].body.previousHash;
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-155 rejects malformed historical checkpoint predecessor hash',()=>{
 const b=basis();b.checkpoints[0].body.previousHash='bad';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects invalid historical register position',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=0;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects historical register count that is not an integer',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=1.5;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects malformed historical register head',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.head='INVALID';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects malformed signed checkpoint hash',()=>{
 const b=basis();b.checkpoints[0].hash='INVALID';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects malformed historical prefix digest',()=>{
 const b=basis();b.checkpoints[0].body.registerHistoryDigest='invalid';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 refuses invalid historical register position object',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition=null;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 never accepts a signature that merely has canonical encoding',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=Buffer.alloc(64,1).toString('base64');
 denied(check(b));
});

test('NEO-155 rejects injected historical register-position metadata',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.authorize=true;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects a historical register count exceeding limit',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=65;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects historical register count as unsafe integer',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=Number.MAX_SAFE_INTEGER+1;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects noncanonical historical checkpoint ID',()=>{
 const b=basis();b.checkpoints[0].body.checkpointId='with spaces';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects historical checkpoint missing ID',()=>{
 const b=basis();b.checkpoints[0].body.checkpointId='';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects uppercase historical register hash',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.head='A'.repeat(64);
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 rejects historical root-pin namespace that is not identifier',()=>{
 const b=basis();b.pin.namespace='invalid namespace';
 denied(check(b),'INVALID_NEO_155_INPUT');
});
test('NEO-155 refuses valid-looking signatures without verified upstream proof',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=
 Buffer.alloc(64,7).toString('base64');
 denied(check(b));
});

test('NEO-155 rejects duplicate historical checkpoint ID before upstream replay',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_155_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-155 rejects duplicate historical checkpoint ID with distinct envelope',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.registerPosition.count=2;second.body.previousHash=a;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_155_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-155 historical witness snapshot rejects unknown status',()=>{
 const b=basis();b.snapshots[0][0].status='SUSPENDED';
 denied(check(b),'NEO_155_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-155 historical witness snapshot rejects extra authorization field',()=>{
 const b=basis();b.snapshots[0][0].authorized=true;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-155 denies missing historical checkpoint signature',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature='';
 denied(check(b),'NEO_155_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-155 rejects oversized historical register count',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=100;
 denied(check(b),'NEO_155_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-155 prevents historical trust-root substitution',()=>{
 const b=basis();b.pin.witnessDigest=a;
 denied(check(b),'NEO_155_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-155 does not grant authorization with syntactically valid evidence',()=>{
 const b=basis();const r=check(b);denied(r);
 assert.equal(r.authorized,false);
});
