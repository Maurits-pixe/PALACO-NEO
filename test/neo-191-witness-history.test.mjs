import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionWitnessDigest190 as digest}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-190.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses191 as verify}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-191.mjs';

const z='0'.repeat(64), a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const keys=[kp(),kp(),kp()];
const row=(id,k)=>({namespace:'neo191',custodianId:id,
 publicKeyPem:k.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const checkpoint=()=>({body:{schema:'NEO-190-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo191',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'},attestations:[
 {custodianId:'witness-a',signature:Buffer.alloc(64).toString('base64')},
 {custodianId:'witness-b',signature:Buffer.alloc(64).toString('base64')}],hash:a});
const basis=()=>{const r=roster();return {
 checkpoints:[checkpoint()],snapshots:[r],
 pin:{namespace:'neo191',witnessDigest:digest('neo191',r)},
 floor:{count:0,head:z}};};
const check=b=>verify([],{},null,b.checkpoints,b.snapshots,b.pin,b.floor);
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 if(reason)assert.equal(r.reason,reason);};

test('NEO-191 rejects missing checkpoints',()=>{const b=basis();b.checkpoints=[];b.snapshots=[];
 denied(check(b),'INVALID_NEO_191_INPUT');});
test('NEO-191 rejects missing historical snapshots',()=>{const b=basis();b.snapshots=[];
 denied(check(b),'INVALID_NEO_191_INPUT');});
test('NEO-191 rejects missing independently pinned witness root',()=>{const b=basis();b.pin=null;
 denied(check(b),'INVALID_NEO_191_INPUT');});
test('NEO-191 rejects noncanonical independent root',()=>{const b=basis();b.pin.witnessDigest='A'.repeat(64);
 denied(check(b),'INVALID_NEO_191_INPUT');});
test('NEO-191 rejects unexpected pin fields',()=>{const b=basis();b.pin.activate=true;
 denied(check(b),'INVALID_NEO_191_INPUT');});
test('NEO-191 refuses historical witness key swap',()=>{const b=basis();b.snapshots[0][0]=row('witness-a',keys[2]);
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-191 refuses witness ID reassignment',()=>{const b=basis();b.snapshots[0]=[row('witness-b',keys[0]),row('witness-a',keys[1])];
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-191 refuses missing historical witness',()=>{const b=basis();b.snapshots[0].pop();
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-191 refuses a revoked historical witness',()=>{const b=basis();b.snapshots[0][0].status='REVOKED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-191 refuses shared historical Ed25519 keys',()=>{const b=basis();b.snapshots[0][1].publicKeyPem=b.snapshots[0][0].publicKeyPem;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');});
test('NEO-191 refuses untrusted witness identity addition',()=>{const b=basis();b.snapshots[0].push(row('witness-c',keys[2]));
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');});
test('NEO-191 refuses checkpoint witness quorum omission',()=>{const b=basis();b.checkpoints[0].attestations.pop();
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-191 refuses unknown checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='unknown';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-191 refuses duplicate checkpoint witness identity',()=>{const b=basis();b.checkpoints[0].attestations[1].custodianId='witness-a';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');});
test('NEO-191 refuses altered checkpoint envelope',()=>{const b=basis();b.checkpoints[0].activate=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');});
test('NEO-191 cannot bypass NEO-190 with fabricated signatures',()=>{const b=basis();
 denied(check(b));});

test('NEO-191 refuses historical snapshot count mismatch across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects unauthorized key change in later snapshot',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.snapshots.push(roster());b.snapshots[1][1]=row('witness-b',keys[2]);
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 permits canonical roster order before upstream verification',()=>{
 const b=basis();b.snapshots[0].reverse();
 denied(check(b));
});

test('NEO-191 rejects injected attestation metadata before upstream verification',()=>{
 const b=basis();b.checkpoints[0].attestations[0].authorized=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects missing signer signature before upstream verification',()=>{
 const b=basis();delete b.checkpoints[0].attestations[1].signature;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects injected checkpoint body authority flag',()=>{
 const b=basis();b.checkpoints[0].body.authorize=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects missing checkpoint body action',()=>{
 const b=basis();delete b.checkpoints[0].body.action;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects swapped historical signer across two checkpoints',()=>{
 const b=basis();b.checkpoints.push(checkpoint());
 b.checkpoints[1].body.sequence=2;b.checkpoints[1].body.checkpointId='checkpoint-two';
 b.checkpoints[1].body.previousHash=a;b.checkpoints[1].body.registerPosition.count=2;
 b.checkpoints[1].attestations[1].custodianId='unknown';
 b.snapshots.push(roster());
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});

test('NEO-191 rejects wrong historical checkpoint schema before upstream replay',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-138-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects mismatched checkpoint namespace',()=>{
 const b=basis();b.checkpoints[0].body.namespace='other-namespace';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects checkpoint replayed sequence',()=>{
 const b=basis();b.checkpoints[0].body.sequence=2;
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects unauthorized checkpoint action',()=>{
 const b=basis();b.checkpoints[0].body.action='ACTIVATE';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects noncanonical signature base64 before upstream replay',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature='x';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects noncanonical Ed25519 signature length',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=Buffer.alloc(63).toString('base64');
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 does not mistake canonical shape for a verified signature',()=>{
 const b=basis();denied(check(b));
});

test('NEO-191 rejects missing historical checkpoint predecessor hash',()=>{
 const b=basis();delete b.checkpoints[0].body.previousHash;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects malformed historical checkpoint predecessor hash',()=>{
 const b=basis();b.checkpoints[0].body.previousHash='bad';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects invalid historical register position',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=0;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects historical register count that is not an integer',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=1.5;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects malformed historical register head',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.head='INVALID';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects malformed signed checkpoint hash',()=>{
 const b=basis();b.checkpoints[0].hash='INVALID';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects malformed historical prefix digest',()=>{
 const b=basis();b.checkpoints[0].body.registerHistoryDigest='invalid';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 refuses invalid historical register position object',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition=null;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 never accepts a signature that merely has canonical encoding',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=Buffer.alloc(64,1).toString('base64');
 denied(check(b));
});

test('NEO-191 rejects injected historical register-position metadata',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.authorize=true;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects a historical register count exceeding limit',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=65;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects historical register count as unsafe integer',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=Number.MAX_SAFE_INTEGER+1;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects noncanonical historical checkpoint ID',()=>{
 const b=basis();b.checkpoints[0].body.checkpointId='with spaces';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects historical checkpoint missing ID',()=>{
 const b=basis();b.checkpoints[0].body.checkpointId='';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects uppercase historical register hash',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.head='A'.repeat(64);
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects historical root-pin namespace that is not identifier',()=>{
 const b=basis();b.pin.namespace='invalid namespace';
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 refuses valid-looking signatures without verified upstream proof',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature=
 Buffer.alloc(64,7).toString('base64');
 denied(check(b));
});

test('NEO-191 rejects duplicate historical checkpoint ID before upstream replay',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects duplicate historical checkpoint ID with distinct envelope',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.registerPosition.count=2;second.body.previousHash=a;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 historical witness snapshot rejects unknown status',()=>{
 const b=basis();b.snapshots[0][0].status='SUSPENDED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 historical witness snapshot rejects extra authorization field',()=>{
 const b=basis();b.snapshots[0][0].authorized=true;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 denies missing historical checkpoint signature',()=>{
 const b=basis();b.checkpoints[0].attestations[0].signature='';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects oversized historical register count',()=>{
 const b=basis();b.checkpoints[0].body.registerPosition.count=100;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 prevents historical trust-root substitution',()=>{
 const b=basis();b.pin.witnessDigest=a;
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 does not grant authorization with syntactically valid evidence',()=>{
 const b=basis();const r=check(b);denied(r);
 assert.equal(r.authorized,false);
});

test('NEO-191 refuses altered historical checkpoint predecessor before signature replay',()=>{
 const b=basis();b.checkpoints[0].body.previousHash=a;
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 refuses second checkpoint with unlinked predecessor',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 refuses repeated historical register position',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 refuses regressing historical register count',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;
 b.checkpoints[0].body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 refuses missing predecessor hash structurally',()=>{
 const b=basis();delete b.checkpoints[0].body.previousHash;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects unauthorized externally pinned witness metadata',()=>{
 const b=basis();b.pin.authorized=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects history carrying a schema from NEO-154',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-154-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 cannot accept an unattested NEO-157 history',()=>{
 const b=basis();denied(check(b));
});

test('NEO-191 rejects key substitution in the second historical roster snapshot',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;
 second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 b.snapshots[1][0].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects a non-contiguous three-checkpoint predecessor chain',()=>{
 const b=basis(),second=checkpoint(),third=checkpoint();
 second.body.checkpointId='checkpoint-two';second.body.sequence=2;
 second.body.previousHash=a;second.body.registerPosition.count=2;
 second.hash='b'.repeat(64);
 third.body.checkpointId='checkpoint-three';third.body.sequence=3;
 third.body.previousHash=a;third.body.registerPosition.count=3;
 b.checkpoints.push(second,third);b.snapshots.push(roster(),roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 rejects a later checkpoint with decreasing register position',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;
 b.checkpoints[0].body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 rejects unexpected checkpoint witness role metadata',()=>{
 const b=basis();b.checkpoints[0].attestations[0].role='OWNER';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects historical witness identity with whitespace',()=>{
 const b=basis();b.snapshots[0][0].custodianId='invalid custodian';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 rejects missing historical checkpoint witness pin',()=>{
 const b=basis();b.pin=null;denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects a checkpoint with uppercase previous hash',()=>{
 const b=basis();b.checkpoints[0].body.previousHash='A'.repeat(64);
 denied(check(b),'NEO_191_INVALID_HISTORICAL_CHECKPOINT_COMMITMENT');
});
test('NEO-191 rejects a historical checkpoint namespace mutation',()=>{
 const b=basis();b.checkpoints[0].body.namespace='different';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});

test('NEO-191 rejects second checkpoint whose previous hash follows a fork',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.registerPosition.count=2;
 second.body.previousHash='b'.repeat(64);
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 denies duplicate historical checkpoint ID at later position',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.previousHash=a;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects historical snapshot key reuse across custodian IDs',()=>{
 const b=basis();b.snapshots[0][1].publicKeyPem=b.snapshots[0][0].publicKeyPem;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 cannot authorize injected checkpoint merge instruction',()=>{
 const b=basis();b.checkpoints[0].merge=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 refuses historical predecessor when lowercase digest does not match',()=>{
 const b=basis();b.checkpoints[0].body.previousHash='f'.repeat(64);
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 rejects proposed transition from previous NEO-162 signing domain',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-162-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 denies a historical witness snapshot with unexpected privilege',()=>{
 const b=basis();b.snapshots[0][0].rootAuthority=true;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 maintains no-authority result for unverified checkpoint evidence',()=>{
 const r=check(basis());denied(r);assert.equal(r.authorized,false);
});

test('NEO-191 rejects a replayed checkpoint ID after a different prior head',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.previousHash=a;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects an unexpected second-snapshot custodian',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.checkpointId='checkpoint-two';second.body.previousHash=a;
 second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 b.snapshots[1][1].custodianId='witness-new';
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 refuses a changed second-snapshot public key for the same custodian',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.checkpointId='checkpoint-two';second.body.previousHash=a;
 second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 b.snapshots[1][1].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects NEO-166 checkpoint signatures as a downgraded schema',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-166-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects a forged historical checkpoint sequence as a gap',()=>{
 const b=basis();b.checkpoints[0].body.sequence=3;
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects identity reuse for different signing key inside one snapshot',()=>{
 const b=basis();b.snapshots[0][1].custodianId=b.snapshots[0][0].custodianId;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 denies added authority metadata on an independently pinned witness root',()=>{
 const b=basis();b.pin.signingAuthority=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects rollback of a historical register count between checkpoints',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.checkpointId='checkpoint-two';second.body.previousHash=a;
 b.checkpoints[0].body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});

test('NEO-191 rejects a later snapshot that substitutes an old witness SPKI',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 b.snapshots[1][0].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects an old signing-domain checkpoint in an otherwise shaped history',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-170-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 denies a second checkpoint whose predecessor no longer equals the prior hash',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.registerPosition.count=2;
 second.body.previousHash='b'.repeat(64);
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 rejects a historical checkpoint with a repeated identity',()=>{
 const b=basis(),second=checkpoint();second.body.sequence=2;
 second.body.previousHash=a;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects a revoked witness in a later historical snapshot',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;second.body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 b.snapshots[1][1].status='REVOKED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 forbids bypassing the independent root with unauthorized pin metadata',()=>{
 const b=basis();b.pin.keyRotationAuthorized=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects a repeated witness attestation even with two valid-length signatures',()=>{
 const b=basis();b.checkpoints[0].attestations[1].custodianId='witness-a';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 prevents historical register position regression',()=>{
 const b=basis(),second=checkpoint();second.body.checkpointId='checkpoint-two';
 second.body.sequence=2;second.body.previousHash=a;
 b.checkpoints[0].body.registerPosition.count=2;
 b.checkpoints.push(second);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 remains HOLD when upstream NEO-190 checkpoint evidence is missing',()=>{
 const result=check(basis());denied(result);assert.equal(result.authorized,false);
});
test('NEO-191 rejects a checkpoint with an injected delegated execution field',()=>{
 const b=basis();b.checkpoints[0].body.execute=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});

test('NEO-191 rejects a NEO-174 checkpoint in NEO-190 historical stream',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-174-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 refuses later witness public key substitution even with the same signer ID',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][0].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects second checkpoint sequence rollback',()=>{
 const b=basis(),next=checkpoint();
 next.body.checkpointId='checkpoint-second';next.body.previousHash=a;
 next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 denies a full-length but unknown Ed25519 witness signer',()=>{
 const b=basis();b.checkpoints[0].attestations[1].custodianId='unknown-signer';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects injection of a key-rotation authority into the historical roster',()=>{
 const b=basis();b.snapshots[0][0].keyRotationAllowed=true;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 refuses a checkpoint predecessor changed away from genesis',()=>{
 const b=basis();b.checkpoints[0].body.previousHash='f'.repeat(64);
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 refuses second checkpoint key ID reassignment',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][0].custodianId='different-id';
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects appended executable action on historical checkpoint',()=>{
 const b=basis();b.checkpoints[0].body.execute=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 denies duplicate later checkpoint identifier before upstream signature replay',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 remains HOLD when the underlying NEO-190 authenticated history is absent',()=>{
 const r=check(basis());denied(r);assert.equal(r.authorized,false);
});

test('NEO-191 rejects a downgraded NEO-178 historical checkpoint',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-178-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects a successor SPKI substitution after an authenticated-looking first snapshot',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][1].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects repeated historical checkpoint IDs',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects a later checkpoint with a broken SHA-256 predecessor',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash='f'.repeat(64);next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 denies an inactive signer in later history',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][1].status='REVOKED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 denies trust escalation on the externally pinned root object',()=>{
 const b=basis();b.pin.autoActivate=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects a checkpoint with an additional merge capability',()=>{
 const b=basis();b.checkpoints[0].body.merge=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects signer-slot aliasing under a different witness key',()=>{
 const b=basis();b.checkpoints[0].attestations[1].custodianId='witness-a';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 rejects historical register count that does not advance',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 never authorizes a structurally plausible but unsigned checkpoint',()=>{
 const r=check(basis());denied(r);assert.equal(r.authorized,false);
});

test('NEO-191 refuses predecessor NEO-182 checkpoint schema in NEO-190 history',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-182-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 rejects historical replacement of the signer SPKI without outside authorization',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][0].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 rejects a replayed checkpoint ID in later history',()=>{
 const b=basis(),next=checkpoint();next.body.sequence=2;
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects a later checkpoint with an unrelated predecessor',()=>{
 const b=basis(),next=checkpoint();next.body.sequence=2;
 next.body.checkpointId='checkpoint-second';
 next.body.previousHash='f'.repeat(64);next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 rejects an inactive historical witness',()=>{
 const b=basis();b.snapshots[0][1].status='REVOKED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 rejects externally pinned witness root carrying activation privileges',()=>{
 const b=basis();b.pin.autoActivate=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 rejects historical witness identity aliasing',()=>{
 const b=basis();b.snapshots[0][1].custodianId='witness-a';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 rejects unexpected deployment flag in checkpoint body',()=>{
 const b=basis();b.checkpoints[0].body.deploy=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 rejects checkpoint history when register position does not increase',()=>{
 const b=basis(),next=checkpoint();next.body.sequence=2;
 next.body.checkpointId='checkpoint-second';next.body.previousHash=a;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 does not mistake structural continuity for valid upstream signatures',()=>{
 const r=check(basis());denied(r);assert.equal(r.authorized,false);
});

test('NEO-191 refuses NEO-186 schema downgrade in historical NEO-190 checkpoints',()=>{
 const b=basis();b.checkpoints[0].body.schema='NEO-186-WITNESS-SUCCESSION-CHECKPOINT-v1';
 denied(check(b),'NEO_191_HISTORICAL_CHECKPOINT_BODY_MISMATCH');
});
test('NEO-191 refuses a historical Ed25519 SPKI key substitution',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][0].publicKeyPem=keys[2].publicKey.export({format:'pem',type:'spki'});
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 refuses a historical witness identity reassignment',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 b.snapshots[1][0].custodianId='another-witness';
 denied(check(b),'NEO_191_UNAPPROVED_WITNESS_ROSTER_CHANGE');
});
test('NEO-191 refuses a historical revoked witness even when attestation envelope exists',()=>{
 const b=basis();b.snapshots[0][0].status='REVOKED';
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 rejects extra authority metadata in historical witness snapshot',()=>{
 const b=basis();b.snapshots[0][0].canActivate=true;
 denied(check(b),'NEO_191_INVALID_HISTORICAL_WITNESS_ROSTER');
});
test('NEO-191 rejects duplicate historical checkpoint ID',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.previousHash=a;
 next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_REPLAYED_HISTORICAL_CHECKPOINT_ID');
});
test('NEO-191 rejects broken second checkpoint predecessor SHA-256',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash='f'.repeat(64);next.body.registerPosition.count=2;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_BROKEN_HISTORICAL_PREDECESSOR');
});
test('NEO-191 rejects nonmonotone NEO-189 historical register count',()=>{
 const b=basis(),next=checkpoint();
 next.body.sequence=2;next.body.checkpointId='checkpoint-second';
 next.body.previousHash=a;
 b.checkpoints.push(next);b.snapshots.push(roster());
 denied(check(b),'NEO_191_NONMONOTONIC_HISTORICAL_REGISTER');
});
test('NEO-191 fails closed on unknown historical attester',()=>{
 const b=basis();b.checkpoints[0].attestations[1].custodianId='unknown-signer';
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_ID_MISMATCH');
});
test('NEO-191 fails closed on forbidden public deployment flag in checkpoint body',()=>{
 const b=basis();b.checkpoints[0].body.deploy=true;
 denied(check(b),'NEO_191_CHECKPOINT_WITNESS_QUORUM_MISMATCH');
});
test('NEO-191 refuses external witness root with unauthorized activation field',()=>{
 const b=basis();b.pin.autoActivate=true;
 denied(check(b),'INVALID_NEO_191_INPUT');
});
test('NEO-191 does not grant signing authority without verified NEO-190 history',()=>{
 const r=check(basis());denied(r);assert.equal(r.authorized,false);
});
