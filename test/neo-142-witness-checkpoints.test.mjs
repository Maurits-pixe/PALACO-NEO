import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload142 as payload,
 checkpointWitnessSuccessionHash142 as hash,
 checkpointWitnessSuccessionWitnessDigest142 as digest,
 checkpointWitnessSuccessionPrefixDigest142 as prefix,
 verifyCheckpointWitnessSuccessionCheckpoints142 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_142 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';

const z='0'.repeat(64),a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const row=(id,k)=>({namespace:'neo142',custodianId:id,
 publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'});
const keys=[kp(),kp()];
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const body=()=>({schema:'NEO-142-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo142',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'});
const deny=(checkpoints=[],floor=genesis,pin={namespace:'neo142',witnessDigest:digest('neo142',roster())})=>
 check([],{},genesis,checkpoints,roster(),pin,floor);
const hold=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-142 immutable genesis anchor',()=>{assert.equal(genesis.count,0);
 assert.equal(genesis.head,z);assert.equal(Object.isFrozen(genesis),true);});
test('NEO-142 canonical Ed25519 witness root ignores roster order',()=>{
 assert.equal(digest('neo142',roster()),digest('neo142',roster().reverse()));
});
test('NEO-142 distinct witness keys produce different root',()=>{
 const r=roster();r[1]=row('witness-b',kp());
 assert.notEqual(digest('neo142',r),digest('neo142',roster()));
});
test('NEO-142 refuses public key reuse',()=>{
 const r=roster();r[1]=row('witness-b',keys[0]);
 assert.throws(()=>digest('neo142',r),/SHARED_NEO_142_WITNESS_KEY/);
});
test('NEO-142 refuses revoked witness',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo142',r),/INVALID_NEO_142_WITNESS_ROSTER/);
});
test('NEO-142 refuses duplicate witness identity',()=>{
 const r=roster();r[1].custodianId='witness-a';
 assert.throws(()=>digest('neo142',r),/INVALID_NEO_142_WITNESS_ROSTER/);
});
test('NEO-142 refuses wrong witness namespace',()=>{
 assert.throws(()=>digest('other',roster()),/INVALID_NEO_142_WITNESS_ROSTER/);
});
test('NEO-142 signed payload is domain-separated and signer-bound',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
 assert.match(payload(b,'witness-a').toString(),/PALACO-NEO-142/);
});
test('NEO-142 Ed25519 attestation verifies exact signed bytes',()=>{
 const b=body(),bytes=payload(b,'witness-a'),signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-142 checkpoint hash deterministic under attestation permutation',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-142 refuses duplicate attester on checkpoint hash',()=>{
 const b=body(),one={custodianId:'witness-a',signature:sign(null,payload(b,'witness-a'),keys[0].privateKey).toString('base64')};
 assert.throws(()=>hash(b,[one,one]),/INVALID_NEO_142_ATTESTATIONS/);
});
test('NEO-142 refuses an activation action',()=>{
 const b=body();b.action='ACTIVATE';assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
test('NEO-142 refuses malformed checkpoint position',()=>{
 const b=body();b.registerPosition.count=-1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
test('NEO-142 prefix digest validates exact evidence schema',()=>{
 assert.throws(()=>prefix([{sequence:1,transitionId:'transition-1',head:a,proposedWitnessDigest:a,activate:true}]),/INVALID_NEO_142_PREFIX/);
});
test('NEO-142 refuses checkpoint rollback against external floor',()=>hold(deny([],{count:1,head:a})));
test('NEO-142 rejects tampered independently pinned witness root',()=>hold(deny([],genesis,{namespace:'neo142',witnessDigest:a})));
test('NEO-142 refuses unverifiable upstream proposal history',()=>hold(deny()));
test('NEO-142 refuses missing external checkpoint floor',()=>hold(deny([],null)));

test('NEO-142 checkpoint commitment binds checkpoint ID',()=>{
 const first=body(),second=body();second.checkpointId='checkpoint-two';
 const attest=x=>roster().map((r,i)=>({custodianId:r.custodianId,
  signature:sign(null,payload(x,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.notEqual(hash(first,attest(first)),hash(second,attest(second)));
});
test('NEO-142 checkpoint commitment binds register head',()=>{
 const first=body(),second=body();second.registerPosition.head='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-142 checkpoint commitment binds register history digest',()=>{
 const first=body(),second=body();second.registerHistoryDigest='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-142 checkpoint commitment binds predecessor',()=>{
 const first=body(),second=body();second.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-142 rejects unexpected key in signing body',()=>{
 const b=body();b.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
test('NEO-142 rejects malformed signature encoding',()=>{
 const b=body();
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:'invalid'},
 {custodianId:'witness-b',signature:'invalid'}]),/INVALID_NEO_142_ATTESTATIONS/);
});
test('NEO-142 checkpoint hash commits attester identities; trust verified separately',()=>{
 const b=body(),sig=Buffer.alloc(64).toString('base64');
 const known=hash(b,[{custodianId:'witness-a',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 const unknown=hash(b,[{custodianId:'unknown',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 assert.notEqual(known,unknown);
});
test('NEO-142 refuses externally pinned checkpoint position with extra fields',()=>{
 hold(deny([],{count:0,head:z,allow:true}));
});

test('NEO-142 checkpoint hashes are signing-domain separated from NEO-138',()=>{
 const b=body();
 assert.match(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-142/);
 assert.doesNotMatch(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-138/);
});
test('NEO-142 prefix commitment depends on historical transition ID',()=>{
 const e={sequence:1,transitionId:'transition-142',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,transitionId:'transition-another'}]));
});
test('NEO-142 prefix commitment depends on register head',()=>{
 const e={sequence:1,transitionId:'transition-142',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,head:'b'.repeat(64)}]));
});
test('NEO-142 signed checkpoint refuses checkpoint with sequence zero',()=>{
 const b=body();b.sequence=0;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
test('NEO-142 signed checkpoint refuses invalid historical prefix digest',()=>{
 const b=body();b.registerHistoryDigest='invalid';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
test('NEO-142 signed checkpoint refuses additional register position metadata',()=>{
 const b=body();b.registerPosition.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_142_SIGNING_PAYLOAD/);
});
