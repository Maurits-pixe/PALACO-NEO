import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {checkpointWitnessSuccessionPayload210 as payload,
 checkpointWitnessSuccessionHash210 as hash,
 checkpointWitnessSuccessionWitnessDigest210 as digest,
 checkpointWitnessSuccessionPrefixDigest210 as prefix,
 verifyCheckpointWitnessEnvelope210 as envelope}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses211 as full}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';

// Ephemeral test-only keys. The synthetic register is not a trusted history.
const zero='0'.repeat(64), namespace='neo212-test';
function fixture(){
 const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roster=keys.map((k,i)=>({namespace,custodianId:'witness-'+i,
  publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'}));
 const pin={namespace,witnessDigest:digest(namespace,roster)};
 const history=[{sequence:1,transitionId:'test-proposal-1',head:'a'.repeat(64),
  proposedWitnessDigest:'b'.repeat(64)}];
 const body={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,
  checkpointId:'checkpoint-one',sequence:1,previousHash:zero,
  registerPosition:{count:1,head:history[0].head},
  registerHistoryDigest:prefix(history),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const attestations=roster.map((r,i)=>({custodianId:r.custodianId,
  signature:sign(null,payload(body,r.custodianId),keys[i].privateKey).toString('base64')}));
 return {keys,roster,pin,entry:{body,attestations,hash:hash(body,attestations)}};
}
const check=f=>envelope(f.entry,f.roster,f.pin);
function denied(r,reason){assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);}
test('NEO-212 authentic independent two-witness checkpoint envelope verifies HOLD only',()=>{
 const f=fixture(),r=check(f);assert.equal(r.ok,true);
 assert.equal(r.phase,'SIGNED_ENVELOPE_ONLY_HOLD');assert.equal(r.authorized,false);
 assert.equal(r.candidate,null);assert.ok(Object.isFrozen(r));
});
test('NEO-212 valid reordered attestations and roster preserve canonical commitment',()=>{
 const f=fixture();f.entry.attestations.reverse();f.roster.reverse();assert.equal(check(f).ok,true);
});
test('NEO-212 mutation of register head fails despite recomputed envelope hash',()=>{
 const f=fixture();f.entry.body.registerPosition.head='c'.repeat(64);
 f.entry.hash=hash(f.entry.body,f.entry.attestations);denied(check(f),'NEO_210_FORGED_WITNESS_SIGNATURE');
});
test('NEO-212 wrong signing key fails even with canonical signature and hash',()=>{
 const f=fixture();const a=f.entry.attestations[0];
 a.signature=sign(null,payload(f.entry.body,a.custodianId),f.keys[1].privateKey).toString('base64');
 f.entry.hash=hash(f.entry.body,f.entry.attestations);denied(check(f),'NEO_210_FORGED_WITNESS_SIGNATURE');
});
test('NEO-212 altered envelope hash fails with valid signatures',()=>{
 const f=fixture();f.entry.hash=zero;denied(check(f),'NEO_210_CHECKPOINT_HASH_MISMATCH');
});
test('NEO-212 missing witness quorum fails',()=>{
 const f=fixture();f.entry.attestations.pop();denied(check(f),'NEO_210_WITNESS_QUORUM_MISSING');
});
test('NEO-212 duplicate witness identity fails',()=>{
 const f=fixture();f.entry.attestations[1]={...f.entry.attestations[0]};
 denied(check(f),'NEO_210_DUPLICATE_OR_UNKNOWN_WITNESS');
});
test('NEO-212 independent external pin substitution fails',()=>{
 const f=fixture();f.pin.witnessDigest=zero;denied(check(f),'NEO_210_EXTERNAL_WITNESS_PIN_MISMATCH');
});
test('NEO-212 shared Ed25519 key fails roster validation',()=>{
 const f=fixture();f.roster[1].publicKeyPem=f.roster[0].publicKeyPem;
 denied(check(f),'NEO_210_INVALID_WITNESS_ROSTER');
});
test('NEO-212 signed envelope cannot bypass complete upstream evidence verification',()=>{
 const f=fixture();assert.equal(check(f).ok,true);
 const r=full([],{}, {count:0,head:zero},[f.entry],[f.roster],f.pin,{count:0,head:zero});
 assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 assert.equal(r.reason,'NEO_210_NEO_209_INVALID_NEO_209_INPUT');
});
