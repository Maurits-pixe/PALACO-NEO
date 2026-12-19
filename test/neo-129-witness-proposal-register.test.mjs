import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionProposalEntryHash129 as entryHash,
 verifyCheckpointWitnessSuccessionProposalRegister129 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_129 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-129.mjs';

const z='0'.repeat(64), a='a'.repeat(64);
const context=()=>({register:[],upstream:{},registerFloor:null,checkpoints:[],
 witnessSnapshots:[],externalWitnessPin:{namespace:'neo129',witnessDigest:a},
 checkpointFloor:null});
const denied=r=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);
 assert.equal(r.phase,'HOLD');assert.equal(r.candidate,null);};
const key=()=>generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'});
const proposal=()=>({namespace:'neo129',transitionId:'transition-129'});
const entry=()=>({sequence:1,previousHash:z,proposal:proposal(),newRoster:[],
 attestations:[],reviewers:[],hash:a});
test('NEO-129 genesis is immutable zero-position',()=>{
 assert.deepEqual(genesis,{count:0,head:z});assert.equal(Object.isFrozen(genesis),true);
});
test('NEO-129 empty register and externally authenticated genesis verify HOLD',()=>{
 const r=check([],context(),genesis);assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-129 rejects untrusted or missing context',()=>denied(check([],null,genesis)));
test('NEO-129 refuses missing external floor',()=>denied(check([],context(),null)));
test('NEO-129 refuses rollback below external floor',()=>denied(check([],context(),{count:1,head:a})));
test('NEO-129 refuses external genesis fork',()=>denied(check([],context(),{count:0,head:a})));
test('NEO-129 refuses malformed head',()=>denied(check([],context(),{count:0,head:'BAD'})));
test('NEO-129 refuses extra floor fields',()=>denied(check([],context(),{count:0,head:z,active:true})));
test('NEO-129 refuses unknown context fields',()=>denied(check([], {...context(),activate:true},genesis)));
test('NEO-129 refuses broken predecessor hash',()=>{const x=entry();x.previousHash=a;denied(check([x],context(),genesis));});
test('NEO-129 refuses nonmonotone sequence',()=>{const x=entry();x.sequence=2;denied(check([x],context(),genesis));});
test('NEO-129 refuses entry field injection',()=>{const x=entry();x.authorized=true;denied(check([x],context(),genesis));});
test('NEO-129 refuses untrusted proposal evidence',()=>denied(check([entry()],context(),genesis)));
test('NEO-129 refuses missing transition identifier',()=>{const x=entry();delete x.proposal.transitionId;denied(check([x],context(),genesis));});
test('NEO-129 refuses more than 64 entries',()=>denied(check(Array.from({length:65},entry),context(),genesis)));
test('NEO-129 commitment is domain-separated and deterministic',()=>{
 const p=proposal(),review=[{role:'OWNER',reviewerId:'owner-001',publicKeyPem:key(),status:'ACTIVE'}];
 assert.throws(()=>entryHash(1,z,p,[],[],review),/INVALID_NEO_129_ROSTER/);
});
test('NEO-129 entry commitment rejects invalid sequence',()=>{
 assert.throws(()=>entryHash(0,z,proposal(),[],[],[]),/INVALID_NEO_129_ENTRY/);
});
test('NEO-129 entry commitment rejects untrusted predecessor',()=>{
 assert.throws(()=>entryHash(1,'INVALID',proposal(),[],[],[]),/INVALID_NEO_129_ENTRY/);
});
