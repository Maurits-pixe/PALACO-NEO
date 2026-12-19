import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {withHistoricalHelperPreflight235 as preflight,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import * as m206 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import * as m208 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import * as m209 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
import * as m210 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const helpers=[
 [m206.checkpointWitnessSuccessionPrefixDigest206,p=>[p]],
 [m206.checkpointWitnessSuccessionPayload206,p=>[p,'witness-one']],
 [m206.checkpointWitnessSuccessionHash206,p=>[{},p]],
 [m206.checkpointWitnessSuccessionWitnessDigest206,p=>['neo235',p]],
 [m208.checkpointWitnessSuccessionPayload208,p=>[p,'OWNER','reviewer-one']],
 [m209.checkpointWitnessSuccessionProposalEntryHash209,p=>[1,'0'.repeat(64),{},[],[],p]],
 [m210.checkpointWitnessSuccessionPrefixDigest210,p=>[p]],
 [m210.checkpointWitnessSuccessionPayload210,p=>[p,'witness-one']],
 [m210.checkpointWitnessSuccessionHash210,p=>[{},p]],
 [m210.checkpointWitnessSuccessionWitnessDigest210,p=>['neo235',p]]
];
for(const [helper,args] of helpers)test('NEO-235 '+helper.name+' rejects hostile descriptor before schema reads',()=>{
 let called=false;const trap=()=>{called=true;throw Error('must not inspect');};
 const proxy=new Proxy({}, {get:trap,getPrototypeOf:trap,ownKeys:trap,getOwnPropertyDescriptor:trap});
 assert.throws(()=>helper(...args(proxy)),/NEO_230_INVALID_EVIDENCE_GRAPH/);assert.equal(called,false);
});
test('NEO-235 nested getter denied before trusted helper callback',()=>{
 let called=false,entered=false;const x={get key(){called=true;return 1;}};
 assert.throws(()=>preflight([[x]],()=>{entered=true;}),/NEO_230_INVALID_EVIDENCE_GRAPH/);
 assert.equal(called,false);assert.equal(entered,false);
});
test('NEO-235 caller-frozen object does not bypass preflight or copy isolation',()=>{
 const x=Object.freeze({child:{value:1}});
 assert.equal(preflight([x],copy=>{assert.notEqual(copy,x);assert.ok(Object.isFrozen(copy.child));x.child.value=2;return copy.child.value;}),1);
});
test('NEO-235 sparse and shadowed arrays denied before callback',()=>{
 let entered=false;const shadow=[1];shadow.map=1;
 for(const x of [new Array(2),shadow])assert.throws(()=>preflight([x],()=>{entered=true;}),/NEO_235_INVALID_HELPER_ARRAY/);
 assert.equal(entered,false);
});
test('NEO-235 closed scope cannot invoke public helper',async()=>{
 let pending;scope(()=>{pending=Promise.resolve().then(()=>m210.checkpointWitnessSuccessionPrefixDigest210([]));});
 await assert.rejects(pending,/NEO_227_CLOSED_SCOPE/);
});
test('NEO-235 independent fixed SHA-256 reference vector for signing bytes',()=>{
 const b={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace:'neo235',checkpointId:'checkpoint-one',sequence:1,previousHash:'0'.repeat(64),registerPosition:{count:1,head:'a'.repeat(64)},registerHistoryDigest:'b'.repeat(64),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const p=m210.checkpointWitnessSuccessionPayload210(b,'witness-one');
 assert.ok(Buffer.isBuffer(p));assert.equal(createHash('sha256').update(p).digest('hex'),'aceebe526f65b32fbbc1f2f2066b848fde1eec5fae178fe1ca3616187cff82a1');
});
test('NEO-235 independent fixed SHA-256 reference vector for prefix',()=>{
 const p=[{sequence:1,transitionId:'transition-one',head:'a'.repeat(64),proposedWitnessDigest:'b'.repeat(64)}];
 assert.equal(m210.checkpointWitnessSuccessionPrefixDigest210(p),'bcf87e896a87ba51f8dd4cf8099835ce60d758f5741b130e6a34826df222c757');
});
test('NEO-235 helper scope cannot turn exhaustion into successful bytes',()=>{
 const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
 const r=scope(()=>{const x='x'.repeat(12*1024*1024);
 preflight([x],()=>1);preflight([x],()=>1);
 assert.throws(()=>preflight([x],()=>1),/NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT/);return 'forged success';});
 assert.deepEqual(r,fail('NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT'));
});
