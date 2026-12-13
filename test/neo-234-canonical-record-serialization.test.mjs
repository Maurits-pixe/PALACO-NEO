import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {serializeHistoricalRecord234 as serialize,serializeHistoricalTuple233 as tuple,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {checkpointWitnessSuccessionProposalEntryHash209 as hash209} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
import {checkpointWitnessSuccessionWitnessDigest206 as digest206} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
const invalid=/NEO_234_INVALID_CANONICAL_RECORD/;
const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
test('NEO-234 record wire bytes match native JSON including Unicode and numeric keys',()=>{
 const x={z:'é😀',a:[{q:'\u0000',p:-0}],10:true,2:null};
 assert.equal(serialize(x),JSON.stringify(x));
});
test('NEO-234 historical insertion order is retained rather than sorted',()=>{
 const a={z:1,a:2},b={a:2,z:1};
 assert.notEqual(serialize(a),serialize(b));
 assert.equal(serialize(a),JSON.stringify(a));assert.equal(serialize(b),JSON.stringify(b));
});
test('NEO-234 null-prototype own __proto__ field is retained as data',()=>{
 const x=Object.create(null);x.__proto__={x:1};x.a=true;
 assert.equal(serialize(x),JSON.stringify(x));assert.equal(Object.getPrototypeOf(x),null);
});
test('NEO-234 shared records are emitted for every reference',()=>{
 const x={a:1};assert.equal(serialize([x,x]),JSON.stringify([x,x]));
});
test('NEO-234 record getters are refused without execution',()=>{
 let called=false;const x={get a(){called=true;return 1;}};
 assert.throws(()=>serialize(x),invalid);assert.equal(called,false);
});
test('NEO-234 hidden and enumerable toJSON properties are denied without execution',()=>{
 let called=false;for(const enumerable of [true,false]){
 const x=Object.defineProperty({a:1},'toJSON',{enumerable,value(){called=true;return 2;}});
 assert.throws(()=>serialize(x),invalid);}assert.equal(called,false);
});
test('NEO-234 hidden fields and symbol keys cannot disappear from commitment',()=>{
 const x=Object.defineProperty({a:1},'secret',{value:2});
 assert.throws(()=>serialize(x),invalid);assert.throws(()=>serialize({[Symbol('x')]:1}),invalid);
});
test('NEO-234 record-mode arrays refuse extra properties and sparse indexes',()=>{
 const a=[1];a.extra=2;assert.throws(()=>serialize(a),invalid);
 const b=[1];Object.defineProperty(b,'0',{enumerable:false});
 assert.throws(()=>serialize(b),invalid);assert.throws(()=>serialize(new Array(2)),invalid);
});
test('NEO-234 proxies and cyclic records are denied',()=>{
 let called=false;const p=new Proxy({},{ownKeys(){called=true;return [];}});
 assert.throws(()=>serialize(p),invalid);assert.equal(called,false);
 const x={};x.x=x;assert.throws(()=>serialize(x),invalid);
});
test('NEO-234 escaped record keys count toward actual byte ceiling',()=>{
 assert.throws(()=>serialize({['\u0000'.repeat(400000)]:1}),/NEO_233_RUNTIME_BYTES_LIMIT/);
});
test('NEO-234 record key work and scope exhaustion remain bounded',()=>{
 const r=scope(()=>serialize(Object.fromEntries(Array.from({length:50001},(_,i)=>['k'+i,0]))));
 assert.deepEqual(r,fail('NEO_233_RUNTIME_WORK_LIMIT'));
});
test('NEO-234 shared actual-runtime budget includes both tuple and record modes',()=>{
 const r=scope(()=>{for(let i=0;i<65535;i++)tuple([]);
 serialize({});assert.throws(()=>tuple([]),/NEO_233_TOTAL_RUNTIME_CALLS_LIMIT/);return {ok:true};});
 assert.deepEqual(r,fail('NEO_233_TOTAL_RUNTIME_CALLS_LIMIT'));
});
test('NEO-234 old tuple-only mode still refuses object records',()=>{
 assert.throws(()=>tuple([{a:1}]),/NEO_233_INVALID_CANONICAL_TUPLE/);
});
test('NEO-234 NEO-209 commitment retains original native JSON SHA-256 bytes',()=>{
 const namespace='neo234',zero='0'.repeat(64);
 const makeKey=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
 const roster=[1,2].map(i=>({namespace,custodianId:'witness-'+i,publicKeyPem:makeKey(),status:'ACTIVE'}));
 const keys=[1,2].map(()=>generateKeyPairSync('ed25519').publicKey);
 const reviewers=keys.map((k,i)=>({reviewerId:'reviewer-'+i,role:i?'SECURITY':'OWNER',publicKeyPem:k.export({type:'spki',format:'pem'}),status:'ACTIVE'}));
 const pinned=reviewers.map((r,i)=>[r.role,r.reviewerId,r.status,createHash('sha256').update(keys[i].export({type:'spki',format:'der'})).digest('hex')]);
 const proposal={action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD',schema:'NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-one',checkpointPosition:{head:'a'.repeat(64),count:1},registerPosition:{count:1,head:'b'.repeat(64)},previousWitnessDigest:'c'.repeat(64),proposedWitnessDigest:'d'.repeat(64)};
 const expected=createHash('sha256').update(JSON.stringify(['PALACO-NEO-209-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,digest206(namespace,roster),[],pinned])).digest('hex');
 assert.equal(hash209(1,zero,proposal,roster,[],reviewers),expected);
 Object.defineProperty(proposal,'hidden',{value:1});
 assert.throws(()=>hash209(1,zero,proposal,roster,[],reviewers),invalid);
});
