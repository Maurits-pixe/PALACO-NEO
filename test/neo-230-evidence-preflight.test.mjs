import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {verifyCheckpointWitnessSuccessionCheckpoints210 as full210,verifyCheckpointWitnessEnvelope210 as envelope,checkpointWitnessSuccessionPayload210 as payload,checkpointWitnessSuccessionHash210 as hash,checkpointWitnessSuccessionWitnessDigest210 as digest} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses211 as full211} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const invalid=fail('NEO_230_INVALID_EVIDENCE_GRAPH');
const zero='0'.repeat(64),namespace='neo230-test';
function fixture(){
 const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roster=keys.map((k,i)=>({namespace,custodianId:'witness-'+i,publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'}));
 const pin={namespace,witnessDigest:digest(namespace,roster)};
 const body={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-one',sequence:1,previousHash:zero,registerPosition:{count:1,head:'a'.repeat(64)},registerHistoryDigest:'b'.repeat(64),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const attestations=roster.map((r,i)=>({custodianId:r.custodianId,signature:sign(null,payload(body,r.custodianId),keys[i].privateKey).toString('base64')}));
 return {entry:{body,attestations,hash:hash(body,attestations)},roster,pin};
}
function hostile(){
 let calls=0;const trap=()=>{calls++;throw Error('must not inspect');};
 return {proxy:new Proxy({}, {get:trap,getPrototypeOf:trap,ownKeys:trap,getOwnPropertyDescriptor:trap}),count:()=>calls};
}
test('NEO-230 snapshot deep freeze, isolation and shared-reference continuity',()=>{
 const child={key:'before'},a={child},b={child};const r=snapshot([a,b]);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 assert.notEqual(r.values[0],a);assert.equal(r.values[0].child,r.values[1].child);
 assert.ok(Object.isFrozen(r.values)&&Object.isFrozen(r.values[0])&&Object.isFrozen(r.values[0].child));
 child.key='after';assert.equal(r.values[0].child.key,'before');assert.equal(child.key,'after');
 assert.throws(()=>{r.values[0].child.key='tampered';},TypeError);
});
test('NEO-230 null prototype and nonenumerable own fields preserved',()=>{
 const x=Object.create(null);Object.defineProperty(x,'secret',{value:{a:1}});
 const r=snapshot([x]);assert.equal(r.ok,true);assert.equal(Object.getPrototypeOf(r.values[0]),null);
 assert.deepEqual(Object.keys(r.values[0]),[]);assert.equal(r.values[0].secret.a,1);
});
test('NEO-230 own __proto__ field copied without prototype mutation',()=>{
 const x=JSON.parse('{"__proto__":{"marker":true}}');const r=snapshot([x]);
 assert.equal(r.ok,true);assert.equal(Object.getPrototypeOf(r.values[0]),Object.prototype);
 assert.equal(Object.hasOwn(r.values[0],'__proto__'),true);assert.equal(r.values[0].__proto__.marker,true);
});
test('NEO-230 sparse arrays preserved and frozen',()=>{
 const x=new Array(7);x[5]='value';const r=snapshot([x]);assert.equal(r.ok,true);
 assert.equal(r.values[0].length,7);assert.equal(0 in r.values[0],false);assert.equal(r.values[0][5],'value');
});
test('NEO-230 deep proxy denied without trap invocation',()=>{
 const h=hostile();assert.deepEqual(snapshot([{a:{b:h.proxy}}]),invalid);assert.equal(h.count(),0);
});
test('NEO-230 getter denied without invocation',()=>{
 let called=false;const x=Object.defineProperty({},'secret',{get(){called=true;return 1;}});
 assert.deepEqual(snapshot([x]),invalid);assert.equal(called,false);
});
test('NEO-230 callable values, symbol keys and opaque containers rejected',()=>{
 for(const x of [{a:()=>{}},{[Symbol('x')]:1},new Map(),new Set(),new Uint8Array(2)])
  assert.deepEqual(snapshot([x]),invalid);
});
test('NEO-230 cyclic input rejected instead of entering recursive replay',()=>{
 const x={};x.self=x;assert.deepEqual(snapshot([x]),fail('NEO_230_CYCLIC_EVIDENCE'));
});
test('NEO-230 depth limit rejects excessive nesting',()=>{
 let x={};for(let i=0;i<513;i++)x={child:x};
 assert.deepEqual(snapshot([x]),fail('NEO_230_PREFLIGHT_DEPTH_LIMIT'));
});
test('NEO-230 sparse oversized array denied before enumeration',()=>{
 assert.deepEqual(snapshot([new Array(100001)]),fail('NEO_230_PREFLIGHT_ARRAY_LIMIT'));
});
test('NEO-230 field cap rejects oversized dense input',()=>{
 assert.deepEqual(snapshot([new Array(100000).fill(null)]),fail('NEO_230_PREFLIGHT_FIELDS_LIMIT'));
});
test('NEO-230 string bytes cap rejects oversized input',()=>{
 assert.deepEqual(snapshot(['x'.repeat(16*1024*1024)]),fail('NEO_230_PREFLIGHT_BYTES_LIMIT'));
});
test('NEO-230 aggregate preflight fields sticky across nested snapshots',()=>{
 const x=new Array(70000).fill(null);
 const r=scope(()=>{assert.equal(snapshot([x]).ok,true);assert.equal(snapshot([x]).ok,true);
  assert.deepEqual(snapshot([x]),fail('NEO_230_TOTAL_PREFLIGHT_FIELDS_LIMIT'));return {ok:true};});
 assert.deepEqual(r,fail('NEO_230_TOTAL_PREFLIGHT_FIELDS_LIMIT'));assert.equal(scope(()=>snapshot([{}])).ok,true);
});
test('NEO-230 aggregate preflight bytes sticky across snapshots',()=>{
 const x='x'.repeat(12*1024*1024);
 const r=scope(()=>{assert.equal(snapshot([x]).ok,true);assert.equal(snapshot([x]).ok,true);
  assert.deepEqual(snapshot([x]),fail('NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT'));return {ok:true};});
 assert.deepEqual(r,fail('NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT'));
});
test('NEO-230 NEO-210 public full entry denies hostile context before schema access',()=>{
 const h=hostile();assert.deepEqual(full210([],h.proxy,null,[],[],null,null),invalid);assert.equal(h.count(),0);
});
test('NEO-230 NEO-211 public full entry denies hostile context before schema access',()=>{
 const h=hostile();assert.deepEqual(full211([],h.proxy,null,[],[],null,null),invalid);assert.equal(h.count(),0);
});
test('NEO-230 signed-envelope entry denies malicious pin getter without execution',()=>{
 const f=fixture();let called=false;
 Object.defineProperty(f.pin,'witnessDigest',{get(){called=true;return zero;}});
 assert.deepEqual(envelope(f.entry,f.roster,f.pin),invalid);assert.equal(called,false);
});
test('NEO-230 authentic signed envelope still verifies HOLD only after snapshot',()=>{
 const f=fixture();const r=envelope(f.entry,f.roster,f.pin);
 assert.deepEqual(r,{ok:true,phase:'SIGNED_ENVELOPE_ONLY_HOLD',reason:'SIGNATURES_AND_HASH_VERIFIED_NO_AUTHORITY',authorized:false,candidate:null});
 assert.equal(Object.isFrozen(f.entry),false);
});
test('NEO-230 altered signed envelope remains cryptographically rejected',()=>{
 const f=fixture();f.entry.body.registerPosition.head='c'.repeat(64);f.entry.hash=hash(f.entry.body,f.entry.attestations);
 assert.deepEqual(envelope(f.entry,f.roster,f.pin),fail('NEO_210_FORGED_WITNESS_SIGNATURE'));
});
test('NEO-230 authentic envelope does not bypass complete upstream evidence',()=>{
 const f=fixture();assert.equal(envelope(f.entry,f.roster,f.pin).ok,true);
 const r=full211([],{}, {count:0,head:zero},[f.entry],[f.roster],f.pin,{count:0,head:zero});
 assert.deepEqual(r,fail('NEO_210_NEO_209_INVALID_NEO_209_INPUT'));
});
