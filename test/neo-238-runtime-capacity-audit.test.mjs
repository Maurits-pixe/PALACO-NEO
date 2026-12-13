import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey,KeyObject,Hash,createHash,verify as nativeVerify} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {runtimeIntegrity236 as intact} from '../src/runtime-intrinsic-integrity-236.mjs';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope,serializeHistoricalTuple233 as serialize,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
const reason='NEO_236_RUNTIME_INTRINSIC_CHANGED';
const fail={ok:false,phase:'HOLD',reason,authorized:false,candidate:null};
const key=createPublicKey({key:Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex'),format:'der',type:'spki'});
const signatureHex='e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
const signature=Buffer.from(signatureHex,'hex');
const define=Object.defineProperty,get=Object.getOwnPropertyDescriptor,proto=Object.getPrototypeOf;
const keyProto=proto(key),asymmetricProto=proto(keyProto),iteratorBase=proto(proto([][Symbol.iterator]()));
function changed(target,name,descriptor,work){
 const original=get(target,name);
 try{define(target,name,descriptor);return work();}
 finally{if(original)define(target,name,original);else delete target[name];}
}
for(const [target,name] of [[keyProto,'export'],[asymmetricProto,'asymmetricKeyType'],[asymmetricProto,'asymmetricKeyDetails'],[KeyObject.prototype,'equals'],[Hash.prototype,'copy'],[iteratorBase,Symbol.iterator],[Buffer.prototype,'subarray'],[Object.prototype,'hasOwnProperty']]){
 test('NEO-238 cryptographic/runtime prototype descriptor '+String(name)+' denied',()=>{
  let called=false;
  const r=changed(target,name,{get(){called=true;throw Error('must not run');}},()=>snapshot([{}]));
  assert.deepEqual(r,fail);assert.equal(called,false);assert.equal(intact(),true);
 });
}
test('NEO-238 fixed RFC 8032 Ed25519 reference verifies and modified message fails',()=>{
 assert.equal(scope(()=>verify(null,Buffer.alloc(0),key,signature)),true);
 assert.equal(scope(()=>verify(null,Buffer.from('x'),key,signature)),false);
});
test('NEO-238 key-export mutation denies signature gate without executing hook',()=>{
 let called=false;
 const r=changed(keyProto,'export',{value(){called=true;throw Error('trap');}},()=>verify(null,Buffer.alloc(0),key,signature));
 assert.equal(r,false);assert.equal(called,false);
});
test('NEO-238 genuine runtime preserves fixed SHA-256 reference',()=>{
 const expected='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
 assert.equal(createHash('sha256').update('abc').digest('hex'),expected);
});
// Capacity diagnostics are observational, not wall-clock acceptance thresholds.
// Separate warmup and measurement; report per-operation milliseconds.
function measure(fn,iterations){
 for(let i=0;i<Math.min(50,iterations);i++)fn();
 const samples=[];
 for(let i=0;i<iterations;i++){
  const start=performance.now();fn();samples.push(performance.now()-start);
 }
 samples.sort((a,b)=>a-b);
 const percentile=p=>samples[Math.ceil(samples.length*p)-1];
 return {iterations,p50Ms:percentile(.5),p95Ms:percentile(.95),maxMs:samples.at(-1),totalMs:samples.reduce((a,b)=>a+b,0)};
}
test('NEO-238 capacity diagnostic: intact guard, snapshots, serialization and Ed25519',t=>{
 const record={namespace:'neo238',entries:Array.from({length:64},(_,i)=>({sequence:i+1,head:'a'.repeat(64)}))};
 const tuple=['PALACO-NEO-238-CAPACITY-v1',Array.from({length:64},(_,i)=>[i,'a'.repeat(64)])];
 const expected=JSON.stringify(tuple);
 assert.equal(serialize(tuple),expected);assert.equal(snapshot([record]).ok,true);
 const results={
  guard:measure(()=>{if(!intact())throw Error('guard failed');},1000),
  snapshot64:measure(()=>{if(!snapshot([record]).ok)throw Error('snapshot failed');},200),
  scopedSerialize64:measure(()=>{if(scope(()=>serialize(tuple))!==expected)throw Error('serialization changed');},200),
  scopedEd25519:measure(()=>{if(!scope(()=>verify(null,Buffer.alloc(0),key,signature)))throw Error('signature failed');},100)
 };
 for(const row of Object.values(results)){
  assert.ok(Number.isFinite(row.totalMs)&&row.totalMs>=0);
  assert.ok(row.p50Ms>=0&&row.p95Ms>=row.p50Ms&&row.maxMs>=row.p95Ms);
 }
 t.diagnostic('NEO238_CAPACITY '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,results}));
});

test('NEO-238.1 fixed vector is exactly 64 bytes and native verification succeeds',()=>{
 assert.match(signatureHex,/^[0-9a-f]{128}$/);
 assert.equal(signature.length,64);
 assert.equal(signature.toString('hex'),signatureHex);
 assert.equal(nativeVerify(null,Buffer.alloc(0),key,signature),true);
 assert.equal(nativeVerify(null,Buffer.from('x'),key,signature),false);
});
