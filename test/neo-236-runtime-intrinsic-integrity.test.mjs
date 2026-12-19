import test from 'node:test';
import assert from 'node:assert/strict';
import {runtimeIntegrity236 as intact} from '../src/runtime-intrinsic-integrity-236.mjs';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope,serializeHistoricalTuple233 as serialize,scanHistoricalWitnessKeys as scan,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {checkpointWitnessSuccessionPrefixDigest210 as digest} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const reason='NEO_236_RUNTIME_INTRINSIC_CHANGED';
const fail={ok:false,phase:'HOLD',reason,authorized:false,candidate:null};
const define=Object.defineProperty,get=Object.getOwnPropertyDescriptor;
function changed(target,key,descriptor,work){
 const original=get(target,key);
 try{define(target,key,descriptor);return work();}
 finally{if(original)define(target,key,original);else delete target[key];}
}
test('NEO-236 clean runtime passes without authorizing',()=>{
 assert.equal(intact(),true);assert.equal(snapshot([{}]).authorized,false);
});
for(const [target,key] of [[Object,'getOwnPropertyDescriptor'],[Object,'freeze'],[Reflect,'ownKeys'],[Array.prototype,'map'],[Array.prototype,'push'],[WeakMap.prototype,'get'],[JSON,'stringify'],[Buffer,'byteLength']]){
 test('NEO-236 detects replaced '+key+' without invoking replacement',()=>{
  let called=false;
  const r=changed(target,key,{value(){called=true;throw Error('must not run');}},()=>snapshot([{}]));
  assert.deepEqual(r,fail);assert.equal(called,false);assert.equal(intact(),true);
 });
}
test('NEO-236 detects getter replacement without executing getter',()=>{
 let called=false;
 const r=changed(Array.prototype,'map',{get(){called=true;throw Error('trap');}},()=>snapshot([{}]));
 assert.deepEqual(r,fail);assert.equal(called,false);
});
test('NEO-236 detects added inherited toJSON hook',()=>{
 let called=false;
 const r=changed(Object.prototype,'toJSON',{configurable:true,value(){called=true;return 0;}},()=>snapshot([{}]));
 assert.deepEqual(r,fail);assert.equal(called,false);
});
test('NEO-236 scope refuses changed runtime before trusted callback',()=>{
 let entered=false;
 const r=changed(Array.prototype,'sort',{value(){throw Error('trap');}},()=>scope(()=>{entered=true;return 1;}));
 assert.deepEqual(r,fail);assert.equal(entered,false);
});
test('NEO-236 observed mutation poisons scope even after restoration',()=>{
 const r=scope(()=>{
  const denied=changed(Array.prototype,'sort',{value(){throw Error('trap');}},()=>snapshot([{}]));
  assert.deepEqual(denied,fail);assert.equal(intact(),true);return {ok:true};
 });
 assert.deepEqual(r,fail);assert.equal(scope(()=>snapshot([{}])).ok,true);
});
test('NEO-236 scope exit rejects mutation left by callback',()=>{
 const original=get(Array.prototype,'sort');let result;
 try{result=scope(()=>{define(Array.prototype,'sort',{value(){throw Error('trap');}});return {ok:true};});}
 finally{define(Array.prototype,'sort',original);}
 assert.deepEqual(result,fail);
});
test('NEO-236 direct scanner and native signature gate reject changed runtime',()=>{
 const r=changed(Reflect,'ownKeys',{value(){throw Error('trap');}},()=>[scan(210,[],{},[]),verify(null,null,null,null)]);
 assert.deepEqual(r,[fail,false]);
});
test('NEO-236 direct serializer and public helper preserve throwing contract',()=>{
 let a,b;
 changed(JSON,'stringify',{value(){throw Error('trap');}},()=>{
  try{serialize([]);}catch(e){a=e.message;}
  try{digest([]);}catch(e){b=e.message;}
 });
 assert.equal(a,reason);assert.equal(b,reason);
});
test('NEO-236 detects descriptor attribute change even if identity unchanged',()=>{
 const d=get(Array.prototype,'map');
 const r=changed(Array.prototype,'map',{writable:!d.writable},()=>snapshot([{}]));
 assert.deepEqual(r,fail);
});
