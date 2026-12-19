import test from 'node:test';
import assert from 'node:assert/strict';
import crypto,{Hash} from 'node:crypto';
import {runtimeIntegrity236 as intact} from '../src/runtime-intrinsic-integrity-236.mjs';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope,serializeHistoricalTuple233 as serialize} from '../src/historical-witness-key-separation.mjs';
const reason='NEO_236_RUNTIME_INTRINSIC_CHANGED';
const fail={ok:false,phase:'HOLD',reason,authorized:false,candidate:null};
const define=Object.defineProperty,get=Object.getOwnPropertyDescriptor,proto=Object.getPrototypeOf;
function changed(target,key,descriptor,work){
 const original=get(target,key);
 try{define(target,key,descriptor);return work();}
 finally{if(original)define(target,key,original);else delete target[key];}
}
const arrayIterator=proto([][Symbol.iterator]()),mapIterator=proto(new Map().entries()),setIterator=proto(new Set().values());
for(const [target,key] of [[arrayIterator,'next'],[mapIterator,'next'],[setIterator,'next'],[Array.prototype,'filter'],[String.prototype,'slice'],[Map.prototype,'values'],[Set.prototype,'values'],[crypto,'createHash'],[Hash.prototype,'digest']]){
 test('NEO-237 additional runtime binding '+key+' is checked without executing replacement',()=>{
  let called=false;
  const r=changed(target,key,{value(){called=true;throw Error('must not run');}},()=>snapshot([{}]));
  assert.deepEqual(r,fail);assert.equal(called,false);assert.equal(intact(),true);
 });
}
test('NEO-237 iterator method attribute drift is detected',()=>{
 const d=get(arrayIterator,'next');
 const r=changed(arrayIterator,'next',{writable:!d.writable},()=>snapshot([{}]));
 assert.deepEqual(r,fail);
});
test('NEO-237 getter replacement on crypto binding is not evaluated',()=>{
 let called=false;
 const r=changed(crypto,'createPublicKey',{get(){called=true;throw Error('trap');}},()=>snapshot([{}]));
 assert.deepEqual(r,fail);assert.equal(called,false);
});
test('NEO-237 prototype chain drift is denied',()=>{
 const before=proto(arrayIterator);let r;
 try{Object.setPrototypeOf(arrayIterator,null);r=snapshot([{}]);}
 finally{Object.setPrototypeOf(arrayIterator,before);}
 assert.deepEqual(r,fail);assert.equal(intact(),true);
});
test('NEO-237 throwing callback with runtime drift maps to HOLD',()=>{
 const before=get(Array.prototype,'filter');let r;
 try{r=scope(()=>{define(Array.prototype,'filter',{value(){throw Error('trap');}});throw Error('callback failure');});}
 finally{define(Array.prototype,'filter',before);}
 assert.deepEqual(r,fail);
});
test('NEO-237 ordinary callback error is not silently reclassified',()=>{
 const error=new Error('ordinary');assert.throws(()=>scope(()=>{throw error;}),e=>e===error);
});
test('NEO-237 detected iterator mutation remains sticky after restoration',()=>{
 const r=scope(()=>{
  const denied=changed(arrayIterator,'next',{value(){throw Error('trap');}},()=>snapshot([{}]));
  assert.deepEqual(denied,fail);assert.equal(intact(),true);return {ok:true};
 });
 assert.deepEqual(r,fail);
});
test('NEO-237 original serialization bytes remain unchanged on intact runtime',()=>{
 assert.equal(scope(()=>serialize(['a',1,true,null])),JSON.stringify(['a',1,true,null]));
});
