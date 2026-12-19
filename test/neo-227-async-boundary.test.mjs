import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify,scanHistoricalWitnessKeys as scan} from '../src/historical-witness-key-separation.mjs';
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-227 boundary fixture');
const signature=sign(null,message,key.privateKey);
const check=()=>verify(null,message,key.publicKey,signature);
const good=()=>({ok:true,authorized:false,candidate:null});
const denied=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const boundary=denied('NEO_227_ASYNC_SCOPE_BOUNDARY'),closed=denied('NEO_227_CLOSED_SCOPE');
test('NEO-227 async function rejected before invocation',()=>{
 let called=false;
 assert.deepEqual(scope(async()=>{called=true;return good();}),boundary);
 assert.equal(called,false);
});
test('NEO-227 generator function rejected before invocation',()=>{
 let called=false;
 assert.deepEqual(scope(function*(){called=true;yield good();}),boundary);
 assert.equal(called,false);
});
test('NEO-227 synchronous callback returning promise rejected',()=>assert.deepEqual(scope(()=>Promise.resolve(good())),boundary));
test('NEO-227 then getter rejected without invoking getter',()=>{
 let called=false;
 const x=Object.defineProperty({},'then',{get(){called=true;return ()=>{};}});
 assert.deepEqual(scope(()=>x),boundary);assert.equal(called,false);
});
test('NEO-227 inherited thenable rejected without invoking then',()=>{
 let called=false;
 const x=Object.create({then(){called=true;}});
 assert.deepEqual(scope(()=>x),boundary);assert.equal(called,false);
});
test('NEO-227 result proxy rejected without invoking traps',()=>{
 let called=false;
 const x=new Proxy({}, {getPrototypeOf(){called=true;throw Error('trap');},getOwnPropertyDescriptor(){called=true;throw Error('trap');}});
 assert.deepEqual(scope(()=>x),boundary);assert.equal(called,false);
});
test('NEO-227 nested asynchronous boundary denial is sticky at root',()=>{
 const r=scope(()=>{
  assert.deepEqual(scope(()=>Promise.resolve(good())),boundary);
  assert.equal(check(),false);
  return good();
 });
 assert.deepEqual(r,boundary);
});
test('NEO-227 escaped microtask cannot open fresh scope or verify signatures',async()=>{
 let pending;
 assert.deepEqual(scope(()=>{
  pending=Promise.resolve().then(()=>({signature:check(),scope:scope(good),scan:scan(210,[],{},[])}));
  return good();
 }),good());
 assert.deepEqual(await pending,{signature:false,scope:closed,scan:closed});
 assert.equal(scope(()=>({ok:check(),authorized:false})).ok,true);
});
test('NEO-227 escaped timer from thrown scope remains closed',async()=>{
 let pending;
 assert.throws(()=>scope(()=>{
  pending=new Promise(resolve=>setImmediate(()=>resolve(scope(good))));
  throw Error('fixture');
 }),/fixture/);
 assert.deepEqual(await pending,closed);
 assert.deepEqual(scope(good),good());
});
test('NEO-227 independent asynchronous tasks retain separate synchronous scopes',async()=>{
 const outcomes=await Promise.all([1,2,3].map(async()=>{await Promise.resolve();return scope(()=>({ok:check(),authorized:false}));}));
 assert.deepEqual(outcomes,Array(3).fill({ok:true,authorized:false}));
});
test('NEO-227 typed denial remains compatible at async boundary',()=>{
 assert.deepEqual(scope(()=>Promise.resolve(good()),reason=>Object.freeze({phase:'HOLD',reason,authorized:false})),{phase:'HOLD',reason:'NEO_227_ASYNC_SCOPE_BOUNDARY',authorized:false});
});
test('NEO-227 ordinary synchronous nested result remains valid',()=>assert.deepEqual(scope(()=>scope(good)),good()));
