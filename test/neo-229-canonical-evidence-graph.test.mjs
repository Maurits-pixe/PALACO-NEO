import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {scanHistoricalWitnessKeys as scan} from '../src/historical-witness-key-separation.mjs';
import {verifyHistoricalWitnessKeySeparation072 as legacy} from '../src/cas-receipt-custodian-history-attestations.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const denied=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const invalid=denied('NEO_210_INVALID_UPSTREAM_CONTEXT');
const invalidRoster=denied('NEO_210_INVALID_WITNESS_ROSTER');
const good=r=>assert.deepEqual(r,{ok:true,phase:'HISTORICAL_KEY_SEPARATION_ONLY_HOLD',reason:'SUPPLIED_KEY_FIELDS_DISTINCT_NO_AUTHORITY',authorized:false,candidate:null});
const hidden=()=>({publicKeyPem:roster[0].publicKeyPem});
const check=x=>scan(210,roster,{child:x},[]);
const factories=[
 ['Map',()=>new Map([['hidden',hidden()]])],
 ['Set',()=>new Set([hidden()])],
 ['WeakMap',()=>new WeakMap([[{},hidden()]])],
 ['WeakSet',()=>new WeakSet([hidden()])],
 ['Date',()=>new Date(0)],
 ['RegExp',()=>/hidden/],
 ['Promise',()=>Promise.resolve(hidden())],
 ['Error',()=>new Error('fixture')],
 ['ArrayBuffer',()=>new ArrayBuffer(16)],
 ['Uint8Array',()=>new Uint8Array(16)],
 ['DataView',()=>new DataView(new ArrayBuffer(16))],
 ['boxed string',()=>new String('fixture')],
 ['Map iterator',()=>new Map([['hidden',hidden()]]).values()],
 ['Set iterator',()=>new Set([hidden()]).values()],
 ['generator',()=> (function*(){yield hidden();})()],
 ['KeyObject',()=>generateKeyPairSync('ed25519').publicKey]
];
for(const [name,make] of factories){
 test('NEO-229 rejects '+name+' including reparented internal-slot object',()=>{
  assert.deepEqual(check(make()),invalid);
  for(const prototype of [null,Object.prototype]){
   const value=make();Object.setPrototypeOf(value,prototype);
   assert.deepEqual(check(value),invalid);
  }
 });
}
test('NEO-229 custom inherited key denied without executing getter',()=>{
 let called=false;
 const proto=Object.defineProperty({},'publicKeyPem',{get(){called=true;return roster[0].publicKeyPem;}});
 assert.deepEqual(check(Object.create(proto)),invalid);assert.equal(called,false);
});
test('NEO-229 subclassed array denied even with ordinary data',()=>{
 class EvidenceArray extends Array{};assert.deepEqual(check(new EvidenceArray()),invalid);
});
test('NEO-229 custom roster prototype denied',()=>{
 const rows=[...roster];Object.setPrototypeOf(rows,null);
 assert.deepEqual(scan(210,rows,{},[]),invalidRoster);
});
test('NEO-229 custom roster row prototype denied',()=>{
 const row=Object.assign(Object.create({inherited:true}),roster[0]);
 assert.deepEqual(scan(210,[row,roster[1]],{},[]),invalidRoster);
});
test('NEO-229 null prototype records and rows remain valid',()=>{
 const rows=roster.map(r=>Object.assign(Object.create(null),r));
 const child=Object.assign(Object.create(null),{publicKeyPem:other});
 good(scan(210,rows,{child},[]));
});
test('NEO-229 symbol and nonenumerable own fields remain inspected',()=>{
 const x={};Object.defineProperty(x,Symbol('hidden'),{value:hidden()});
 assert.deepEqual(check(x),denied('NEO_210_NONINDEPENDENT_WITNESS_KEY'));
});
test('NEO-229 sparse arrays, cycles and shared own data remain supported',()=>{
 const x=[];x[8]={publicKeyPem:other};x[9]=x;x[10]=x[8];
 good(scan(210,roster,x,[x]));
});
test('NEO-229 inherited base prototype key getter never invoked',()=>{
 let called=false;
 Object.defineProperty(Object.prototype,'publicKeyPem',{configurable:true,get(){called=true;return roster[0].publicKeyPem;}});
 let result;
 try{result=scan(210,roster,{},[]);}
 finally{delete Object.prototype.publicKeyPem;}
 assert.deepEqual(result,invalid);assert.equal(called,false);
});
test('NEO-229 inherited array prototype key denied',()=>{
 Object.defineProperty(Array.prototype,'publicKeyPem',{configurable:true,value:roster[0].publicKeyPem});
 let result;
 try{result=scan(210,roster,{},[]);}
 finally{delete Array.prototype.publicKeyPem;}
 assert.deepEqual(result,invalid);
});
test('NEO-229 legacy scanner uses identical container boundary',()=>{
 assert.deepEqual(legacy(roster,new Map(),[]),denied('NEO_072_INVALID_UPSTREAM_CONTEXT'));
});
