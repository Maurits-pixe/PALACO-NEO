import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {verifyCheckpointWitnessSuccessionCheckpoints210 as full210} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const work='NEO_232_EXPANDED_WORK_LIMIT',bytes='NEO_232_SERIALIZATION_BYTES_LIMIT';
const totalWork='NEO_232_TOTAL_EXPANDED_WORK_LIMIT',totalBytes='NEO_232_TOTAL_SERIALIZATION_BYTES_LIMIT';
const diamond=(n)=>{let x={leaf:true};for(let i=0;i<n;i++)x={a:x,b:x};return x;};
test('NEO-232 small diamond remains frozen, shared and non-authorizing',()=>{
 const r=snapshot([diamond(8)]);assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.values[0].a,r.values[0].b);assert.ok(Object.isFrozen(r.values[0].a));
});
test('NEO-232 compact exponential diamond denied before expansion',()=>{
 assert.deepEqual(snapshot([diamond(25)]),fail(work));
});
test('NEO-232 repeated sparse arrays charge logical slots',()=>{
 const a=new Array(100000);assert.deepEqual(snapshot([Array(11).fill(a)]),fail(work));
});
test('NEO-232 sparse array accepted at modest logical expansion',()=>{
 const a=new Array(100000);const r=snapshot([a,a]);assert.equal(r.ok,true);
 assert.equal(r.values[0],r.values[1]);assert.equal(0 in r.values[0],false);
});
test('NEO-232 repeated long shared strings charge expansion not allocation',()=>{
 const x={data:'x'.repeat(1024*1024)};assert.deepEqual(snapshot([Array(32).fill(x)]),fail(bytes));
});
test('NEO-232 escape-heavy strings receive conservative UTF-16 bound',()=>{
 const x={data:'\u0000'.repeat(1024*1024)};assert.deepEqual(snapshot([Array(32).fill(x)]),fail(bytes));
});
test('NEO-232 nonenumerable own fields contribute to expansion',()=>{
 let x={};for(let i=0;i<25;i++){const y={};Object.defineProperties(y,{a:{value:x},b:{value:x}});x=y;}
 assert.deepEqual(snapshot([x]),fail(work));
});
test('NEO-232 scope-minted aliases cannot bypass logical expansion',()=>{
 scope(()=>{const a=snapshot([diamond(10)]);assert.equal(a.ok,true);
 assert.deepEqual(snapshot([Array(1000).fill(a.values[0])]),fail(work));});
});
test('NEO-232 scope-minted aliases cannot bypass serialization ceiling',()=>{
 scope(()=>{const a=snapshot([{data:'x'.repeat(8*1024*1024)}]);assert.equal(a.ok,true);
 assert.deepEqual(snapshot([Array(3).fill(a.values[0])]),fail(bytes));});
});
test('NEO-232 aggregate expanded work is sticky across reuse',()=>{
 const r=scope(()=>{const a=snapshot([new Array(100000)]);assert.equal(a.ok,true);
 let last;for(let i=0;i<85;i++){last=snapshot([a.values[0]]);if(!last.ok)break;}
 assert.deepEqual(last,fail(totalWork));assert.deepEqual(snapshot([{}]),fail(totalWork));return {ok:true};});
 assert.deepEqual(r,fail(totalWork));assert.equal(scope(()=>snapshot([{}])).ok,true);
});
test('NEO-232 aggregate serialization bound is sticky across reuse',()=>{
 const r=scope(()=>{const a=snapshot([{data:'x'.repeat(8*1024*1024)}]);assert.equal(a.ok,true);
 for(let i=0;i<9;i++)assert.equal(snapshot([a.values[0]]).ok,true);
 assert.deepEqual(snapshot([a.values[0]]),fail(totalBytes));return {ok:true};});
 assert.deepEqual(r,fail(totalBytes));assert.equal(scope(()=>snapshot([{}])).ok,true);
});
test('NEO-232 public 210 entry rejects oversized evidence before upstream reads',()=>{
 assert.deepEqual(full210([],diamond(25),null,[],[],null,null),fail(work));
});
