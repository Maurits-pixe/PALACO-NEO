import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {scanHistoricalWitnessKeys as scan,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {verifyCheckpointWitnessSuccessionCheckpoints210 as full210} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses211 as full211} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const check=(x={},v=210)=>scan(v,roster,x,[]);
const hold=(r,reason)=>assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const good=r=>{assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);};
const repeat=(n,fn)=>{let r;for(let i=0;i<n;i++){r=fn(i);if(!r.ok)return r;}return r;};
test('NEO-219 aggregate scan count permits 128 invocations',()=>good(scope(()=>repeat(128,()=>check()))));
test('NEO-219 aggregate scan count denies invocation 129',()=>hold(scope(()=>repeat(129,()=>check())),'NEO_219_TOTAL_SCANS_LIMIT'));
test('NEO-219 nested scopes share outer scan count',()=>hold(scope(()=>{
 good(repeat(100,()=>check({},72)));
 return scope(()=>repeat(29,()=>check({},78)));
}),'NEO_219_TOTAL_SCANS_LIMIT'));
test('NEO-219 ignored nested budget failure cannot yield success',()=>hold(scope(()=>{
 repeat(129,()=>check());return {ok:true,authorized:false};
}),'NEO_219_TOTAL_SCANS_LIMIT'));
test('NEO-219 independent scope resets counters',()=>{
 hold(scope(()=>repeat(129,()=>check())),'NEO_219_TOTAL_SCANS_LIMIT');
 good(scope(()=>repeat(128,()=>check())));
});
test('NEO-219 scope restored after thrown exception',()=>{
 assert.throws(()=>scope(()=>{repeat(128,()=>check());throw Error('fixture');}),/fixture/);
 good(scope(()=>check()));
});
test('NEO-219 aggregate field budget spans scans',()=>{
 const x=new Array(99997).fill(null);
 good(scope(()=>repeat(10,()=>check(x))));
 hold(scope(()=>repeat(11,()=>check(x))),'NEO_219_TOTAL_FIELDS_LIMIT');
});
test('NEO-219 local field cap remains independent',()=>hold(scope(()=>check(new Array(100001).fill(null))),'NEO_213_HISTORY_SCAN_LIMIT'));
test('NEO-219 aggregate key bytes charge repeated cached PEM fields',()=>{
 const padded=other+' '.repeat(8192-other.length),x=Array.from({length:1023},()=>({publicKeyPem:padded}));
 good(scope(()=>repeat(8,()=>check(x))));
 hold(scope(()=>repeat(9,()=>check(x))),'NEO_219_TOTAL_BYTES_LIMIT');
});
test('NEO-219 aggregate parse budget spans invocations without shared key cache',()=>{
 const variant=i=>other+i.toString(2).padStart(12,'0').replaceAll('0',' ').replaceAll('1','\t')+'\n';
 const x=Array.from({length:2046},(_,i)=>({publicKeyPem:variant(i)}));
 good(scope(()=>repeat(8,()=>check(x))));
 hold(scope(()=>repeat(9,()=>check(x))),'NEO_219_TOTAL_PARSES_LIMIT');
});
test('NEO-219 invalid full NEO-210 inputs preserve denial and cleanup',()=>{
 const r=full210([],{},null,[],[],null,null);assert.equal(r.ok,false);assert.equal(r.authorized,false);
 good(scope(()=>check()));
});
test('NEO-219 invalid full NEO-211 inputs preserve denial and cleanup',()=>{
 const r=full211([],{},null,[],[],null,null);assert.equal(r.ok,false);assert.equal(r.authorized,false);
 good(scope(()=>check()));
});
