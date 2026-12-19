import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {scanHistoricalWitnessKeys} from '../src/historical-witness-key-separation.mjs';
import {verifyHistoricalWitnessKeySeparation202} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-202.mjs';
import {verifyHistoricalWitnessKeySeparation206} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import {verifyHistoricalWitnessKeySeparation210} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const deep=(value,depth)=>{let x=value;for(let i=0;i<depth;i++)x={upstream:x};return x;};
function hold(r,reason){assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});}
for(const [v,scan] of [[202,verifyHistoricalWitnessKeySeparation202],[206,verifyHistoricalWitnessKeySeparation206],[210,verifyHistoricalWitnessKeySeparation210]]){
 const reason=suffix=>'NEO_'+v+'_'+suffix;
 test('NEO-214 layer '+v+' distinct keys at depth 128 remain HOLD-only',()=>{
  const r=scan(roster,deep({publicKeyPem:other},128),[]);
  assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
  assert.equal(r.phase,'HISTORICAL_KEY_SEPARATION_ONLY_HOLD');
 });
 test('NEO-214 layer '+v+' deep historical key reuse rejected',()=>{
  hold(scan(roster,deep({publicKeyPem:roster[0].publicKeyPem},128),[]),reason('NONINDEPENDENT_WITNESS_KEY'));
 });
 test('NEO-214 layer '+v+' deep register reuse rejected',()=>{
  hold(scan(roster,{},[deep({publicKeyPem:roster[1].publicKeyPem},96)]),reason('NONINDEPENDENT_WITNESS_KEY'));
 });
 test('NEO-214 layer '+v+' invalid deep key rejected',()=>{
  hold(scan(roster,deep({publicKeyPem:'invalid'},96),[]),reason('INVALID_UPSTREAM_KEY'));
 });
 test('NEO-214 layer '+v+' getter not invoked',()=>{
  let called=false;const root={get upstream(){called=true;return {};}};
  hold(scan(roster,root,[]),reason('INVALID_UPSTREAM_CONTEXT'));assert.equal(called,false);
 });
 test('NEO-214 layer '+v+' witness roster getter not invoked',()=>{
  let called=false;const r=[{get publicKeyPem(){called=true;return other;}},roster[1]];
  hold(scan(r,{},[]),reason('INVALID_WITNESS_ROSTER'));assert.equal(called,false);
 });
 test('NEO-214 layer '+v+' field budget is fail-closed',()=>{
  hold(scan(roster,new Array(100001).fill(null),[]),v===210?'NEO_213_HISTORY_SCAN_LIMIT':reason('HISTORY_SCAN_LIMIT'));
 });
 test('NEO-214 layer '+v+' cycle and shared references cannot hide key reuse',()=>{
  const root={};root.self=root;const child=deep({publicKeyPem:roster[0].publicKeyPem},96);
  root.a=child;root.b=child;
  hold(scan(roster,root,[]),reason('NONINDEPENDENT_WITNESS_KEY'));
 });
}
test('NEO-214 unsupported diagnostic version rejected',()=>{
 hold(scanHistoricalWitnessKeys(999,roster,{},[]),'NEO_214_UNSUPPORTED_SCAN_VERSION');
});
