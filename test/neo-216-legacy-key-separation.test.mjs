import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {verifyHistoricalWitnessKeySeparation082 as scan82} from '../src/cas-receipt-signer-succession-register-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation086 as scan86} from '../src/cas-receipt-signer-succession-witness-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation090 as scan90} from '../src/cas-receipt-signer-succession-checkpoint-signer-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation094 as scan94} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints.mjs';
const layers=[[82,scan82],[86,scan86],[90,scan90],[94,scan94]];
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const deep=(value,depth)=>{let x=value;for(let i=0;i<depth;i++)x={upstream:x};return x;};
function hold(r,reason){assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});}
for(const [v,scan] of layers){
 const reason=suffix=>'NEO_'+String(v).padStart(3,'0')+'_'+suffix;
 const reuse=v===86?'NONINDEPENDENT_SIGNER_KEY':'NONINDEPENDENT_WITNESS_KEY';
 test('NEO-216 layer '+v+' distinct keys beyond fixed historical paths',()=>{
  const r=scan(roster,deep({publicKeyPem:other},128),[]);
  assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 });
 test('NEO-216 layer '+v+' deep historical key reuse rejected',()=>{
  hold(scan(roster,deep({publicKeyPem:roster[0].publicKeyPem},128),[]),reason(reuse));
 });
 test('NEO-216 layer '+v+' deep register key reuse rejected',()=>{
  hold(scan(roster,{},[deep({publicKeyPem:roster[1].publicKeyPem},96)]),reason(reuse));
 });
 test('NEO-216 layer '+v+' invalid deep key fails closed',()=>{
  hold(scan(roster,deep({publicKeyPem:'invalid'},96),[]),reason('INVALID_UPSTREAM_KEY'));
 });
 test('NEO-216 layer '+v+' field budget is fail-closed',()=>{
  hold(scan(roster,new Array(100001).fill(null),[]),reason('HISTORY_SCAN_LIMIT'));
 });
}
