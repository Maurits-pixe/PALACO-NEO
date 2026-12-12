import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {verifyHistoricalWitnessKeySeparation098 as scan98} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-098.mjs';
import {verifyHistoricalWitnessKeySeparation102 as scan102} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-102.mjs';
import {verifyHistoricalWitnessKeySeparation106 as scan106} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-106.mjs';
import {verifyHistoricalWitnessKeySeparation110 as scan110} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-110.mjs';
import {verifyHistoricalWitnessKeySeparation114 as scan114} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-114.mjs';
import {verifyHistoricalWitnessKeySeparation118 as scan118} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-118.mjs';
import {verifyHistoricalWitnessKeySeparation122 as scan122} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-122.mjs';
import {verifyHistoricalWitnessKeySeparation126 as scan126} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-126.mjs';
import {verifyHistoricalWitnessKeySeparation130 as scan130} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-130.mjs';
import {verifyHistoricalWitnessKeySeparation134 as scan134} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-134.mjs';
import {verifyHistoricalWitnessKeySeparation138 as scan138} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-138.mjs';
import {verifyHistoricalWitnessKeySeparation142 as scan142} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';
import {verifyHistoricalWitnessKeySeparation146 as scan146} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-146.mjs';
import {verifyHistoricalWitnessKeySeparation150 as scan150} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-150.mjs';
import {verifyHistoricalWitnessKeySeparation154 as scan154} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-154.mjs';
import {verifyHistoricalWitnessKeySeparation158 as scan158} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-158.mjs';
import {verifyHistoricalWitnessKeySeparation162 as scan162} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-162.mjs';
import {verifyHistoricalWitnessKeySeparation166 as scan166} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-166.mjs';
import {verifyHistoricalWitnessKeySeparation170 as scan170} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-170.mjs';
import {verifyHistoricalWitnessKeySeparation174 as scan174} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-174.mjs';
import {verifyHistoricalWitnessKeySeparation178 as scan178} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-178.mjs';
import {verifyHistoricalWitnessKeySeparation182 as scan182} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-182.mjs';
import {verifyHistoricalWitnessKeySeparation186 as scan186} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-186.mjs';
import {verifyHistoricalWitnessKeySeparation190 as scan190} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-190.mjs';
import {verifyHistoricalWitnessKeySeparation194 as scan194} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-194.mjs';
import {verifyHistoricalWitnessKeySeparation198 as scan198} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-198.mjs';
const layers=[[98,scan98],[102,scan102],[106,scan106],[110,scan110],[114,scan114],[118,scan118],[122,scan122],[126,scan126],[130,scan130],[134,scan134],[138,scan138],[142,scan142],[146,scan146],[150,scan150],[154,scan154],[158,scan158],[162,scan162],[166,scan166],[170,scan170],[174,scan174],[178,scan178],[182,scan182],[186,scan186],[190,scan190],[194,scan194],[198,scan198]];
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const deep=(value,depth)=>{let x=value;for(let i=0;i<depth;i++)x={upstream:x};return x;};
function hold(r,reason){assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});}
for(const [v,scan] of layers){
 const reason=suffix=>'NEO_'+String(v).padStart(3,'0')+'_'+suffix;
 test('NEO-215 layer '+v+' distinct keys beyond former depth cap',()=>{
  const r=scan(roster,deep({publicKeyPem:other},128),[]);
  assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 });
 test('NEO-215 layer '+v+' historical key reuse beyond depth cap',()=>{
  hold(scan(roster,deep({publicKeyPem:roster[0].publicKeyPem},128),[]),reason('NONINDEPENDENT_WITNESS_KEY'));
 });
 test('NEO-215 layer '+v+' register key reuse beyond depth cap',()=>{
  hold(scan(roster,{},[deep({publicKeyPem:roster[1].publicKeyPem},96)]),reason('NONINDEPENDENT_WITNESS_KEY'));
 });
 test('NEO-215 layer '+v+' invalid deep key fails closed',()=>{
  hold(scan(roster,deep({publicKeyPem:'invalid'},96),[]),reason('INVALID_UPSTREAM_KEY'));
 });
}
