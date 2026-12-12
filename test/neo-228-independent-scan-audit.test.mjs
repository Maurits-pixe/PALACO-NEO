import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync} from 'node:crypto';
import {scanHistoricalWitnessKeys as scan} from '../src/historical-witness-key-separation.mjs';
import {verifyHistoricalWitnessKeySeparation072 as layer72} from '../src/cas-receipt-custodian-history-attestations.mjs';
import {verifyHistoricalWitnessKeySeparation078 as layer78} from '../src/cas-receipt-conflict-custody-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation082 as layer82} from '../src/cas-receipt-signer-succession-register-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation086 as layer86} from '../src/cas-receipt-signer-succession-witness-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation090 as layer90} from '../src/cas-receipt-signer-succession-checkpoint-signer-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation094 as layer94} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints.mjs';
import {verifyHistoricalWitnessKeySeparation098 as layer98} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-098.mjs';
import {verifyHistoricalWitnessKeySeparation102 as layer102} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-102.mjs';
import {verifyHistoricalWitnessKeySeparation106 as layer106} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-106.mjs';
import {verifyHistoricalWitnessKeySeparation110 as layer110} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-110.mjs';
import {verifyHistoricalWitnessKeySeparation114 as layer114} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-114.mjs';
import {verifyHistoricalWitnessKeySeparation118 as layer118} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-118.mjs';
import {verifyHistoricalWitnessKeySeparation122 as layer122} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-122.mjs';
import {verifyHistoricalWitnessKeySeparation126 as layer126} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-126.mjs';
import {verifyHistoricalWitnessKeySeparation130 as layer130} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-130.mjs';
import {verifyHistoricalWitnessKeySeparation134 as layer134} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-134.mjs';
import {verifyHistoricalWitnessKeySeparation138 as layer138} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-138.mjs';
import {verifyHistoricalWitnessKeySeparation142 as layer142} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';
import {verifyHistoricalWitnessKeySeparation146 as layer146} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-146.mjs';
import {verifyHistoricalWitnessKeySeparation150 as layer150} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-150.mjs';
import {verifyHistoricalWitnessKeySeparation154 as layer154} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-154.mjs';
import {verifyHistoricalWitnessKeySeparation158 as layer158} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-158.mjs';
import {verifyHistoricalWitnessKeySeparation162 as layer162} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-162.mjs';
import {verifyHistoricalWitnessKeySeparation166 as layer166} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-166.mjs';
import {verifyHistoricalWitnessKeySeparation170 as layer170} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-170.mjs';
import {verifyHistoricalWitnessKeySeparation174 as layer174} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-174.mjs';
import {verifyHistoricalWitnessKeySeparation178 as layer178} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-178.mjs';
import {verifyHistoricalWitnessKeySeparation182 as layer182} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-182.mjs';
import {verifyHistoricalWitnessKeySeparation186 as layer186} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-186.mjs';
import {verifyHistoricalWitnessKeySeparation190 as layer190} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-190.mjs';
import {verifyHistoricalWitnessKeySeparation194 as layer194} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-194.mjs';
import {verifyHistoricalWitnessKeySeparation198 as layer198} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-198.mjs';
import {verifyHistoricalWitnessKeySeparation202 as layer202} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-202.mjs';
import {verifyHistoricalWitnessKeySeparation206 as layer206} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import {verifyHistoricalWitnessKeySeparation210 as layer210} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const layers=[[72,layer72,'cas-receipt-custodian-history-attestations'],
[78,layer78,'cas-receipt-conflict-custody-checkpoints'],
[82,layer82,'cas-receipt-signer-succession-register-checkpoints'],
[86,layer86,'cas-receipt-signer-succession-witness-checkpoints'],
[90,layer90,'cas-receipt-signer-succession-checkpoint-signer-checkpoints'],
[94,layer94,'cas-receipt-signer-succession-checkpoint-witness-checkpoints'],
[98,layer98,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-098'],
[102,layer102,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-102'],
[106,layer106,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-106'],
[110,layer110,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-110'],
[114,layer114,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-114'],
[118,layer118,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-118'],
[122,layer122,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-122'],
[126,layer126,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-126'],
[130,layer130,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-130'],
[134,layer134,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-134'],
[138,layer138,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-138'],
[142,layer142,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-142'],
[146,layer146,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-146'],
[150,layer150,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-150'],
[154,layer154,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-154'],
[158,layer158,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-158'],
[162,layer162,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-162'],
[166,layer166,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-166'],
[170,layer170,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-170'],
[174,layer174,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-174'],
[178,layer178,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-178'],
[182,layer182,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-182'],
[186,layer186,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-186'],
[190,layer190,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-190'],
[194,layer194,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-194'],
[198,layer198,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-198'],
[202,layer202,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-202'],
[206,layer206,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-206'],
[210,layer210,'cas-receipt-signer-succession-checkpoint-witness-checkpoints-210']];
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const denied=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const good=r=>assert.deepEqual(r,{ok:true,phase:'HISTORICAL_KEY_SEPARATION_ONLY_HOLD',reason:'SUPPLIED_KEY_FIELDS_DISTINCT_NO_AUTHORITY',authorized:false,candidate:null});
function hostile(target){
 let calls=0;
 const trap=()=>{calls++;throw Error('must not execute');};
 const proxy=new Proxy(target,{get:trap,getPrototypeOf:trap,ownKeys:trap,getOwnPropertyDescriptor:trap,has:trap});
 return {proxy,count:()=>calls};
}
for(const [v,layer,path] of layers){
 const reason='NEO_'+String(v).padStart(3,'0')+'_INVALID_UPSTREAM_CONTEXT';
 test('NEO-228 scanner '+v+' wiring, deep proxy and positive control',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.match(source,/scanHistoricalWitnessKeys/);
  const name='verifyHistoricalWitnessKeySeparation'+String(v).padStart(3,'0');
  assert.match(source,new RegExp('const separation='+name+'\\('));
  const h=hostile({publicKeyPem:roster[0].publicKeyPem});
  let context=h.proxy;for(let i=0;i<96;i++)context={child:context};
  assert.deepEqual(layer(roster,context,[]),denied(reason));
  assert.equal(h.count(),0);
  good(layer(roster,{child:{publicKeyPem:other}},[]));
 });
}
test('NEO-228 proxied roster denied before array length access',()=>{
 const h=hostile(roster);
 assert.deepEqual(scan(210,h.proxy,{},[]),denied('NEO_210_INVALID_WITNESS_ROSTER'));assert.equal(h.count(),0);
});
test('NEO-228 proxied roster row denied before descriptor access',()=>{
 const h=hostile(roster[0]);
 assert.deepEqual(scan(210,[h.proxy,roster[1]],{},[]),denied('NEO_210_INVALID_WITNESS_ROSTER'));assert.equal(h.count(),0);
});
test('NEO-228 revoked roster proxy fails closed with roster reason',()=>{
 const r=Proxy.revocable(roster,{});r.revoke();
 assert.deepEqual(scan(210,r.proxy,{},[]),denied('NEO_210_INVALID_WITNESS_ROSTER'));
});
test('NEO-228 revoked historical proxy fails closed',()=>{
 const r=Proxy.revocable({},{});r.revoke();
 assert.deepEqual(scan(210,roster,{},[r.proxy]),denied('NEO_210_INVALID_UPSTREAM_CONTEXT'));
});
test('NEO-228 proxied register rejected before enumeration',()=>{
 const h=hostile([]);
 assert.deepEqual(scan(210,roster,{},h.proxy),denied('NEO_210_INVALID_UPSTREAM_CONTEXT'));assert.equal(h.count(),0);
});
test('NEO-228 callable root with hidden key rejected',()=>{
 const f=()=>{};f.publicKeyPem=roster[0].publicKeyPem;
 assert.deepEqual(scan(210,roster,f,[]),denied('NEO_210_INVALID_UPSTREAM_CONTEXT'));
});
test('NEO-228 nested callable object rejected without invoking it',()=>{
 let called=false;const f=()=>{called=true;};f.publicKeyPem=other;
 assert.deepEqual(scan(210,roster,{child:f},[]),denied('NEO_210_INVALID_UPSTREAM_CONTEXT'));assert.equal(called,false);
});
test('NEO-228 historical getter remains denied without invocation',()=>{
 let called=false;const x=Object.defineProperty({},'child',{get(){called=true;return {};}});
 assert.deepEqual(scan(210,roster,x,[]),denied('NEO_210_INVALID_UPSTREAM_CONTEXT'));assert.equal(called,false);
});
test('NEO-228 ordinary cyclic and shared evidence still scans without authority',()=>{
 const child={publicKeyPem:other},x={left:child,right:child};x.self=x;
 good(scan(210,roster,x,[child]));
});
