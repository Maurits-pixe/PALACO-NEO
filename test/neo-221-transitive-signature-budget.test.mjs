import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifySignerTransition074 as transition74} from '../src/cas-receipt-custodian-signer-transition.mjs';
import {verifyWitnessSuccession084 as transition84} from '../src/cas-receipt-signer-succession-witness-transition.mjs';
import {verifyCheckpointSignerSuccession088 as transition88} from '../src/cas-receipt-signer-succession-checkpoint-signer-transition.mjs';
import {verifyCheckpointWitnessSuccession092 as transition92} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition.mjs';
import {verifyCheckpointWitnessSuccession096 as transition96} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-096.mjs';
import {verifyCheckpointWitnessSuccession100 as transition100} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-100.mjs';
import {verifyCheckpointWitnessSuccession104 as transition104} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-104.mjs';
import {verifyCheckpointWitnessSuccession108 as transition108} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-108.mjs';
import {verifyCheckpointWitnessSuccession112 as transition112} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-112.mjs';
import {verifyCheckpointWitnessSuccession116 as transition116} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-116.mjs';
import {verifyCheckpointWitnessSuccession120 as transition120} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-120.mjs';
import {verifyCheckpointWitnessSuccession124 as transition124} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-124.mjs';
import {verifyCheckpointWitnessSuccession128 as transition128} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-128.mjs';
import {verifyCheckpointWitnessSuccession132 as transition132} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-132.mjs';
import {verifyCheckpointWitnessSuccession136 as transition136} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-136.mjs';
import {verifyCheckpointWitnessSuccession140 as transition140} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-140.mjs';
import {verifyCheckpointWitnessSuccession144 as transition144} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-144.mjs';
import {verifyCheckpointWitnessSuccession148 as transition148} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-148.mjs';
import {verifyCheckpointWitnessSuccession152 as transition152} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-152.mjs';
import {verifyCheckpointWitnessSuccession156 as transition156} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-156.mjs';
import {verifyCheckpointWitnessSuccession160 as transition160} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-160.mjs';
import {verifyCheckpointWitnessSuccession164 as transition164} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-164.mjs';
import {verifyCheckpointWitnessSuccession168 as transition168} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-168.mjs';
import {verifyCheckpointWitnessSuccession172 as transition172} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-172.mjs';
import {verifyCheckpointWitnessSuccession176 as transition176} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-176.mjs';
import {verifyCheckpointWitnessSuccession180 as transition180} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-180.mjs';
import {verifyCheckpointWitnessSuccession184 as transition184} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-184.mjs';
import {verifyCheckpointWitnessSuccession188 as transition188} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-188.mjs';
import {verifyCheckpointWitnessSuccession192 as transition192} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-192.mjs';
import {verifyCheckpointWitnessSuccession196 as transition196} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-196.mjs';
import {verifyCheckpointWitnessSuccession200 as transition200} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-200.mjs';
import {verifyCheckpointWitnessSuccession204 as transition204} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-204.mjs';
import {verifyCheckpointWitnessSuccession208 as transition208} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
const layers=[[74,transition74,'cas-receipt-custodian-signer-transition','verifySignerTransition074'],
[84,transition84,'cas-receipt-signer-succession-witness-transition','verifyWitnessSuccession084'],
[88,transition88,'cas-receipt-signer-succession-checkpoint-signer-transition','verifyCheckpointSignerSuccession088'],
[92,transition92,'cas-receipt-signer-succession-checkpoint-witness-transition','verifyCheckpointWitnessSuccession092'],
[96,transition96,'cas-receipt-signer-succession-checkpoint-witness-transition-096','verifyCheckpointWitnessSuccession096'],
[100,transition100,'cas-receipt-signer-succession-checkpoint-witness-transition-100','verifyCheckpointWitnessSuccession100'],
[104,transition104,'cas-receipt-signer-succession-checkpoint-witness-transition-104','verifyCheckpointWitnessSuccession104'],
[108,transition108,'cas-receipt-signer-succession-checkpoint-witness-transition-108','verifyCheckpointWitnessSuccession108'],
[112,transition112,'cas-receipt-signer-succession-checkpoint-witness-transition-112','verifyCheckpointWitnessSuccession112'],
[116,transition116,'cas-receipt-signer-succession-checkpoint-witness-transition-116','verifyCheckpointWitnessSuccession116'],
[120,transition120,'cas-receipt-signer-succession-checkpoint-witness-transition-120','verifyCheckpointWitnessSuccession120'],
[124,transition124,'cas-receipt-signer-succession-checkpoint-witness-transition-124','verifyCheckpointWitnessSuccession124'],
[128,transition128,'cas-receipt-signer-succession-checkpoint-witness-transition-128','verifyCheckpointWitnessSuccession128'],
[132,transition132,'cas-receipt-signer-succession-checkpoint-witness-transition-132','verifyCheckpointWitnessSuccession132'],
[136,transition136,'cas-receipt-signer-succession-checkpoint-witness-transition-136','verifyCheckpointWitnessSuccession136'],
[140,transition140,'cas-receipt-signer-succession-checkpoint-witness-transition-140','verifyCheckpointWitnessSuccession140'],
[144,transition144,'cas-receipt-signer-succession-checkpoint-witness-transition-144','verifyCheckpointWitnessSuccession144'],
[148,transition148,'cas-receipt-signer-succession-checkpoint-witness-transition-148','verifyCheckpointWitnessSuccession148'],
[152,transition152,'cas-receipt-signer-succession-checkpoint-witness-transition-152','verifyCheckpointWitnessSuccession152'],
[156,transition156,'cas-receipt-signer-succession-checkpoint-witness-transition-156','verifyCheckpointWitnessSuccession156'],
[160,transition160,'cas-receipt-signer-succession-checkpoint-witness-transition-160','verifyCheckpointWitnessSuccession160'],
[164,transition164,'cas-receipt-signer-succession-checkpoint-witness-transition-164','verifyCheckpointWitnessSuccession164'],
[168,transition168,'cas-receipt-signer-succession-checkpoint-witness-transition-168','verifyCheckpointWitnessSuccession168'],
[172,transition172,'cas-receipt-signer-succession-checkpoint-witness-transition-172','verifyCheckpointWitnessSuccession172'],
[176,transition176,'cas-receipt-signer-succession-checkpoint-witness-transition-176','verifyCheckpointWitnessSuccession176'],
[180,transition180,'cas-receipt-signer-succession-checkpoint-witness-transition-180','verifyCheckpointWitnessSuccession180'],
[184,transition184,'cas-receipt-signer-succession-checkpoint-witness-transition-184','verifyCheckpointWitnessSuccession184'],
[188,transition188,'cas-receipt-signer-succession-checkpoint-witness-transition-188','verifyCheckpointWitnessSuccession188'],
[192,transition192,'cas-receipt-signer-succession-checkpoint-witness-transition-192','verifyCheckpointWitnessSuccession192'],
[196,transition196,'cas-receipt-signer-succession-checkpoint-witness-transition-196','verifyCheckpointWitnessSuccession196'],
[200,transition200,'cas-receipt-signer-succession-checkpoint-witness-transition-200','verifyCheckpointWitnessSuccession200'],
[204,transition204,'cas-receipt-signer-succession-checkpoint-witness-transition-204','verifyCheckpointWitnessSuccession204'],
[208,transition208,'cas-receipt-signer-succession-checkpoint-witness-transition-208','verifyCheckpointWitnessSuccession208']];
const denial={ok:false,phase:'HOLD',reason:'NEO_220_SIGNATURE_LIMIT',authorized:false,candidate:null};
for(const [v,transition,path,name] of layers){
 test('NEO-221 transition '+v+' scoped entry and budgeted signature route',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.match(source,/verifyBudgetedHistoricalSignature as (?:edVerify|verifySignature)/);
  assert.doesNotMatch(source,/verify as (?:edVerify|verifySignature)\} from 'node:crypto'/);
  if(name==='verifyCheckpointWitnessSuccession208'){
   assert.ok(source.includes('return withHistoricalScanBudget(()=>{\n  const snapshot=snapshotEvidence230('));
   assert.ok(source.includes('if(!snapshot.ok)return snapshot;\n  return '+name+'Internal(...snapshot.values);'));
  }else assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  const result=transition();
  assert.equal(result.ok,false);assert.equal(result.authorized,false);assert.equal(result.candidate,null);
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-221 scoped fixture');
const signature=sign(null,message,key.privateKey);
function exhaust(){
 for(let i=0;i<8192;i++)assert.equal(verify(null,message,key.publicKey,signature),true);
 assert.equal(verify(null,message,key.publicKey,signature),false);
}
test('NEO-221 all 33 transition entries deny immediately in exhausted shared scope',()=>{
 const result=scope(()=>{
  exhaust();
  for(const [,transition] of layers)assert.deepEqual(transition(),denial);
  return {ok:true,authorized:false,candidate:null};
 });
 assert.deepEqual(result,denial);
});
test('NEO-221 exhausted nested work is not invoked and independent scope resets',()=>{
 let called=false;
 assert.deepEqual(scope(()=>{
  exhaust();assert.deepEqual(scope(()=>{called=true;return {ok:true};}),denial);
  return {ok:true};
 }),denial);
 assert.equal(called,false);
 assert.equal(scope(()=>({ok:verify(null,message,key.publicKey,signature),authorized:false})).ok,true);
 for(const [,transition] of layers)assert.notEqual(transition().reason,denial.reason);
});
