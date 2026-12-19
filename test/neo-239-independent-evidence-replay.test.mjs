import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {verifyCheckpointWitnessEnvelope210 as envelope} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses211 as full} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
import {withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';

// Public RFC 8032 test seeds only. Never production keys or custody evidence.
// Build all commitments with native JSON/crypto, not the NEO helpers under test.
const seeds=['9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb'];
const zero='0'.repeat(64),namespace='neo239-replay';
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const keys=seeds.map(s=>createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+s,'hex'),format:'der',type:'pkcs8'}));
const pub=keys.map(k=>createPublicKey(k));
const roster=pub.map((k,i)=>({namespace,custodianId:'witness-'+i,publicKeyPem:k.export({type:'spki',format:'pem'}),status:'ACTIVE'}));
const pin={namespace,witnessDigest:sha(['PALACO-NEO-210-INDEPENDENT-WITNESS-ROOT-v1',namespace,pub.map((k,i)=>[roster[i].custodianId,createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex')])])};
const payload=(b,id)=>Buffer.from(JSON.stringify(['PALACO-NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]));
const hash=(b,a)=>sha(['PALACO-NEO-210-SIGNED-CHECKPOINT-v1',payload(b,'checkpoint-hash').toString('base64'),a.map(x=>[x.custodianId,x.signature])]);
function fixture(n){
 const entries=[],history=[];
 let previousHash=zero;
 for(let i=1;i<=n;i++){
  const h={sequence:i,transitionId:'transition-'+i,head:sha(['SYNTHETIC-REGISTER',i]),proposedWitnessDigest:sha(['SYNTHETIC-ROSTER',i])};
  history.push(h);
  const body={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-'+i,sequence:i,previousHash,registerPosition:{count:i,head:h.head},registerHistoryDigest:sha(['PALACO-NEO-210-WITNESS-SUCCESSION-PREFIX-v1',history.map(x=>[x.sequence,x.transitionId,x.head,x.proposedWitnessDigest])]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
  const attestations=roster.map((r,j)=>({custodianId:r.custodianId,signature:sign(null,payload(body,r.custodianId),keys[j]).toString('base64')}));
  const entry={body,attestations,hash:hash(body,attestations)};
  entries.push(entry);previousHash=entry.hash;
 }
 return structuredClone({entries,roster,pin,floor:{count:n,head:previousHash}});
}
// Test-only replay harness: not a production verifier or a trusted register.
// Each signed envelope is verified by production code under one shared scope.
// Local chain/floor checks are separate from upstream register authentication.
function replay(f){
 return scope(()=>{
  const deny=reason=>({ok:false,authorized:false,reason});
  if(f.entries.length!==f.floor.count)return deny('REPLAY_COUNT_MISMATCH');
  let head=zero;
  for(let i=0;i<f.entries.length;i++){
   const e=f.entries[i];
   if(e.body.sequence!==i+1||e.body.previousHash!==head)return deny('REPLAY_CHAIN_MISMATCH');
   const r=envelope(e,f.roster,f.pin);
   if(!r.ok||r.authorized!==false||r.candidate!==null)return deny(r.reason);
   head=e.hash;
  }
  if(head!==f.floor.head)return deny('REPLAY_FLOOR_MISMATCH');
  return {ok:true,authorized:false,reason:'TEST_ENVELOPE_REPLAY_ONLY',count:f.entries.length,head};
 });
}
const expectReplay=f=>({ok:true,authorized:false,reason:'TEST_ENVELOPE_REPLAY_ONLY',count:f.floor.count,head:f.floor.head});
const fullCheck=f=>full([],{}, {count:0,head:zero},f.entries,f.entries.map(()=>f.roster),f.pin,{count:0,head:zero});
for(const n of [1,8,64])test('NEO-239 independently constructed '+n+' signed envelopes replay HOLD only',()=>{
 const f=fixture(n);assert.deepEqual(replay(f),expectReplay(f));
});
test('NEO-239 deterministic fixture reproduces exact signatures and heads',()=>{
 assert.deepEqual(fixture(8),fixture(8));
});
test('NEO-239 reordered checkpoint history fails local chain continuity',()=>{
 const f=fixture(8);[f.entries[1],f.entries[2]]=[f.entries[2],f.entries[1]];
 assert.equal(replay(f).reason,'REPLAY_CHAIN_MISMATCH');
});
test('NEO-239 truncation fails expected count',()=>{
 const f=fixture(8);f.entries.pop();assert.equal(replay(f).reason,'REPLAY_COUNT_MISMATCH');
});
test('NEO-239 pinned synthetic floor substitution fails',()=>{
 const f=fixture(8);f.floor.head=zero;assert.equal(replay(f).reason,'REPLAY_FLOOR_MISMATCH');
});
test('NEO-239 tampered middle signature fails even after hash recomputation',()=>{
 const f=fixture(8),e=f.entries[3];e.attestations[0].signature=Buffer.alloc(64).toString('base64');e.hash=hash(e.body,e.attestations);
 assert.equal(replay(f).reason,'NEO_210_FORGED_WITNESS_SIGNATURE');
});
test('NEO-239 authentic 64-envelope history still denies absent upstream trust',()=>{
 const f=fixture(64);assert.deepEqual(replay(f),expectReplay(f));
 const r=fullCheck(f);assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 assert.equal(r.reason,'NEO_210_NEO_209_INVALID_NEO_209_INPUT');
});
function measure(fn,n){
 for(let i=0;i<2;i++)fn();
 const samples=[];
 for(let i=0;i<n;i++){const t=performance.now();fn();samples.push(performance.now()-t);}
 samples.sort((a,b)=>a-b);
 return {iterations:n,p50Ms:samples[Math.ceil(n*.5)-1],p95Ms:samples[Math.ceil(n*.95)-1],maxMs:samples[n-1],totalMs:samples.reduce((a,b)=>a+b,0)};
}
test('NEO-239 capacity baseline for envelope replay and full-entry denial',t=>{
 const results={};
 for(const n of [1,8,64]){
  const f=fixture(n),expected=expectReplay(f);
  results['replay'+n]=measure(()=>assert.deepEqual(replay(f),expected),n===64?5:10);
  results['fullDenied'+n]=measure(()=>{const r=fullCheck(f);assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);},n===64?5:10);
 }
 for(const v of Object.values(results)){
  assert.ok(Number.isFinite(v.totalMs)&&v.totalMs>=0);
  assert.ok(v.p50Ms>=0&&v.p95Ms>=v.p50Ms&&v.maxMs>=v.p95Ms);
 }
 t.diagnostic('NEO239_REPLAY_CAPACITY '+JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,results}));
});
