import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,scanHistoricalWitnessKeys as scan,
 snapshotEvidence230 as snapshot,serializeHistoricalTuple233 as tuple,
 serializeHistoricalRecord234 as record,verifyBudgetedHistoricalSignature as verify}
 from '../src/historical-witness-key-separation.mjs';

// NEO-262: mixed resource ledgers must remain independent and fail closed.
const MiB=1024*1024;
const key=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
const roster=[key,other].map(k=>({publicKeyPem:k.publicKey.export({format:'pem',type:'spki'})}));
const check=()=>scan(210,roster,{},[]);
const message=Buffer.from('PALACO-NEO-262-TEST-ONLY');
const sig=sign(null,message,key.privateKey),bad=Buffer.alloc(64);
function hold(r){assert.equal(r.ok,true);assert.equal(r.authorized,false);}
function deny(r,reason){assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);}
function fresh(){hold(scope(check));}
function sticky(reason){
 deny(check(),reason);
 deny(scope(check),reason);
 assert.equal(verify(null,message,key.publicKey,sig),false);
}
test('NEO-262 reused minted evidence exhausts aggregate conservative serialization allowance',()=>{
 const source='a'.repeat(2*MiB);
 // Root array overhead: 2 + 5 (slot) + 8 (name bound) + 2 + 2 (string quotes).
 const charge=6*source.length+19;
 assert.equal(Math.floor(512*MiB/charge),42);
 const result=scope(()=>{
  hold(check());const first=snapshot([source]);hold(first);
  for(let i=1;i<42;i++){const r=snapshot(first.values);hold(r);assert.equal(r.values,first.values);}
  deny(snapshot(first.values),'NEO_232_TOTAL_SERIALIZATION_BYTES_LIMIT');
  sticky('NEO_232_TOTAL_SERIALIZATION_BYTES_LIMIT');
  return first;
 });
 deny(result,'NEO_232_TOTAL_SERIALIZATION_BYTES_LIMIT');fresh();
});
test('NEO-262 distinct physical preflights share the 32 MiB byte ledger despite equal strings',()=>{
 const data='x'.repeat(8*MiB);
 const result=scope(()=>{
  hold(check());
  for(let i=0;i<3;i++)hold(snapshot([data]));
  deny(snapshot([data]),'NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT');
  sticky('NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT');
  return {ok:true};
 });
 deny(result,'NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT');fresh();
});
test('NEO-262 per-preflight 16 MiB rejection does not reset or poison the active scope',()=>{
 const result=scope(()=>{
  hold(check());
  deny(snapshot(['a'.repeat(16*MiB)]),'NEO_230_PREFLIGHT_BYTES_LIMIT');
  hold(snapshot(['safe']));return check();
 });
 hold(result);fresh();
});
test('NEO-262 tuple and record encodings share the exact aggregate runtime byte allowance',()=>{
 const a=['é'.repeat((2*MiB-4)/2)],b={x:'é'.repeat((2*MiB-8)/2)};
 assert.equal(Buffer.byteLength(JSON.stringify(a)),2*MiB);
 assert.equal(Buffer.byteLength(JSON.stringify(b)),2*MiB);
 const result=scope(()=>{
  hold(check());
  for(let i=0;i<32;i++){
   assert.equal(Buffer.byteLength(tuple(a)),2*MiB);
   assert.equal(Buffer.byteLength(record(b)),2*MiB);
  }
  assert.throws(()=>tuple([]),/NEO_233_TOTAL_RUNTIME_BYTES_LIMIT/);
  sticky('NEO_233_TOTAL_RUNTIME_BYTES_LIMIT');return {ok:true};
 });
 deny(result,'NEO_233_TOTAL_RUNTIME_BYTES_LIMIT');fresh();
});
test('NEO-262 one-byte oversized UTF-8 output exhausts only its root scope',()=>{
 const a=['é'.repeat((2*MiB-4)/2)+'x'];
 assert.equal(Buffer.byteLength(JSON.stringify(a)),2*MiB+1);
 const result=scope(()=>{
  hold(check());
  assert.throws(()=>tuple(a),/NEO_233_RUNTIME_BYTES_LIMIT/);
  sticky('NEO_233_RUNTIME_BYTES_LIMIT');return {ok:true};
 });
 deny(result,'NEO_233_RUNTIME_BYTES_LIMIT');
 assert.equal(scope(()=>tuple(['fresh'])),'["fresh"]');
});
test('NEO-262 failed signature attempts count toward the exact 8192 aggregate signature limit',()=>{
 const result=scope(()=>{
  hold(check());
  for(let i=0;i<8191;i++)assert.equal(verify(null,message,key.publicKey,bad),false);
  assert.equal(verify(null,message,key.publicKey,sig),true);
  assert.equal(verify(null,message,key.publicKey,sig),false);
  sticky('NEO_220_SIGNATURE_LIMIT');return {ok:true};
 });
 deny(result,'NEO_220_SIGNATURE_LIMIT');
 assert.equal(scope(()=>verify(null,message,key.publicKey,sig)),true);fresh();
});
test('NEO-262 exceptional root closure cannot transfer snapshot reuse into another scope',()=>{
 let minted;const marker=new Error('test root abort');
 assert.throws(()=>scope(()=>{
  hold(check());const s=snapshot([{payload:'fixture'}]);hold(s);minted=s.values;throw marker;
 }),e=>e===marker);
 hold(scope(()=>{
  const s=snapshot(minted);hold(s);
  assert.notEqual(s.values,minted);assert.deepEqual(s.values,minted);
  assert.ok(Object.isFrozen(s.values));return check();
 }));
});
test('NEO-262 all serialization attempts share the exact 65536 call allowance',()=>{
 const result=scope(()=>{
  hold(check());
  // An invalid input consumes one call; it does not yield canonical bytes.
  assert.throws(()=>tuple(null),/NEO_233_INVALID_CANONICAL_TUPLE/);
  for(let i=0;i<65535;i++)assert.equal(i%2?tuple([]):record({}),i%2?'[]':'{}');
  assert.throws(()=>record({}),/NEO_233_TOTAL_RUNTIME_CALLS_LIMIT/);
  sticky('NEO_233_TOTAL_RUNTIME_CALLS_LIMIT');return {ok:true};
 });
 deny(result,'NEO_233_TOTAL_RUNTIME_CALLS_LIMIT');
 assert.equal(scope(()=>record({})),'{}');
});
test('NEO-262 warmed immutable aliases preserve exact 512-level preflight depth',()=>{
 const nest=(n,leaf)=>{for(let i=0;i<n;i++)leaf={child:leaf};return leaf;};
 hold(scope(()=>{
  const first=snapshot([nest(254,'leaf')]);hold(first);
  const frozen=first.values[0];
  hold(snapshot([nest(257,frozen)]));
  deny(snapshot([nest(258,frozen)]),'NEO_230_PREFLIGHT_DEPTH_LIMIT');
  return check();
 }));
 fresh();
});
