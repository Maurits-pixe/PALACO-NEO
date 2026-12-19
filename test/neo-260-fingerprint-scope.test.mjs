import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {withHistoricalScanBudget as scope,scanHistoricalWitnessKeys as scan,snapshotEvidence230 as snapshot} from '../src/historical-witness-key-separation.mjs';

// Public deterministic test-only keys. Never deploy these identities.
function pem(i){
 const seed=createHash('sha256').update('PALACO-NEO-260-PUBLIC-TEST-KEY:'+i).digest('hex');
 const key=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 return createPublicKey(key).export({format:'pem',type:'spki'});
}
const keys=Array.from({length:300},(_,i)=>pem(i));
const row=publicKeyPem=>({publicKeyPem});
const roster=keys.slice(0,2).map(row);
const check=context=>scan(210,roster,context,[]);
function hold(result){assert.equal(result.ok,true);assert.equal(result.authorized,false);assert.equal(result.candidate,null);}
function deny(result,reason){assert.equal(result.ok,false);assert.equal(result.authorized,false);assert.equal(result.candidate,null);assert.equal(result.reason,reason);}
test('NEO-260 warmed fingerprints never cache a positive key separation decision',()=>{
 const context={history:[row(keys[2])]};
 hold(scope(()=>{
  hold(check(context));
  context.history[0].publicKeyPem=keys[0];
  deny(check(context),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
  context.history[0].publicKeyPem=keys[3];
  return check(context);
 }));
});
test('NEO-260 cached key material cannot hide alias encodings of a reused key',()=>{
 hold(scope(()=>{
  hold(check({history:[row(keys[2])]}));
  const variant=keys[0].replaceAll('\n','\r\n');
  assert.notEqual(variant,keys[0]);
  deny(check({history:[row(variant)]}),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
  return check({history:[row(keys[4])]});
 }));
});
test('NEO-260 invalid keys after warm cache still fail and repaired input is rechecked',()=>{
 hold(scope(()=>{
  hold(check({history:[row(keys[2])]}));
  deny(check({history:[row('not a public key')]}),'NEO_210_INVALID_UPSTREAM_KEY');
  return check({history:[row(keys[2])]});
 }));
});
test('NEO-260 more than 256 distinct PEMs preserve fallback validation',()=>{
 const context={history:keys.slice(2).map(row)};
 hold(scope(()=>{
  hold(check(context));
  hold(check(context));
  context.history.at(-1).publicKeyPem=keys[1];
  deny(check(context),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
  return check({history:[]});
 }));
});
test('NEO-260 warm scope preserves exact logical 16384 parse limit and sticky exhaustion',t=>{
 // Each scan encounters 129 distinct strings; 127*129=16383.
 const context={history:keys.slice(2,129).map(row)};
 const start=performance.now();
 const result=scope(()=>{
  for(let i=0;i<127;i++)hold(check(context));
  deny(check(context),'NEO_219_TOTAL_PARSES_LIMIT');
  deny(check({}),'NEO_219_TOTAL_PARSES_LIMIT');
  return {ok:true};
 });
 deny(result,'NEO_219_TOTAL_PARSES_LIMIT');
 hold(scope(()=>check(context)));
 t.diagnostic('NEO260_LOGICAL_PARSE_BOUNDARY '+JSON.stringify({node:process.version,acceptedScans:127,elapsedMs:performance.now()-start}));
});
test('NEO-260 a new independent scope rechecks changed evidence after earlier success',()=>{
 const context={history:[row(keys[2])]};
 hold(scope(()=>check(context)));
 context.history[0].publicKeyPem=keys[1];
 deny(scope(()=>check(context)),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
 context.history[0].publicKeyPem=keys[3];
 hold(scope(()=>check(context)));
});
test('NEO-260 a later witness roster cannot inherit the earlier separation result',()=>{
 const context={history:[row(keys[2])]};
 hold(scope(()=>{
  hold(check(context));
  deny(scan(210,[row(keys[2]),row(keys[3])],context,[]),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
  return check(context);
 }));
});
test('NEO-260 warm scope is closed for escaped asynchronous descendants',async()=>{
 let complete;
 const descendant=new Promise(resolve=>{complete=resolve;});
 const result=scope(()=>{
  hold(check({history:[row(keys[2])]}));
  queueMicrotask(()=>complete(scope(()=>check({history:[row(keys[2])]}))));
  return check({});
 });
 hold(result);
 deny(await descendant,'NEO_227_CLOSED_SCOPE');
 hold(scope(()=>check({history:[row(keys[2])]})));
});

// NEO-261: warm cache hits must still consume original logical resource allowances.
const padded261=keys[2].padEnd(8192,' ');
const repeated261=n=>({history:Array.from({length:n},()=>row(padded261))});
test('NEO-261 exact repeated key bytes exhaust the aggregate allowance despite cache hits',()=>{
 assert.equal(Buffer.byteLength(padded261,'utf8'),8192);
 const context=repeated261(1023),bytesPerScan=1023*8192+roster.reduce((n,r)=>n+Buffer.byteLength(r.publicKeyPem,'utf8'),0);
 assert.ok(bytesPerScan<=8*1024*1024);
 assert.equal(Math.floor(64*1024*1024/bytesPerScan),8);
 const result=scope(()=>{
  for(let i=0;i<8;i++)hold(check(context));
  deny(check(context),'NEO_219_TOTAL_BYTES_LIMIT');
  deny(check({}),'NEO_219_TOTAL_BYTES_LIMIT');
  return {ok:true};
 });
 deny(result,'NEO_219_TOTAL_BYTES_LIMIT');
 hold(scope(()=>check(context)));
});
test('NEO-261 cache hits preserve per-scan byte limit without poisoning remaining scope budget',()=>{
 const context=repeated261(1024);
 hold(scope(()=>{
  hold(check(repeated261(1)));
  deny(check(context),'NEO_218_KEY_BYTES_LIMIT');
  return check(repeated261(1));
 }));
});
test('NEO-261 warm cache never conceals a hidden own key field or changes schema-specific denial',()=>{
 const context={history:[row(keys[2])]};
 hold(scope(()=>{
  hold(check(context));
  const hidden={};
  Object.defineProperty(hidden,'publicKeyPem',{value:keys[0],enumerable:false});
  context.history.push(hidden);
  deny(check(context),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
  deny(scan(72,roster,context,[]),'NEO_072_NONINDEPENDENT_ATTESTER');
  context.history.pop();
  return check(context);
 }));
});
test('NEO-261 minted immutable snapshots still exhaust expanded logical work on reuse',()=>{
 // Root [array]: for 20,000 null entries, expanded work=60,004.
 const result=scope(()=>{
  const first=snapshot([Array(20000).fill(null)]);
  assert.equal(first.ok,true);assert.equal(first.authorized,false);
  assert.ok(Object.isFrozen(first.values));assert.ok(Object.isFrozen(first.values[0]));
  for(let i=1;i<133;i++){
   const repeated=snapshot(first.values);
   assert.equal(repeated.ok,true);assert.equal(repeated.authorized,false);
   assert.equal(repeated.values,first.values);
  }
  deny(snapshot(first.values),'NEO_232_TOTAL_EXPANDED_WORK_LIMIT');
  deny(check({}),'NEO_232_TOTAL_EXPANDED_WORK_LIMIT');
  return {ok:true};
 });
 deny(result,'NEO_232_TOTAL_EXPANDED_WORK_LIMIT');
 const fresh=scope(()=>snapshot([Array(20000).fill(null)]));
 assert.equal(fresh.ok,true);assert.equal(fresh.authorized,false);
});
