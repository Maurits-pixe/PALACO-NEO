import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {serializeHistoricalTuple233 as serialize,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {checkpointWitnessSuccessionPayload210 as payload,checkpointWitnessSuccessionPrefixDigest210 as digest} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const bytes='NEO_233_RUNTIME_BYTES_LIMIT',total='NEO_233_TOTAL_RUNTIME_BYTES_LIMIT',work='NEO_233_RUNTIME_WORK_LIMIT',calls='NEO_233_TOTAL_RUNTIME_CALLS_LIMIT';
test('NEO-233 canonical tuple bytes match native JSON including UTF-8 and escapes',()=>{
 const x=['ASCII','é','😀','\u0000','\ud800','"\\',-0,1e21,1e-7,true,false,null,[1,[]]];
 assert.equal(serialize(x),JSON.stringify(x));
 assert.deepEqual(Buffer.from(serialize(x)),Buffer.from(JSON.stringify(x)));
});
test('NEO-233 shared tuple is emitted twice in canonical order',()=>{
 const x=['a',1];assert.equal(serialize([x,x]),JSON.stringify([x,x]));
});
test('NEO-233 getters never execute',()=>{
 let called=false;const x=[];Object.defineProperty(x,'0',{get(){called=true;return 1;}});
 assert.throws(()=>serialize(x),/NEO_233_INVALID_CANONICAL_TUPLE/);assert.equal(called,false);
});
test('NEO-233 proxy and revoked proxy denied without traps',()=>{
 let called=false;const p=new Proxy([],{get(){called=true;throw Error('trap');}});
 assert.throws(()=>serialize([p]),/NEO_233_INVALID_CANONICAL_TUPLE/);assert.equal(called,false);
 const r=Proxy.revocable([],{});r.revoke();assert.throws(()=>serialize(r.proxy),/NEO_233_INVALID_CANONICAL_TUPLE/);
});
test('NEO-233 serialization ignores arbitrary own toJSON hook',()=>{
 let called=false;const x=[1];x.toJSON=()=>{called=true;return 2;};
 assert.equal(serialize(x),'[1]');assert.equal(called,false);
});
test('NEO-233 noncanonical values, sparse tuples and cycles rejected',()=>{
 const x=[];x.push(x);
 for(const a of [[{}],[undefined],[NaN],[Infinity],[1n],new Array(2),x])
  assert.throws(()=>serialize(a),/NEO_233_INVALID_CANONICAL_TUPLE/);
});
test('NEO-233 oversized scalar fails before full serialization',()=>{
 assert.throws(()=>serialize(['x'.repeat(2*1024*1024)]),new RegExp(bytes));
});
test('NEO-233 actual escaped byte limit is enforced',()=>{
 assert.throws(()=>serialize(['\u0000'.repeat(400000)]),new RegExp(bytes));
});
test('NEO-233 expanded shared tuple work is bounded',()=>{
 let x=[];for(let i=0;i<20;i++)x=[x,x];
 assert.throws(()=>serialize(x),new RegExp(work));
});
test('NEO-233 local resource failure stays sticky if caller catches it',()=>{
 const r=scope(()=>{assert.throws(()=>serialize(['x'.repeat(2*1024*1024)]),new RegExp(bytes));return {ok:true};});
 assert.deepEqual(r,fail(bytes));assert.equal(scope(()=>serialize(['ok'])),'["ok"]');
});
test('NEO-233 actual byte exhaustion counts repeated invocations',()=>{
 const x=['x'.repeat(1024*1024)];const r=scope(()=>{
  for(let i=0;i<127;i++)serialize(x);
  assert.throws(()=>serialize(x),new RegExp(total));return {ok:true};
 });assert.deepEqual(r,fail(total));
});
test('NEO-233 call exhaustion counts tiny invocations',()=>{
 const r=scope(()=>{for(let i=0;i<65536;i++)serialize([]);assert.throws(()=>serialize([]),new RegExp(calls));return {ok:true};});
 assert.deepEqual(r,fail(calls));
});
test('NEO-233 scoped budget exception returns constitutional denial',()=>{
 assert.deepEqual(scope(()=>serialize(['x'.repeat(2*1024*1024)])),fail(bytes));
});
test('NEO-233 closed scope cannot serialize later',async()=>{
 let pending;scope(()=>{pending=Promise.resolve().then(()=>serialize([]));});
 await assert.rejects(pending,/NEO_227_CLOSED_SCOPE/);
});
test('NEO-233 NEO-210 signing payload remains byte-for-byte compatible',()=>{
 const b={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace:'neo233',checkpointId:'checkpoint-one',sequence:1,previousHash:'0'.repeat(64),registerPosition:{count:1,head:'a'.repeat(64)},registerHistoryDigest:'b'.repeat(64),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const expected=Buffer.from(JSON.stringify(['PALACO-NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,'witness-one']));
 assert.deepEqual(payload(b,'witness-one'),expected);
});
test('NEO-233 NEO-210 prefix hash remains cryptographically compatible',()=>{
 const p=[{sequence:1,transitionId:'transition-one',head:'a'.repeat(64),proposedWitnessDigest:'b'.repeat(64)}];
 const expected=createHash('sha256').update(JSON.stringify(['PALACO-NEO-210-WITNESS-SUCCESSION-PREFIX-v1',p.map(e=>[e.sequence,e.transitionId,e.head,e.proposedWitnessDigest])])).digest('hex');
 assert.equal(digest(p),expected);
});
