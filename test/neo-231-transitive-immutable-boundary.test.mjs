import test from 'node:test';
import assert from 'node:assert/strict';
import {snapshotEvidence230 as snapshot,withHistoricalScanBudget as scope} from '../src/historical-witness-key-separation.mjs';
import {verifyCheckpointWitnessSuccessionCheckpoints206 as full206} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import {verifyHistoricalCheckpointWitnessSuccessionWitnesses207 as full207} from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';
import {verifyCheckpointWitnessSuccession208 as full208} from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister209 as full209} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
const fail=reason=>({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const invalid=fail('NEO_230_INVALID_EVIDENCE_GRAPH');
const deep=(value,n)=>{for(let i=0;i<n;i++)value={child:value};return value;};
function accepted(input){const r=snapshot(input);assert.equal(r.ok,true);assert.equal(r.authorized,false);return r.values;}
test('NEO-231 minted nodes retain identity within the same scope',()=>{
 scope(()=>{const a=accepted([{child:{x:1}}]);const b=accepted([a[0],a[0].child]);
 assert.equal(b[0],a[0]);assert.equal(b[1],a[0].child);assert.ok(Object.isFrozen(b));});
});
test('NEO-231 caller-frozen objects do not receive trusted snapshot identity',()=>{
 scope(()=>{const x=Object.freeze({child:{x:1}});const a=accepted([x]);assert.notEqual(a[0],x);
 x.child.x=2;assert.equal(a[0].child.x,1);const b=accepted([x]);assert.equal(b[0].child.x,2);assert.notEqual(a[0],b[0]);});
});
test('NEO-231 mutable originals are never cached across calls',()=>{
 scope(()=>{const x={value:1};const a=accepted([x]);x.value=2;const b=accepted([x]);assert.equal(a[0].value,1);assert.equal(b[0].value,2);});
});
test('NEO-231 snapshot identity does not transfer across independent scopes',()=>{
 const a=scope(()=>accepted([{x:1}]));const b=scope(()=>accepted([a[0]]));
 assert.notEqual(a[0],b[0]);assert.deepEqual(a[0],b[0]);
});
test('NEO-231 standalone snapshots are not automatically trusted in a new scope',()=>{
 const a=accepted([{x:1}]);scope(()=>assert.notEqual(accepted([a[0]])[0],a[0]));
});
test('NEO-231 repeated minted subtree does not charge its allocation repeatedly',()=>{
 scope(()=>{const a=accepted([new Array(70000).fill(null)]);
 for(let i=0;i<8;i++)assert.equal(accepted([a[0]])[0],a[0]);});
});
test('NEO-231 shared alias cannot bypass maximum path depth in one snapshot',()=>{
 const child=deep({},300);assert.deepEqual(snapshot([{first:child,second:deep(child,250)}]),fail('NEO_230_PREFLIGHT_DEPTH_LIMIT'));
});
test('NEO-231 cached subtree cannot bypass maximum path depth in a nested snapshot',()=>{
 scope(()=>{const a=accepted([deep({},300)]);assert.deepEqual(snapshot([deep(a[0],250)]),fail('NEO_230_PREFLIGHT_DEPTH_LIMIT'));});
});
test('NEO-231 reuse of shallow minted subtree at valid depth remains accepted',()=>{
 scope(()=>{const a=accepted([deep({},20)]);assert.equal(snapshot([deep(a[0],30)]).ok,true);});
});
test('NEO-231 escaped async continuation cannot reuse a closed scope snapshot',async()=>{
 let pending;scope(()=>{const a=accepted([{x:1}]);pending=Promise.resolve().then(()=>snapshot([a[0]]));});
 assert.deepEqual(await pending,fail('NEO_227_CLOSED_SCOPE'));
});
for(const [version,entry] of [[206,full206],[207,full207],[208,full208],[209,full209]]){
 test('NEO-231 public NEO-'+version+' preflight rejects hostile input before any trap',()=>{
  let called=false;const trap=()=>{called=true;throw Error('must not inspect');};
  const poison=new Proxy({}, {get:trap,getPrototypeOf:trap,ownKeys:trap,getOwnPropertyDescriptor:trap});
  assert.deepEqual(entry(poison),invalid);assert.equal(called,false);
 });
}
