import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {verifyHistoricalWitnessKeySeparation072 as scan72} from '../src/cas-receipt-custodian-history-attestations.mjs';
import {verifyHistoricalWitnessKeySeparation078 as scan78} from '../src/cas-receipt-conflict-custody-checkpoints.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const deep=(value,depth)=>{let x=value;for(let i=0;i<depth;i++)x={upstream:x};return x;};
const hold=(r,reason)=>assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
for(const [v,scan,reuse,bad] of [['072',scan72,'NONINDEPENDENT_ATTESTER','BAD_UPSTREAM_TRUST_KEY'],['078',scan78,'NONINDEPENDENT_CHECKPOINT_SIGNER','INVALID_UPSTREAM_KEY']]){
 const reason=s=>'NEO_'+v+'_'+s;
 test('NEO-217 '+v+' deep distinct keys HOLD only',()=>{
  const r=scan(roster,deep({publicKeyPem:other},128),[]);
  assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 });
 test('NEO-217 '+v+' deep historical reuse',()=>hold(scan(roster,deep({publicKeyPem:roster[0].publicKeyPem},128),[]),reason(reuse)));
 test('NEO-217 '+v+' deep ledger reuse',()=>hold(scan(roster,{},[deep({publicKeyPem:roster[1].publicKeyPem},96)]),reason(reuse)));
 test('NEO-217 '+v+' invalid historical key',()=>hold(scan(roster,deep({publicKeyPem:'invalid'},96),[]),reason(bad)));
 test('NEO-217 '+v+' property budget fails closed',()=>hold(scan(roster,new Array(100001).fill(null),[]),reason('HISTORY_SCAN_LIMIT')));
 test('NEO-217 '+v+' accessor is rejected without invocation',()=>{
  let called=false;const x=Object.defineProperty({},'publicKeyPem',{get(){called=true;return other;}});
  hold(scan(roster,x,[]),reason('INVALID_UPSTREAM_CONTEXT'));assert.equal(called,false);
 });
 test('NEO-217 '+v+' cycles terminate without authority',()=>{
  const x={publicKeyPem:other};x.self=x;const r=scan(roster,x,[]);
  assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 });
}
