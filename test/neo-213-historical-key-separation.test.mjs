import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {verifyHistoricalWitnessKeySeparation210 as scan}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}];
const other=pem();
const deep=(value,depth)=>{let x=value;for(let i=0;i<depth;i++)x={upstream:x};return x;};
const check=(context={},register=[])=>scan(roster,context,register);
function hold(r,reason){assert.equal(r.ok,false);assert.equal(r.authorized,false);
 assert.equal(r.candidate,null);assert.equal(r.phase,'HOLD');assert.equal(r.reason,reason);}
test('NEO-213 distinct historical keys at depth 96 verify without authority',()=>{
 const r=check(deep({publicKeyPem:other},96));assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 assert.equal(r.phase,'HISTORICAL_KEY_SEPARATION_ONLY_HOLD');assert.ok(Object.isFrozen(r));
});
test('NEO-213 reused key at former depth boundary is detected',()=>{
 hold(check(deep({publicKeyPem:roster[0].publicKeyPem},32)),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 reused key beyond former depth boundary is detected',()=>{
 hold(check(deep({publicKeyPem:roster[0].publicKeyPem},33)),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 reused key at depth 128 is detected',()=>{
 hold(check(deep({publicKeyPem:roster[1].publicKeyPem},128)),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 register evidence is scanned as well as context',()=>{
 hold(check({},[deep({publicKeyPem:roster[1].publicKeyPem},80)]),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 repeated equivalent PEM with whitespace cannot evade SPKI equality',()=>{
 hold(check({publicKeyPem:roster[0].publicKeyPem.replace(/\n/g,'\r\n')}),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 malformed historical key beyond depth limit fails closed',()=>{
 hold(check(deep({publicKeyPem:'invalid'},64)),'NEO_210_INVALID_UPSTREAM_KEY');
});
test('NEO-213 shared graph references and cycles terminate',()=>{
 const child={publicKeyPem:other};const root={a:child,b:child};child.parent=root;
 assert.equal(check(root).ok,true);
});
test('NEO-213 cycle does not conceal a reused key',()=>{
 const root={};root.self=root;root.branch=deep({publicKeyPem:roster[0].publicKeyPem},64);
 hold(check(root),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 non-enumerable historical key cannot evade the scan',()=>{
 const node={};Object.defineProperty(node,'publicKeyPem',{value:roster[0].publicKeyPem});
 hold(check(node),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
});
test('NEO-213 accessor is rejected without invocation',()=>{
 let called=false;const root={get upstream(){called=true;return {};}};
 hold(check(root),'NEO_210_INVALID_UPSTREAM_CONTEXT');assert.equal(called,false);
});
test('NEO-213 field budget exhaustion denies rather than skipping history',()=>{
 const node=new Array(100001).fill(null);
 hold(check(node),'NEO_213_HISTORY_SCAN_LIMIT');
});
test('NEO-213 duplicate witness fingerprints fail closed',()=>{
 hold(scan([roster[0],roster[0]],{},[]),'NEO_210_INVALID_WITNESS_ROSTER');
});
test('NEO-213 invalid historical key type fails closed',()=>{
 hold(check({publicKeyPem:null}),'NEO_210_INVALID_UPSTREAM_KEY');
});
