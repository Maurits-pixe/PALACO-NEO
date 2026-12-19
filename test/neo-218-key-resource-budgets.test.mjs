import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createPublicKey} from 'node:crypto';
import {scanHistoricalWitnessKeys as scan} from '../src/historical-witness-key-separation.mjs';
const pem=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'});
const roster=[{publicKeyPem:pem()},{publicKeyPem:pem()}], other=pem();
const check=(context,register=[],v=210)=>scan(v,roster,context,register);
const hold=(r,reason)=>assert.deepEqual(r,{ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
const good=r=>{assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);};
const variant=i=>other+i.toString(2).padStart(12,'0').replaceAll('0',' ').replaceAll('1','\t')+'\n';
const variants=n=>Array.from({length:n},(_,i)=>({publicKeyPem:variant(i)}));
const padded=other+' '.repeat(8192-other.length);
test('NEO-218 alternate PEM encodings have the same SPKI',()=>{
 assert.deepEqual(createPublicKey(variant(123)).export({type:'spki',format:'der'}),createPublicKey(other).export({type:'spki',format:'der'}));
});
test('NEO-218 unique parse budget permits exact boundary including witness roster',()=>good(check(variants(2046))));
test('NEO-218 next distinct PEM over parse budget fails closed',()=>hold(check(variants(2047)),'NEO_218_KEY_PARSE_LIMIT'));
test('NEO-218 repeated exact PEM does not consume distinct parse allowance',()=>good(check(Array.from({length:3000},()=>({publicKeyPem:other})))));
test('NEO-218 key parse budget is shared between context and register',()=>hold(check(variants(1024),variants(2047).slice(1024)),'NEO_218_KEY_PARSE_LIMIT'));
test('NEO-218 byte budget permits repeated keys below boundary',()=>good(check(Array.from({length:1023},()=>({publicKeyPem:padded})))));
test('NEO-218 cache hits still consume the aggregate key byte allowance',()=>hold(check(Array.from({length:1024},()=>({publicKeyPem:padded}))),'NEO_218_KEY_BYTES_LIMIT'));
test('NEO-218 byte budget is shared between context and register',()=>hold(check(Array.from({length:512},()=>({publicKeyPem:padded})),Array.from({length:512},()=>({publicKeyPem:padded}))),'NEO_218_KEY_BYTES_LIMIT'));
test('NEO-218 budgets reset on a separate verification call',()=>{
 hold(check(Array.from({length:1024},()=>({publicKeyPem:padded}))),'NEO_218_KEY_BYTES_LIMIT');good(check([{publicKeyPem:other}]));
});
test('NEO-218 roster key reuse through alternate PEM encoding still fails',()=>hold(check({publicKeyPem:roster[0].publicKeyPem+' \t\n'}),'NEO_210_NONINDEPENDENT_WITNESS_KEY'));
test('NEO-218 old verifier receives the same byte limit',()=>hold(check(Array.from({length:1024},()=>({publicKeyPem:padded})),[],72),'NEO_218_KEY_BYTES_LIMIT'));
test('NEO-218 rejects invalid key without changing historical reason',()=>hold(check({publicKeyPem:'invalid'},[],72),'NEO_072_BAD_UPSTREAM_TRUST_KEY'));
