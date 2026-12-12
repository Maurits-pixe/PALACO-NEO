import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifyCheckpointWitnessEnvelope210 as envelope,checkpointWitnessSuccessionPayload210 as payload,checkpointWitnessSuccessionHash210 as hash,checkpointWitnessSuccessionWitnessDigest210 as digest} from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const data=Buffer.from('NEO-220 signed fixture'), bad=Buffer.from('different fixture');
const signature=sign(null,data,keys[0].privateKey);
const check=(message=data)=>verify(null,message,keys[0].publicKey,signature);
const denied=r=>assert.deepEqual(r,{ok:false,phase:'HOLD',reason:'NEO_220_SIGNATURE_LIMIT',authorized:false,candidate:null});
const good=()=>({ok:true,authorized:false,candidate:null});
function spend(n,message=data,expected=true){for(let i=0;i<n;i++)assert.equal(check(message),expected);}
const namespace='neo220-test';
function fixture(){
 const roster=keys.map((k,i)=>({namespace,custodianId:'witness-'+i,publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'}));
 const body={schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-one',sequence:1,previousHash:'0'.repeat(64),registerPosition:{count:1,head:'a'.repeat(64)},registerHistoryDigest:'b'.repeat(64),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
 const attestations=roster.map((r,i)=>({custodianId:r.custodianId,signature:sign(null,payload(body,r.custodianId),keys[i].privateKey).toString('base64')}));
 return {entry:{body,attestations,hash:hash(body,attestations)},roster,pin:{namespace,witnessDigest:digest(namespace,roster)}};
}
test('NEO-220 genuine Ed25519 verification preserves native result',()=>{assert.equal(check(),true);assert.equal(check(bad),false);});
test('NEO-220 exact signature budget permits 8192 native attempts',()=>{assert.equal(scope(()=>{spend(8192);return good();}).ok,true);});
test('NEO-220 attempt 8193 denied and sticky at root',()=>denied(scope(()=>{spend(8192);assert.equal(check(),false);return good();})));
test('NEO-220 failed signatures also consume budget',()=>denied(scope(()=>{spend(8192,bad,false);assert.equal(check(),false);return good();})));
test('NEO-220 nested scopes share signature budget',()=>denied(scope(()=>{spend(4096);return scope(()=>{spend(4096);assert.equal(check(),false);return good();});})));
test('NEO-220 separate scopes reset signature count',()=>{denied(scope(()=>{spend(8192);check();return good();}));assert.equal(scope(()=>{assert.equal(check(),true);return good();}).ok,true);});
test('NEO-220 exception releases scope',()=>{assert.throws(()=>scope(()=>{spend(8192);throw Error('fixture');}),/fixture/);assert.equal(scope(()=>{assert.equal(check(),true);return good();}).ok,true);});
test('NEO-220 real envelope accepts at remaining two signature attempts',()=>{const f=fixture();const r=scope(()=>{spend(8190);return envelope(f.entry,f.roster,f.pin);});assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);});
test('NEO-220 real envelope denied when only one signature attempt remains',()=>{const f=fixture();denied(scope(()=>{spend(8191);return envelope(f.entry,f.roster,f.pin);}));});
test('NEO-220 direct real envelope owns independent scope',()=>{const f=fixture();const r=envelope(f.entry,f.roster,f.pin);assert.equal(r.ok,true);assert.equal(r.authorized,false);});
