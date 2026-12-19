import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifyDualKeyDecisionReviews as entry0} from '../src/cas-key-quorum.mjs';
import {verifyKeyDecisionChain as entry1} from '../src/cas-key-decisions.mjs';
import {verifyHistoricalCASArchive as entry2} from '../src/cas-key-history.mjs';
import {preparePolicyActivation as entry3} from '../src/cas-policy-activation.mjs';
import {verifyPolicyActivationReceipt as entry4} from '../src/cas-policy-activation.mjs';
import {reconcilePolicyActivation as entry5} from '../src/cas-policy-activation.mjs';
import {verifyPolicyActivationLedger as entry6} from '../src/cas-policy-activation-ledger.mjs';
import {verifyPolicyActivationCheckpoint as entry7} from '../src/cas-policy-activation-ledger.mjs';
import {verifyPolicySuccessionChain as entry8} from '../src/cas-policy-succession.mjs';
import {reconcilePolicyWitnesses as entry9} from '../src/cas-policy-witness-recovery.mjs';
import {verifyEmergencyResponsibilityHandoffs as entry10} from '../src/cas-responsibility-handoff.mjs';
import {verifyCustodianRotation as entry11} from '../src/cas-custodian-rotation.mjs';
import {verifyCustodianRevocationJournal as entry12} from '../src/cas-custodian-revocation.mjs';
import {verifyCustodianKeyLifecycle as entry13} from '../src/cas-custodian-lifecycle.mjs';
import {verifyEmergencyQuarantineJournal as entry14} from '../src/cas-emergency-quarantine.mjs';
const entries=[[entry0,'cas-key-quorum','verifyDualKeyDecisionReviews','history',true],
[entry1,'cas-key-decisions','verifyKeyDecisionChain','history',true],
[entry2,'cas-key-history','verifyHistoricalCASArchive','candidate',false],
[entry3,'cas-policy-activation','preparePolicyActivation','candidate',true],
[entry4,'cas-policy-activation','verifyPolicyActivationReceipt','candidate',true],
[entry5,'cas-policy-activation','reconcilePolicyActivation','state',true],
[entry6,'cas-policy-activation-ledger','verifyPolicyActivationLedger','candidate',true],
[entry7,'cas-policy-activation-ledger','verifyPolicyActivationCheckpoint','candidate',true],
[entry8,'cas-policy-succession','verifyPolicySuccessionChain','policy',true],
[entry9,'cas-policy-witness-recovery','reconcilePolicyWitnesses','state',false],
[entry10,'cas-responsibility-handoff','verifyEmergencyResponsibilityHandoffs','hold',true],
[entry11,'cas-custodian-rotation','verifyCustodianRotation','rotation',true],
[entry12,'cas-custodian-revocation','verifyCustodianRevocationJournal','hold',true],
[entry13,'cas-custodian-lifecycle','verifyCustodianKeyLifecycle','hold',false],
[entry14,'cas-emergency-quarantine','verifyEmergencyQuarantineJournal','hold',true]];
const reason='NEO_220_SIGNATURE_LIMIT';
const base={ok:false,reason,authorized:false};
const denial={...base,phase:'HOLD',candidate:null};
const expected={
 history:{...base,history:null,position:null},
 policy:{...base,policy:null,position:null},
 candidate:{...base,candidate:null},
 state:{phase:'HOLD',reason,authorized:false},
 rotation:{...base,phase:'HOLD'},
 hold:denial
};
for(const [entry,path,name,shape,sig] of entries){
 test('NEO-224 '+name+' scoped entry wiring and ordinary denial contract',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  if(sig){
   assert.match(source,/verifyBudgetedHistoricalSignature as (?:edVerify|verifySignature)/);
   assert.doesNotMatch(source,/verify as (?:edVerify|verifySignature)\} from 'node:crypto'/);
  }
  assert.equal(typeof entry,'function');
  const r=entry();
  assert.equal(r.authorized,false);
  assert.deepEqual(Object.keys(r).sort(),Object.keys(expected[shape]).sort());
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-224 scoped fixture');
const signature=sign(null,message,key.privateKey);
const check=()=>verify(null,message,key.publicKey,signature);
function exhaust(){for(let i=0;i<8192;i++)assert.equal(check(),true);assert.equal(check(),false);}
test('NEO-224 exhausted scope preserves all 15 legacy denial contracts without input access',()=>{
 const poison=new Proxy({}, {get(){throw Error('must not inspect');},ownKeys(){throw Error('must not enumerate');}});
 const r=scope(()=>{
  exhaust();
  for(const [entry,,,shape] of entries)assert.deepEqual(entry(...Array(10).fill(poison)),expected[shape]);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
});
test('NEO-224 nested exhaustion returns typed denial and remains sticky at outer root',()=>{
 const r=scope(()=>{
  const nested=scope(()=>{exhaust();return {ok:true};},reason=>Object.freeze({phase:'HOLD',reason,authorized:false}));
  assert.deepEqual(nested,expected.state);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
});
test('NEO-224 root typed denial and subsequent independent scope reset',()=>{
 assert.deepEqual(scope(()=>{exhaust();return {ok:true};},reason=>Object.freeze({ok:false,reason,authorized:false,history:null,position:null})),expected.history);
 assert.equal(scope(()=>({ok:check(),authorized:false})).ok,true);
});
