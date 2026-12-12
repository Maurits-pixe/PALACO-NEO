import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifyAttestedCheckpoint as entry0} from '../src/attestation.mjs';
import {verifyRecoveryAttestation as entry1} from '../src/recovery-attestation.mjs';
import {proposeChallengeConsumption as entry2} from '../src/recovery-challenge.mjs';
import {prepareRecoveryHandoff as entry3} from '../src/recovery-handoff.mjs';
import {verifyAnchorCASReceipt as entry4} from '../src/anchor-cas.mjs';
import {proposeCASProofAppend as entry5} from '../src/cas-proof-ledger.mjs';
import {verifyCASProofArchive as entry6} from '../src/cas-proof-archive.mjs';
import {verifyAuditCheckpoint as entry7} from '../src/cas-audit-checkpoint.mjs';
import {inspectAuditCustodianEquivocation as entry8} from '../src/cas-audit-checkpoint.mjs';
import {verifyAuditCheckpointSuccession as entry9} from '../src/cas-audit-history.mjs';
import {inspectAuditHistoryFork as entry10} from '../src/cas-audit-history.mjs';
import {verifyRepairConflictJournal as entry11} from '../src/cas-repair-conflict-journal.mjs';
import {verifyRepairCheckpointHistory as entry12} from '../src/cas-repair-history.mjs';
import {inspectRepairCheckpointFork as entry13} from '../src/cas-repair-history.mjs';
import {verifyRecoveryEvidence as entry14} from '../src/cas-repair-review.mjs';
const entries=[[entry0,'attestation','verifyAttestedCheckpoint','anchor',true],
[entry1,'recovery-attestation','verifyRecoveryAttestation','receipt',true],
[entry2,'recovery-challenge','proposeChallengeConsumption','candidate',false],
[entry3,'recovery-handoff','prepareRecoveryHandoff','plan',false],
[entry4,'anchor-cas','verifyAnchorCASReceipt','candidate',true],
[entry5,'cas-proof-ledger','proposeCASProofAppend','candidate',false],
[entry6,'cas-proof-archive','verifyCASProofArchive','position',false],
[entry7,'cas-audit-checkpoint','verifyAuditCheckpoint','hold',true],
[entry8,'cas-audit-checkpoint','inspectAuditCustodianEquivocation','hold',true],
[entry9,'cas-audit-history','verifyAuditCheckpointSuccession','hold',false],
[entry10,'cas-audit-history','inspectAuditHistoryFork','hold',false],
[entry11,'cas-repair-conflict-journal','verifyRepairConflictJournal','hold',true],
[entry12,'cas-repair-history','verifyRepairCheckpointHistory','hold',false],
[entry13,'cas-repair-history','inspectRepairCheckpointFork','hold',false],
[entry14,'cas-repair-review','verifyRecoveryEvidence','hold',true]];
const reason='NEO_220_SIGNATURE_LIMIT';
const base={ok:false,reason,authorized:false};
const denial={...base,phase:'HOLD',candidate:null};
const expected={anchor:{...base,anchor:null},receipt:{...base,receipt:null},candidate:{...base,candidate:null},plan:{...base,plan:null},position:{...base,position:null},hold:denial};
for(const [entry,path,name,shape,sig] of entries){
 test('NEO-225 '+name+' scoped entry wiring',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  if(sig){
   assert.match(source,/verifyBudgetedHistoricalSignature as (?:edVerify|verifySignature)/);
   assert.doesNotMatch(source,/verify as (?:edVerify|verifySignature)\} from 'node:crypto'/);
  }
  assert.equal(typeof entry,'function');
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-225 scoped fixture');
const signature=sign(null,message,key.privateKey);
const check=()=>verify(null,message,key.publicKey,signature);
test('NEO-225 exhausted scope preserves 15 legacy denial contracts without input access',()=>{
 const poison=new Proxy({}, {get(){throw Error('must not inspect');},ownKeys(){throw Error('must not enumerate');}});
 const r=scope(()=>{
  for(let i=0;i<8192;i++)assert.equal(check(),true);
  assert.equal(check(),false);
  for(const [entry,,,shape] of entries)assert.deepEqual(entry(...Array(10).fill(poison)),expected[shape]);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
 assert.equal(scope(()=>({ok:check(),authorized:false})).ok,true);
});
