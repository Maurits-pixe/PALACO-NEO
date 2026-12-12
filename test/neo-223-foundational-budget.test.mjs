import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifyIncidentCheckpointHistory as entry0} from '../src/cas-incident-checkpoints.mjs';
import {inspectIncidentCheckpointConflict as entry1} from '../src/cas-incident-checkpoints.mjs';
import {verifyReceiptIncidentCheckpointHistory as entry2} from '../src/cas-receipt-incident-checkpoints.mjs';
import {inspectReceiptIncidentCheckpointConflict as entry3} from '../src/cas-receipt-incident-checkpoints.mjs';
import {verifyReceiptTransferIncidentCheckpointHistory as entry4} from '../src/cas-receipt-transfer-incident-checkpoints.mjs';
import {inspectReceiptTransferIncidentCheckpointConflict as entry5} from '../src/cas-receipt-transfer-incident-checkpoints.mjs';
import {verifyReceiptCheckpointHistory as entry6} from '../src/cas-receipt-checkpoints.mjs';
import {inspectReceiptCheckpointEquivocation as entry7} from '../src/cas-receipt-checkpoints.mjs';
import {verifyIncidentReceiptCheckpointHistory as entry8} from '../src/cas-incident-receipt-checkpoints.mjs';
import {inspectIncidentReceiptCheckpointConflict as entry9} from '../src/cas-incident-receipt-checkpoints.mjs';
import {verifyReceiptIncidentTransferCheckpointHistory as entry10} from '../src/cas-receipt-incident-transfer-checkpoints.mjs';
import {inspectReceiptIncidentTransferCheckpointConflict as entry11} from '../src/cas-receipt-incident-transfer-checkpoints.mjs';
import {verifyReceiptTransferIncidentReceiptCheckpointHistory as entry12} from '../src/cas-receipt-transfer-incident-receipt-checkpoints.mjs';
import {inspectReceiptTransferIncidentReceiptCheckpointConflict as entry13} from '../src/cas-receipt-transfer-incident-receipt-checkpoints.mjs';
import {verifyEscalationCheckpointHistory as entry14} from '../src/cas-escalation-checkpoints.mjs';
import {inspectEscalationCustodianConflict as entry15} from '../src/cas-escalation-checkpoints.mjs';
import {verifyHandoffCheckpointHistory as entry16} from '../src/cas-handoff-checkpoints.mjs';
import {inspectHandoffWitnessConflict as entry17} from '../src/cas-handoff-checkpoints.mjs';
import {verifyEscalationEvidenceTransfer as entry18} from '../src/cas-escalation-evidence-transfer.mjs';
import {verifyReceiptIncidentJournal as entry19} from '../src/cas-receipt-incident-journal.mjs';
import {verifyIncidentReceiptConflictJournal as entry20} from '../src/cas-incident-receipt-conflicts.mjs';
import {verifyReceiptTransferConflictJournal as entry21} from '../src/cas-receipt-transfer-conflicts.mjs';
import {verifyEscalationReceiptSuccession as entry22} from '../src/cas-escalation-receipt-succession.mjs';
import {inspectArchiveRecipientContradiction as entry23} from '../src/cas-escalation-receipt-succession.mjs';
import {verifyHandoffConflictJournal as entry24} from '../src/cas-handoff-conflict-journal.mjs';
import {verifyReceiptCheckpointCustodianContinuity as entry25} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
const entries=[[entry0,'cas-incident-checkpoints','verifyIncidentCheckpointHistory',true],
[entry1,'cas-incident-checkpoints','inspectIncidentCheckpointConflict',true],
[entry2,'cas-receipt-incident-checkpoints','verifyReceiptIncidentCheckpointHistory',true],
[entry3,'cas-receipt-incident-checkpoints','inspectReceiptIncidentCheckpointConflict',true],
[entry4,'cas-receipt-transfer-incident-checkpoints','verifyReceiptTransferIncidentCheckpointHistory',true],
[entry5,'cas-receipt-transfer-incident-checkpoints','inspectReceiptTransferIncidentCheckpointConflict',true],
[entry6,'cas-receipt-checkpoints','verifyReceiptCheckpointHistory',true],
[entry7,'cas-receipt-checkpoints','inspectReceiptCheckpointEquivocation',true],
[entry8,'cas-incident-receipt-checkpoints','verifyIncidentReceiptCheckpointHistory',true],
[entry9,'cas-incident-receipt-checkpoints','inspectIncidentReceiptCheckpointConflict',true],
[entry10,'cas-receipt-incident-transfer-checkpoints','verifyReceiptIncidentTransferCheckpointHistory',true],
[entry11,'cas-receipt-incident-transfer-checkpoints','inspectReceiptIncidentTransferCheckpointConflict',true],
[entry12,'cas-receipt-transfer-incident-receipt-checkpoints','verifyReceiptTransferIncidentReceiptCheckpointHistory',true],
[entry13,'cas-receipt-transfer-incident-receipt-checkpoints','inspectReceiptTransferIncidentReceiptCheckpointConflict',true],
[entry14,'cas-escalation-checkpoints','verifyEscalationCheckpointHistory',true],
[entry15,'cas-escalation-checkpoints','inspectEscalationCustodianConflict',true],
[entry16,'cas-handoff-checkpoints','verifyHandoffCheckpointHistory',true],
[entry17,'cas-handoff-checkpoints','inspectHandoffWitnessConflict',true],
[entry18,'cas-escalation-evidence-transfer','verifyEscalationEvidenceTransfer',true],
[entry19,'cas-receipt-incident-journal','verifyReceiptIncidentJournal',true],
[entry20,'cas-incident-receipt-conflicts','verifyIncidentReceiptConflictJournal',true],
[entry21,'cas-receipt-transfer-conflicts','verifyReceiptTransferConflictJournal',true],
[entry22,'cas-escalation-receipt-succession','verifyEscalationReceiptSuccession',false],
[entry23,'cas-escalation-receipt-succession','inspectArchiveRecipientContradiction',false],
[entry24,'cas-handoff-conflict-journal','verifyHandoffConflictJournal',true],
[entry25,'cas-receipt-checkpoint-custodian-continuity','verifyReceiptCheckpointCustodianContinuity',false]];
const denial={ok:false,phase:'HOLD',reason:'NEO_220_SIGNATURE_LIMIT',authorized:false,candidate:null};
for(const [entry,path,name,sig] of entries){
 test('NEO-223 '+name+' scoped entry wiring',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  if(sig){
   assert.match(source,/verifyBudgetedHistoricalSignature as edVerify/);
   assert.doesNotMatch(source,/verify as edVerify\} from 'node:crypto'/);
  }
  assert.equal(typeof entry,'function');
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-223 scoped fixture');
const signature=sign(null,message,key.privateKey);
test('NEO-223 every newly scoped entry denies exhausted budget before input access',()=>{
 const poison=new Proxy({}, {get(){throw Error('must not inspect');},ownKeys(){throw Error('must not enumerate');}});
 const r=scope(()=>{
  for(let i=0;i<8192;i++)assert.equal(verify(null,message,key.publicKey,signature),true);
  assert.equal(verify(null,message,key.publicKey,signature),false);
  for(const [entry] of entries)assert.deepEqual(entry(poison,poison,poison,poison,poison),denial);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
 assert.equal(scope(()=>({ok:verify(null,message,key.publicKey,signature),authorized:false})).ok,true);
});
