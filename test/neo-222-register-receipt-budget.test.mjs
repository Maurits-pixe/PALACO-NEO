import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {verifySignerProposalRegister as entry0} from '../src/cas-receipt-signer-proposal-register.mjs';
import {verifySignerConflictCustodyLedger as entry1} from '../src/cas-receipt-signer-conflict-custody-ledger.mjs';
import {verifyCheckpointSignerSuccessionRegister as entry2} from '../src/cas-receipt-conflict-checkpoint-signer-succession-register.mjs';
import {verifyWitnessSuccessionRegister085 as entry3} from '../src/cas-receipt-signer-succession-witness-register.mjs';
import {verifyCheckpointSignerSuccessionProposalRegister089 as entry4} from '../src/cas-receipt-signer-succession-checkpoint-signer-register.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister093 as entry5} from '../src/cas-receipt-signer-succession-checkpoint-witness-register.mjs';
import {verifyCustodianTransitionHistory as entry6} from '../src/cas-receipt-custodian-transition-history.mjs';
import {verifyCustodianTransitionEvidence as entry7} from '../src/cas-receipt-custodian-transition.mjs';
import {verifySignerTransitionConflict as entry8} from '../src/cas-receipt-signer-conflict-attestations.mjs';
import {verifyCheckpointSignerSuccession080 as entry9} from '../src/cas-receipt-conflict-checkpoint-signer-succession.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister097 as entry10} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-097.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister101 as entry11} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-101.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister105 as entry12} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-105.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister109 as entry13} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-109.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister113 as entry14} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-113.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister117 as entry15} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-117.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister121 as entry16} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-121.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister125 as entry17} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-125.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister129 as entry18} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-129.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister133 as entry19} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-133.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister137 as entry20} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-137.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister141 as entry21} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-141.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister145 as entry22} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-145.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister149 as entry23} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-149.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister153 as entry24} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-153.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister157 as entry25} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-157.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister161 as entry26} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-161.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister165 as entry27} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-165.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister169 as entry28} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-169.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister173 as entry29} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-173.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister177 as entry30} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-177.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister181 as entry31} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-181.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister185 as entry32} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-185.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister189 as entry33} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-189.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister193 as entry34} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-193.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister197 as entry35} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-197.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister201 as entry36} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-201.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister205 as entry37} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';
import {verifyCheckpointWitnessSuccessionProposalRegister209 as entry38} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
import {verifyIncidentTransferReceiptHistory as entry39} from '../src/cas-incident-transfer-receipts.mjs';
import {inspectIncidentArchiveContradiction as entry40} from '../src/cas-incident-transfer-receipts.mjs';
import {verifyReceiptIncidentTransferReceiptHistory as entry41} from '../src/cas-receipt-incident-transfer-receipts.mjs';
import {inspectReceiptIncidentArchiveContradiction as entry42} from '../src/cas-receipt-incident-transfer-receipts.mjs';
import {verifyReceiptTransferIncidentReceiptHistory as entry43} from '../src/cas-receipt-transfer-incident-receipts.mjs';
import {inspectReceiptTransferIncidentArchiveContradiction as entry44} from '../src/cas-receipt-transfer-incident-receipts.mjs';
import {verifyIncidentEvidenceTransfer as entry45} from '../src/cas-incident-evidence-transfer.mjs';
import {verifyReceiptIncidentEvidenceTransfer as entry46} from '../src/cas-receipt-incident-evidence-transfer.mjs';
import {verifyReceiptTransferIncidentEvidenceTransfer as entry47} from '../src/cas-receipt-transfer-incident-evidence.mjs';
const entries=[[entry0,'cas-receipt-signer-proposal-register','verifySignerProposalRegister',false],
[entry1,'cas-receipt-signer-conflict-custody-ledger','verifySignerConflictCustodyLedger',false],
[entry2,'cas-receipt-conflict-checkpoint-signer-succession-register','verifyCheckpointSignerSuccessionRegister',false],
[entry3,'cas-receipt-signer-succession-witness-register','verifyWitnessSuccessionRegister085',false],
[entry4,'cas-receipt-signer-succession-checkpoint-signer-register','verifyCheckpointSignerSuccessionProposalRegister089',false],
[entry5,'cas-receipt-signer-succession-checkpoint-witness-register','verifyCheckpointWitnessSuccessionProposalRegister093',false],
[entry6,'cas-receipt-custodian-transition-history','verifyCustodianTransitionHistory',false],
[entry7,'cas-receipt-custodian-transition','verifyCustodianTransitionEvidence',true],
[entry8,'cas-receipt-signer-conflict-attestations','verifySignerTransitionConflict',true],
[entry9,'cas-receipt-conflict-checkpoint-signer-succession','verifyCheckpointSignerSuccession080',true],
[entry10,'cas-receipt-signer-succession-checkpoint-witness-register-097','verifyCheckpointWitnessSuccessionProposalRegister097',false],
[entry11,'cas-receipt-signer-succession-checkpoint-witness-register-101','verifyCheckpointWitnessSuccessionProposalRegister101',false],
[entry12,'cas-receipt-signer-succession-checkpoint-witness-register-105','verifyCheckpointWitnessSuccessionProposalRegister105',false],
[entry13,'cas-receipt-signer-succession-checkpoint-witness-register-109','verifyCheckpointWitnessSuccessionProposalRegister109',false],
[entry14,'cas-receipt-signer-succession-checkpoint-witness-register-113','verifyCheckpointWitnessSuccessionProposalRegister113',false],
[entry15,'cas-receipt-signer-succession-checkpoint-witness-register-117','verifyCheckpointWitnessSuccessionProposalRegister117',false],
[entry16,'cas-receipt-signer-succession-checkpoint-witness-register-121','verifyCheckpointWitnessSuccessionProposalRegister121',false],
[entry17,'cas-receipt-signer-succession-checkpoint-witness-register-125','verifyCheckpointWitnessSuccessionProposalRegister125',false],
[entry18,'cas-receipt-signer-succession-checkpoint-witness-register-129','verifyCheckpointWitnessSuccessionProposalRegister129',false],
[entry19,'cas-receipt-signer-succession-checkpoint-witness-register-133','verifyCheckpointWitnessSuccessionProposalRegister133',false],
[entry20,'cas-receipt-signer-succession-checkpoint-witness-register-137','verifyCheckpointWitnessSuccessionProposalRegister137',false],
[entry21,'cas-receipt-signer-succession-checkpoint-witness-register-141','verifyCheckpointWitnessSuccessionProposalRegister141',false],
[entry22,'cas-receipt-signer-succession-checkpoint-witness-register-145','verifyCheckpointWitnessSuccessionProposalRegister145',false],
[entry23,'cas-receipt-signer-succession-checkpoint-witness-register-149','verifyCheckpointWitnessSuccessionProposalRegister149',false],
[entry24,'cas-receipt-signer-succession-checkpoint-witness-register-153','verifyCheckpointWitnessSuccessionProposalRegister153',false],
[entry25,'cas-receipt-signer-succession-checkpoint-witness-register-157','verifyCheckpointWitnessSuccessionProposalRegister157',false],
[entry26,'cas-receipt-signer-succession-checkpoint-witness-register-161','verifyCheckpointWitnessSuccessionProposalRegister161',false],
[entry27,'cas-receipt-signer-succession-checkpoint-witness-register-165','verifyCheckpointWitnessSuccessionProposalRegister165',false],
[entry28,'cas-receipt-signer-succession-checkpoint-witness-register-169','verifyCheckpointWitnessSuccessionProposalRegister169',false],
[entry29,'cas-receipt-signer-succession-checkpoint-witness-register-173','verifyCheckpointWitnessSuccessionProposalRegister173',false],
[entry30,'cas-receipt-signer-succession-checkpoint-witness-register-177','verifyCheckpointWitnessSuccessionProposalRegister177',false],
[entry31,'cas-receipt-signer-succession-checkpoint-witness-register-181','verifyCheckpointWitnessSuccessionProposalRegister181',false],
[entry32,'cas-receipt-signer-succession-checkpoint-witness-register-185','verifyCheckpointWitnessSuccessionProposalRegister185',false],
[entry33,'cas-receipt-signer-succession-checkpoint-witness-register-189','verifyCheckpointWitnessSuccessionProposalRegister189',false],
[entry34,'cas-receipt-signer-succession-checkpoint-witness-register-193','verifyCheckpointWitnessSuccessionProposalRegister193',false],
[entry35,'cas-receipt-signer-succession-checkpoint-witness-register-197','verifyCheckpointWitnessSuccessionProposalRegister197',false],
[entry36,'cas-receipt-signer-succession-checkpoint-witness-register-201','verifyCheckpointWitnessSuccessionProposalRegister201',false],
[entry37,'cas-receipt-signer-succession-checkpoint-witness-register-205','verifyCheckpointWitnessSuccessionProposalRegister205',false],
[entry38,'cas-receipt-signer-succession-checkpoint-witness-register-209','verifyCheckpointWitnessSuccessionProposalRegister209',false],
[entry39,'cas-incident-transfer-receipts','verifyIncidentTransferReceiptHistory',false],
[entry40,'cas-incident-transfer-receipts','inspectIncidentArchiveContradiction',false],
[entry41,'cas-receipt-incident-transfer-receipts','verifyReceiptIncidentTransferReceiptHistory',false],
[entry42,'cas-receipt-incident-transfer-receipts','inspectReceiptIncidentArchiveContradiction',false],
[entry43,'cas-receipt-transfer-incident-receipts','verifyReceiptTransferIncidentReceiptHistory',false],
[entry44,'cas-receipt-transfer-incident-receipts','inspectReceiptTransferIncidentArchiveContradiction',false],
[entry45,'cas-incident-evidence-transfer','verifyIncidentEvidenceTransfer',true],
[entry46,'cas-receipt-incident-evidence-transfer','verifyReceiptIncidentEvidenceTransfer',true],
[entry47,'cas-receipt-transfer-incident-evidence','verifyReceiptTransferIncidentEvidenceTransfer',true]];
const denial={ok:false,phase:'HOLD',reason:'NEO_220_SIGNATURE_LIMIT',authorized:false,candidate:null};
for(const [entry,path,name,sig] of entries){
 test('NEO-222 '+name+' scoped entry wiring',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  if(name==='verifyCheckpointWitnessSuccessionProposalRegister209'){
   assert.ok(source.includes('return withHistoricalScanBudget(()=>{\n  const snapshot=snapshotEvidence230('));
   assert.ok(source.includes('if(!snapshot.ok)return snapshot;\n  return '+name+'Internal(...snapshot.values);'));
  }else assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  if(sig){
   assert.match(source,/verifyBudgetedHistoricalSignature as (?:edVerify|verifySignature)/);
   assert.doesNotMatch(source,/verify as (?:edVerify|verifySignature)\} from 'node:crypto'/);
  }
  assert.equal(typeof entry,'function');
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-222 scoped fixture');
const signature=sign(null,message,key.privateKey);
test('NEO-222 all 48 entrypoints reject exhausted shared scope before reading inputs',()=>{
 const poison=new Proxy({}, {get(){throw Error('must not inspect');},ownKeys(){throw Error('must not enumerate');}});
 const r=scope(()=>{
  for(let i=0;i<8192;i++)assert.equal(verify(null,message,key.publicKey,signature),true);
  assert.equal(verify(null,message,key.publicKey,signature),false);
  for(const [entry] of entries)assert.deepEqual(entry(poison,poison,poison),denial);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
 assert.equal(scope(()=>({ok:verify(null,message,key.publicKey,signature),authorized:false})).ok,true);
});
