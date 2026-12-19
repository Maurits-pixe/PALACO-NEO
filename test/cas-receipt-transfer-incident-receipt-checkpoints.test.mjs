import {receiptCheckpointCustodianRosterDigest,verifyReceiptCheckpointCustodianContinuity} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {transferInventoryDigest} from '../src/cas-custody-lineage.mjs';
import {assessReplicaArchive,replicaObservationPayload} from '../src/cas-replica-recovery.mjs';
import {keyQuorumPolicyDigest} from '../src/cas-key-quorum.mjs';
import {recoveryProposalDigest,recoveryReviewPayload} from '../src/cas-repair-review.mjs';
import {repairCheckpointPayload,repairCheckpointHash,recoveryPostEvidenceDigest,
 INITIAL_REPAIR_CHECKPOINT_POSITION as genesis} from '../src/cas-repair-checkpoint.mjs';
import {inspectRepairCheckpointFork} from '../src/cas-repair-history.mjs';
import {repairForkEvidenceDigest,repairConflictReviewPayload,repairConflictEntryHash,INITIAL_REPAIR_CONFLICT_POSITION as auditGenesis} from '../src/cas-repair-conflict-journal.mjs';
import {auditCheckpointPayload} from '../src/cas-audit-checkpoint.mjs';
import {auditHistoryEntryHash,verifyAuditCheckpointSuccession,INITIAL_AUDIT_HISTORY_POSITION as historyGenesis} from '../src/cas-audit-history.mjs';
import {custodianRotationPayload} from '../src/cas-custodian-rotation.mjs';
import {verifyCustodianKeyLifecycle} from '../src/cas-custodian-lifecycle.mjs';
import {INITIAL_CUSTODIAN_REVOCATION_POSITION as revGenesis} from '../src/cas-custodian-revocation.mjs';
import {emergencyQuarantinePayload,emergencyQuarantineEntryHash,verifyEmergencyQuarantineJournal,INITIAL_EMERGENCY_QUARANTINE_POSITION as emergencyGenesis} from '../src/cas-emergency-quarantine.mjs';
import {responsibilityHandoffPayload,responsibilityHandoffEntryHash,verifyEmergencyResponsibilityHandoffs,INITIAL_RESPONSIBILITY_HANDOFF_POSITION as handoffGenesis} from '../src/cas-responsibility-handoff.mjs';
import {handoffCheckpointPayload,handoffCheckpointHash,verifyHandoffCheckpointHistory,inspectHandoffWitnessConflict,INITIAL_HANDOFF_CHECKPOINT_POSITION as cpGenesis} from '../src/cas-handoff-checkpoints.mjs';
import {handoffConflictReviewPayload,handoffConflictEntryHash,verifyHandoffConflictJournal,INITIAL_HANDOFF_CONFLICT_POSITION as conflictGenesis} from '../src/cas-handoff-conflict-journal.mjs';
import {escalationCheckpointPayload,escalationCheckpointHash,verifyEscalationCheckpointHistory,inspectEscalationCustodianConflict,INITIAL_ESCALATION_CHECKPOINT_POSITION as escGenesis} from '../src/cas-escalation-checkpoints.mjs';
import {escalationEvidenceManifest,escalationEvidenceTransferDigest,escalationEvidenceReceiptPayload,verifyEscalationEvidenceTransfer} from '../src/cas-escalation-evidence-transfer.mjs';
import {escalationReceiptSuccessionEntryHash,verifyEscalationReceiptSuccession,inspectArchiveRecipientContradiction,INITIAL_RECEIPT_SUCCESSION_POSITION as receiptGenesis} from '../src/cas-escalation-receipt-succession.mjs';
import {receiptCheckpointPayload,receiptCheckpointHash,verifyReceiptCheckpointHistory,inspectReceiptCheckpointEquivocation,INITIAL_RECEIPT_CHECKPOINT_POSITION as checkpointGenesis053} from '../src/cas-receipt-checkpoints.mjs';
import {receiptIncidentReviewPayload,receiptIncidentEntryHash,verifyReceiptIncidentJournal,INITIAL_RECEIPT_INCIDENT_POSITION as incidentGenesis054} from '../src/cas-receipt-incident-journal.mjs';
import {incidentCheckpointPayload,incidentCheckpointHash,verifyIncidentCheckpointHistory,inspectIncidentCheckpointConflict,INITIAL_INCIDENT_CHECKPOINT_POSITION as cpGenesis055} from '../src/cas-incident-checkpoints.mjs';
import {incidentEvidenceManifest,incidentEvidenceTransferDigest,incidentEvidenceReceiptPayload,verifyIncidentEvidenceTransfer} from '../src/cas-incident-evidence-transfer.mjs';
import {incidentTransferReceiptEntryHash,verifyIncidentTransferReceiptHistory,inspectIncidentArchiveContradiction,INITIAL_INCIDENT_TRANSFER_RECEIPT_POSITION as register057Genesis} from '../src/cas-incident-transfer-receipts.mjs';
import {incidentReceiptCheckpointPayload,incidentReceiptCheckpointHash,verifyIncidentReceiptCheckpointHistory,inspectIncidentReceiptCheckpointConflict,INITIAL_INCIDENT_RECEIPT_CHECKPOINT_POSITION as register058Genesis} from '../src/cas-incident-receipt-checkpoints.mjs';
import {incidentReceiptConflictReviewPayload,incidentReceiptConflictEntryHash,verifyIncidentReceiptConflictJournal,INITIAL_INCIDENT_RECEIPT_CONFLICT_POSITION as register059Genesis} from '../src/cas-incident-receipt-conflicts.mjs';
import {receiptIncidentCheckpointPayload,receiptIncidentCheckpointHash,verifyReceiptIncidentCheckpointHistory,inspectReceiptIncidentCheckpointConflict,INITIAL_RECEIPT_INCIDENT_CHECKPOINT_POSITION as register060Genesis} from '../src/cas-receipt-incident-checkpoints.mjs';
import {receiptIncidentEvidenceManifest,receiptIncidentEvidenceTransferDigest,receiptIncidentEvidenceReceiptPayload,verifyReceiptIncidentEvidenceTransfer} from '../src/cas-receipt-incident-evidence-transfer.mjs';
import {receiptIncidentTransferReceiptEntryHash,verifyReceiptIncidentTransferReceiptHistory,inspectReceiptIncidentArchiveContradiction,INITIAL_RECEIPT_INCIDENT_TRANSFER_RECEIPT_POSITION as register062Genesis} from '../src/cas-receipt-incident-transfer-receipts.mjs';
import {receiptIncidentTransferCheckpointPayload,receiptIncidentTransferCheckpointHash,verifyReceiptIncidentTransferCheckpointHistory,inspectReceiptIncidentTransferCheckpointConflict,INITIAL_RECEIPT_INCIDENT_TRANSFER_CHECKPOINT_POSITION as register063Genesis} from '../src/cas-receipt-incident-transfer-checkpoints.mjs';
import {receiptTransferConflictReviewPayload,receiptTransferConflictEntryHash,verifyReceiptTransferConflictJournal,INITIAL_RECEIPT_TRANSFER_CONFLICT_POSITION as register064Genesis} from '../src/cas-receipt-transfer-conflicts.mjs';
import {receiptTransferIncidentCheckpointPayload,receiptTransferIncidentCheckpointHash,verifyReceiptTransferIncidentCheckpointHistory,inspectReceiptTransferIncidentCheckpointConflict,INITIAL_RECEIPT_TRANSFER_INCIDENT_CHECKPOINT_POSITION as register065Genesis} from '../src/cas-receipt-transfer-incident-checkpoints.mjs';
import {receiptTransferIncidentEvidenceManifest,receiptTransferIncidentEvidenceTransferDigest,receiptTransferIncidentEvidenceReceiptPayload,verifyReceiptTransferIncidentEvidenceTransfer} from '../src/cas-receipt-transfer-incident-evidence.mjs';
import {receiptTransferIncidentReceiptEntryHash,verifyReceiptTransferIncidentReceiptHistory,inspectReceiptTransferIncidentArchiveContradiction,INITIAL_RECEIPT_TRANSFER_INCIDENT_RECEIPT_POSITION as register067Genesis} from '../src/cas-receipt-transfer-incident-receipts.mjs';
import {receiptTransferIncidentReceiptCheckpointPayload,receiptTransferIncidentReceiptCheckpointHash,verifyReceiptTransferIncidentReceiptCheckpointHistory,inspectReceiptTransferIncidentReceiptCheckpointConflict,INITIAL_RECEIPT_TRANSFER_INCIDENT_RECEIPT_CHECKPOINT_POSITION as register068Genesis} from '../src/cas-receipt-transfer-incident-receipt-checkpoints.mjs';

const namespace='PALACO-NEO-TEST',caseId='case-039',lineage={count:1,head:'a'.repeat(64)};
const sha=b=>createHash('sha256').update(b).digest('hex');
const pem=k=>k.publicKey.export({type:'spki',format:'pem'});
const replicaKeys=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
const owner=generateKeyPairSync('ed25519'),security=generateKeyPairSync('ed25519');
const w1=generateKeyPairSync('ed25519'),w2=generateKeyPairSync('ed25519');
const attacker=generateKeyPairSync('ed25519');
const bytes=Buffer.from('original case archive');
const manifest=()=>({schema:'NEO-035-INVENTORY-v1',caseId,artifacts:[
 {artifactId:'file-001',sha256:sha(bytes),byteLength:bytes.length}]});
const pin=transferInventoryDigest(manifest());
const policy=()=>({schema:'NEO-027-POLICY-v1',namespace,version:1,reviewers:[
 {reviewerId:'review-owner',role:'OWNER',status:'ACTIVE',publicKeyPem:pem(owner)},
 {reviewerId:'review-security',role:'SECURITY',status:'ACTIVE',publicKeyPem:pem(security)}]});
const ids=['replica-001','replica-002','replica-003'];
function snapshot(prefix,missing=false){
 return {replicas:ids.map((replicaId,i)=>{
  const observationId=prefix+'-obs-'+i;
  const body={schema:'NEO-036-REPLICA-v1',namespace,caseId,replicaId,
   inventoryDigest:pin,lineagePosition:lineage,observationId};
  const state=missing&&i===2?'INCOMPLETE':'PRESENT';
  return {body,status:state,signature:sign(null,replicaObservationPayload(body,state),
   replicaKeys[i].privateKey).toString('base64'),
   artifacts:state==='PRESENT'?[{artifactId:'file-001',base64:bytes.toString('base64')}]:[]};
 }),trusts:ids.map((replicaId,i)=>({namespace,replicaId,
   publicKeyPem:pem(replicaKeys[i]),status:'ACTIVE',
   expectedObservationId:prefix+'-obs-'+i})),expectedReplicaIds:[...ids]};
}
function build(index=1,previous=genesis,suffix=''){
 const label=index+'-'+suffix,pre=snapshot('pre-'+label,true),
  post=snapshot('post-'+label),p=policy();
 const assessed=assessReplicaArchive(manifest(),pin,lineage,
  pre.replicas,pre.trusts,pre.expectedReplicaIds,namespace);
 assert.equal(assessed.phase,'REPAIR_PROPOSAL_ONLY');
 const body={schema:'NEO-037-RECOVERY-v1',namespace,recoveryId:'recovery-'+index+suffix,
  policyDigest:keyQuorumPolicyDigest(p),proposalDigest:
   recoveryProposalDigest(assessed.candidate.repairProposal),
  inventoryDigest:pin,lineagePosition:lineage};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,key])=>({reviewerId,
   signature:sign(null,recoveryReviewPayload(body,reviewerId,role),
    key.privateKey).toString('base64')}));
 const approval={body,reviews};
 const cb={schema:'NEO-038-REPAIR-CHECKPOINT-v1',namespace,
  checkpointId:'checkpoint-'+index+suffix,recoveryId:body.recoveryId,
  proposalDigest:body.proposalDigest,inventoryDigest:pin,lineagePosition:lineage,
  priorCheckpoint:previous,postEvidenceDigest:recoveryPostEvidenceDigest(approval,post)};
 const witnesses=[['witness-001',w1],['witness-002',w2]].map(([witnessId,key])=>
  ({witnessId,signature:sign(null,repairCheckpointPayload(cb,witnessId),
   key.privateKey).toString('base64')}));
 const seal={body:cb,witnesses,hash:repairCheckpointHash(cb,witnesses)};
 const witnessTrust=[['witness-001',w1],['witness-002',w2]].map(([witnessId,key])=>
  ({namespace,witnessId,publicKeyPem:pem(key),status:'ACTIVE',
   expectedCheckpointId:cb.checkpointId}));
 return {manifest:manifest(),inventoryPin:pin,lineagePosition:lineage,
  pre,post,policy:p,policyPin:{version:p.version,digest:keyQuorumPolicyDigest(p)},
  approval,expectedNamespace:namespace,seal,witnessTrust,
  expectedWitnessIds:['witness-001','witness-002']};
}
const pos=e=>({count:e.seal.body.priorCheckpoint.count+1,head:e.seal.hash});
const two=()=>{
 const one=build();return [one,build(2,pos(one))];
};

function record(suffix='-left',rival='-right',caseName='audit-case-001',sequence=1,previousHead=auditGenesis.head){
 const left=[build(1,genesis,suffix)],right=[build(1,genesis,rival)];
 const fork=inspectRepairCheckpointFork(left,right,genesis);
 assert.equal(fork.phase,'FORK_EVIDENCE_HOLD');
 const body={sequence,previousHash:previousHead,caseId:caseName,
  action:'ESCALATE_HOLD',forkDigest:repairForkEvidenceDigest(fork.candidate)};
 const digest=keyQuorumPolicyDigest(policy());
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,key])=>({reviewerId,signature:sign(null,
  repairConflictReviewPayload(body,digest,reviewerId,role),key.privateKey).toString('base64')}));
 return {entry:{...body,reviews,hash:repairConflictEntryHash(body,reviews)},
  evidence:{left,right,forkFloor:genesis}};
}

const custodianA=generateKeyPairSync('ed25519');
const custodianB=generateKeyPairSync('ed25519');
const custodianC=generateKeyPairSync('ed25519');
const custodianIds=['custodian-a','custodian-b'];
function assertion(body,custodianId,key){
 return {custodianId,signature:sign(null,auditCheckpointPayload(body,custodianId),
  key.privateKey).toString('base64')};
}
function fixture(){
 const rows=[record()];
 const p=policy(),policyPin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const body={schema:'NEO-041-AUDIT-CHECKPOINT-v1',namespace,
  checkpointId:'checkpoint-041',position:{count:1,head:rows[0].entry.hash},
  anchoredFloor:auditGenesis,policyDigest:policyPin.digest};
 const seal={body,attestations:[assertion(body,custodianIds[0],custodianA),
  assertion(body,custodianIds[1],custodianB)]};
 const trusts=[[custodianIds[0],custodianA],[custodianIds[1],custodianB]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {rows,p,policyPin,seal,trusts};
}
const check=(f,floor=auditGenesis,ids=custodianIds)=>
 verifyAuditCheckpoint(f.rows.map(x=>x.entry),f.rows.map(x=>x.evidence),
 f.p,f.policyPin,floor,f.seal,f.trusts,ids);

function item(f=fixture()){
 return {entries:f.rows.map(x=>x.entry),evidence:f.rows.map(x=>x.evidence),
 policy:f.p,policyPin:f.policyPin,seal:f.seal,trusts:f.trusts,
 expectedCustodianIds:[...custodianIds]};
}
function next(previous,suffix='-next',checkpointId='checkpoint-042'){
 const a=previous.entries.at(-1),p=policy();
 const extra=record('-later'+suffix,'-rival'+suffix,
   'audit-case-'+suffix.replace(/[^A-Za-z0-9]/g,''),2,a.hash);
 const entries=[...previous.entries,extra.entry];
 const evidence=[...previous.evidence,extra.evidence];
 const floor={count:previous.entries.length,head:a.hash};
 const body={schema:'NEO-041-AUDIT-CHECKPOINT-v1',namespace,
  checkpointId,position:{count:entries.length,head:extra.entry.hash},
  anchoredFloor:floor,policyDigest:keyQuorumPolicyDigest(p)};
 const seal={body,attestations:[assertion(body,'custodian-a',custodianA),
  assertion(body,'custodian-b',custodianB)]};
 const trusts=[['custodian-a',custodianA],['custodian-b',custodianB]]
  .map(([custodianId,key])=>({namespace,custodianId,
   publicKeyPem:pem(key),status:'ACTIVE',expectedCheckpointId:checkpointId}));
 return {entries,evidence,policy:p,policyPin:{version:p.version,digest:keyQuorumPolicyDigest(p)},
  seal,trusts,expectedCustodianIds:[...custodianIds]};
}
const chain=()=>{const a=item();return [a,next(a)];};

const forged=generateKeyPairSync('ed25519');
function rotationFixture(){
 const h=chain(),oldKey=custodianA,newKey=custodianC;
 const first=auditHistoryEntryHash(1,historyGenesis.head,h[0].seal);
 h[1].trusts[0].publicKeyPem=pem(newKey);
 h[1].seal.attestations[0]=assertion(h[1].seal.body,'custodian-a',newKey);
 const p=h[1].policy;
 const rb={schema:'NEO-043-CUSTODIAN-ROTATION-v1',namespace,
  rotationId:'rotation-043',custodianId:'custodian-a',
  oldKeyPem:pem(oldKey),newKeyPem:pem(newKey),
  atSequence:2,previousHistoryHead:first,
  checkpointId:h[1].seal.body.checkpointId,
  policyDigest:keyQuorumPolicyDigest(p)};
 const oldSignature=sign(null,custodianRotationPayload(rb,'custodian-a','OLD_CUSTODIAN'),
  oldKey.privateKey).toString('base64');
 const newSignature=sign(null,custodianRotationPayload(rb,'custodian-a','NEW_CUSTODIAN'),
  newKey.privateKey).toString('base64');
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
 .map(([reviewerId,role,key])=>({reviewerId,
  signature:sign(null,custodianRotationPayload(rb,reviewerId,role),
   key.privateKey).toString('base64')}));
 const proof={body:rb,oldSignature,newSignature,reviews};
 return {history:h,rotations:[{atSequence:2,proof}]};
}
const checkRotation=f=>verifyAuditCheckpointSuccession(f.history,
 historyGenesis,f.rotations);

function setup(){
 const f=rotationFixture(),lifecycle=verifyCustodianKeyLifecycle(
  f.history,f.rotations,historyGenesis);
 assert.equal(lifecycle.ok,true);
 const retired=lifecycle.candidate.transitions.find(t=>t.action==='RETIRED_ROTATED');
 assert.ok(retired);
 const p=policy(),policyPin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const body={schema:'NEO-045-CUSTODIAN-REVOCATION-v1',namespace,
  sequence:1,previousHash:revGenesis.head,revocationId:'revoke-045',
  custodianId:retired.custodianId,keyFingerprint:retired.fingerprint,
  retiredAtSequence:retired.sequence,
  lifecycleDigest:lifecycle.candidate.lifecycleDigest,
  historyPosition:lifecycle.candidate.position,
  policyDigest:policyPin.digest,action:'REVOKE_RETIRED_HOLD'};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
  custodianRevocationPayload(body,reviewerId,role),k.privateKey).toString('base64')}));
 const entry={body,reviews,hash:custodianRevocationEntryHash(body,reviews)};
 return {...f,p,policyPin,entries:[entry],lifecycle};
}
const checkRevocation=(f,floor=revGenesis,overridePin=null)=>verifyCustodianRevocationJournal(
 f.history,f.rotations,historyGenesis,overridePin,f.entries,f.p,f.policyPin,floor);

const successor=generateKeyPairSync('ed25519');
const successor2=generateKeyPairSync('ed25519');
function incident(){
 const f=rotationFixture();
 const verified=verifyCustodianKeyLifecycle(f.history,f.rotations,historyGenesis);
 assert.equal(verified.ok,true);
 const snapshot=verified.candidate,p=policy(),policyPin={
  version:p.version,digest:keyQuorumPolicyDigest(p)};
 const selected=snapshot.active.find(x=>x.custodianId==='custodian-a');
 const body={schema:'NEO-046-EMERGENCY-QUARANTINE-v1',namespace,
  sequence:1,previousHash:emergencyGenesis.head,incidentId:'incident-046',
  custodianId:'custodian-a',activeKeyFingerprint:selected.fingerprint,
  successorCustodianId:'custodian-successor',
  successorPublicKeyPem:pem(successor),
  lifecycleDigest:snapshot.lifecycleDigest,
  historyPosition:snapshot.position,policyDigest:policyPin.digest,
  action:'QUARANTINE_ACTIVE_KEY_HOLD'};
 const signReview=(r,role,k,b=body)=>({
  reviewerId:r,signature:sign(null,emergencyQuarantinePayload(b,r,role),
   k.privateKey).toString('base64')});
 const reviews=[signReview('review-owner','OWNER',owner),
  signReview('review-security','SECURITY',security)];
 const successorSignature=sign(null,emergencyQuarantinePayload(
  body,'custodian-successor','SUCCESSOR'),successor.privateKey).toString('base64');
 const entry={body,reviews,successorSignature,
  hash:emergencyQuarantineEntryHash(body,reviews,successorSignature)};
 return {...f,snapshot,p,policyPin,entries:[entry]};
}
const checkEmergency=(f,floor=emergencyGenesis,lifecyclePin=null)=>
 verifyEmergencyQuarantineJournal(f.history,f.rotations,historyGenesis,
 lifecyclePin,f.entries,f.p,f.policyPin,floor);

function handoffFixture(){
 const f=incident(),q=f.entries[0],bq=q.body;
 const body={schema:'NEO-047-RESPONSIBILITY-HANDOFF-v1',namespace,
  sequence:1,previousHash:handoffGenesis.head,handoffId:'handoff-047',
  incidentId:bq.incidentId,quarantineEntryHash:q.hash,
  quarantinePosition:{count:1,head:q.hash},
  originalCustodianId:bq.custodianId,
  originalKeyFingerprint:bq.activeKeyFingerprint,
  successorCustodianId:bq.successorCustodianId,
  successorKeyFingerprint:sha(Buffer.from(
   successor.publicKey.export({type:'spki',format:'der'}))),
  lifecycleDigest:bq.lifecycleDigest,policyDigest:bq.policyDigest,
  action:'REVIEWED_RESPONSIBILITY_HANDOFF_HOLD'};
 const reviewers=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
   responsibilityHandoffPayload(body,reviewerId,role),
   k.privateKey).toString('base64')}));
 const successorAcceptance=sign(null,responsibilityHandoffPayload(
  body,'custodian-successor','SUCCESSOR'),successor.privateKey).toString('base64');
 const entry={body,reviews:reviewers,successorAcceptance,
  hash:responsibilityHandoffEntryHash(body,reviewers,successorAcceptance)};
 return {...f,handoffs:[entry]};
}
const verifyHandoff=(f,emergencyFloor=emergencyGenesis,handoffFloor=handoffGenesis,
 lifecyclePin=null)=>verifyEmergencyResponsibilityHandoffs(
 f.history,f.rotations,historyGenesis,lifecyclePin,f.entries,f.p,f.policyPin,
 emergencyFloor,f.handoffs,handoffFloor);

const witnessA=generateKeyPairSync('ed25519'),witnessB=generateKeyPairSync('ed25519');
function checkpointFixture(){
 const f=handoffFixture();
 const evidence=verifyHandoff(f);
 assert.equal(evidence.ok,true);
 const source={history:f.history,rotations:f.rotations,historyFloor:historyGenesis,
  lifecyclePin:null,quarantines:f.entries,policy:f.p,policyPin:f.policyPin,
  trustedQuarantineFloor:emergencyGenesis,handoffs:f.handoffs,
  trustedHandoffFloor:handoffGenesis};
 const body={schema:'NEO-048-HANDOFF-CHECKPOINT-v1',namespace,
  checkpointId:'checkpoint-048',sequence:1,previousHash:cpGenesis.head,
  handoffPosition:evidence.candidate.position,
  quarantinePosition:evidence.candidate.quarantinePosition,
  policyDigest:keyQuorumPolicyDigest(f.p)};
 const witnesses=[['witness-a',witnessA],['witness-b',witnessB]]
  .map(([witnessId,k])=>({witnessId,signature:sign(null,
   handoffCheckpointPayload(body,witnessId),k.privateKey).toString('base64')}));
 const seal={body,witnesses,hash:handoffCheckpointHash(body,witnesses)};
 const witnessTrust=[['witness-a',witnessA],['witness-b',witnessB]]
  .map(([witnessId,k])=>({namespace,witnessId,publicKeyPem:pem(k),
    status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,witnessTrust,expectedWitnessIds:['witness-a','witness-b']};
}
function successorCheckpoint(first,id='checkpoint-049'){
 const body={...first.seal.body,checkpointId:id,sequence:2,
  previousHash:first.seal.hash};
 const witnesses=[['witness-a',witnessA],['witness-b',witnessB]]
 .map(([witnessId,k])=>({witnessId,signature:sign(null,
  handoffCheckpointPayload(body,witnessId),k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,witnesses,hash:handoffCheckpointHash(body,witnesses)},
  witnessTrust:first.witnessTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedWitnessIds:[...first.expectedWitnessIds]};
}
const verifyCheckpoints=(rows,pin=cpGenesis)=>verifyHandoffCheckpointHistory(rows,pin);

function conflictFixture(suffix=''){
 const canonical=checkpointFixture();
 const body=canonical.seal.body;
 const rightBody={...body,handoffPosition:{count:body.handoffPosition.count,
   head:'f'.repeat(64)}};
 const source={left:{body,witness:canonical.seal.witnesses[0]},
  right:{body:rightBody,witness:{witnessId:'witness-a',
   signature:sign(null,handoffCheckpointPayload(rightBody,'witness-a'),
    witnessA.privateKey).toString('base64')}},
  trust:canonical.witnessTrust[0],trustedPredecessor:cpGenesis,
  canonicalHistory:[canonical],canonicalFloor:cpGenesis};
 const verdict=inspectHandoffWitnessConflict(source.left,source.right,
  source.trust,source.trustedPredecessor);
 assert.equal(verdict.phase,'HANDOFF_WITNESS_CONFLICT_HOLD');
 const p=policy(),pin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const b={schema:'NEO-049-HANDOFF-CONFLICT-ESCALATION-v1',
  namespace,sequence:1,previousHash:conflictGenesis.head,
  caseId:'case-049'+suffix,checkpointId:body.checkpointId,
  checkpointSequence:1,witnessId:'witness-a',
  conflictDigest:verdict.candidate.evidenceDigest,
  canonicalCheckpointHead:canonical.seal.hash,
  policyDigest:pin.digest,action:'ESCALATE_SIGNED_CONFLICT_HOLD'};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
   handoffConflictReviewPayload(b,reviewerId,role),
   k.privateKey).toString('base64')}));
 const entry={body:b,reviews,hash:handoffConflictEntryHash(b,reviews)};
 return {entries:[entry],evidence:[source],p,pin};
}
const checkConflict=(f,floor=conflictGenesis)=>verifyHandoffConflictJournal(
 f.entries,f.evidence,f.p,f.pin,floor);

const auditA=generateKeyPairSync('ed25519'),auditB=generateKeyPairSync('ed25519');
function checkpoint050(){
 const f=conflictFixture();
 const result=checkConflict(f);
 assert.equal(result.ok,true);
 const source={entries:f.entries,evidence:f.evidence,policy:f.p,
  policyPin:f.pin,trustedConflictFloor:conflictGenesis};
 const body={schema:'NEO-050-ESCALATION-CHECKPOINT-v1',
  namespace,checkpointId:'checkpoint-050',sequence:1,
  previousHash:escGenesis.head,escalationPosition:result.candidate.position,
  policyDigest:f.pin.digest};
 const witnesses=[['audit-a',auditA],['audit-b',auditB]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
  escalationCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const custodianTrust=[['audit-a',auditA],['audit-b',auditB]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 const seal={body,witnesses,hash:escalationCheckpointHash(body,witnesses)};
 return {source,seal,custodianTrust,expectedCustodianIds:['audit-a','audit-b']};
}
function next050(a,id='checkpoint-051'){
 const body={...a.seal.body,checkpointId:id,sequence:2,previousHash:a.seal.hash};
 const witnesses=[['audit-a',auditA],['audit-b',auditB]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
    escalationCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:a.source,
  seal:{body,witnesses,hash:escalationCheckpointHash(body,witnesses)},
  custodianTrust:a.custodianTrust.map(x=>({...x,expectedCheckpointId:id})),
  expectedCustodianIds:[...a.expectedCustodianIds]};
}
const check050=(rows,floor=escGenesis)=>verifyEscalationCheckpointHistory(rows,floor);

const archiveA=generateKeyPairSync('ed25519'),archiveB=generateKeyPairSync('ed25519');
function package051(two=false){
 const first=checkpoint050();
 const records=two?[first,next050(first)]:[first];
 const bundle={schema:'NEO-051-ESCALATION-EVIDENCE-BUNDLE-v1',
 namespace,transferId:'transfer-051',trustedCheckpointFloor:escGenesis,
 records,manifest:escalationEvidenceManifest(records)};
 const receipts=[['archive-a',archiveA],['archive-b',archiveB]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   escalationEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 const trusts=[['archive-a',archiveA],['archive-b',archiveB]]
  .map(([recipientId,k])=>({namespace,recipientId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedTransferId:bundle.transferId}));
 return {bundle,receipts,trusts,ids:['archive-a','archive-b']};
}
const check051=(f,pin=null)=>verifyEscalationEvidenceTransfer(
 f.bundle,f.receipts,f.trusts,f.ids,pin);

function transfer052(first,transferId='transfer-052',addCheckpoint=false){
 const records=addCheckpoint?
  [...first.bundle.records,next050(first.bundle.records.at(-1))]:
  [...first.bundle.records];
 const bundle={...first.bundle,transferId,records,
  manifest:escalationEvidenceManifest(records)};
 const receipts=[['archive-a',archiveA],['archive-b',archiveB]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   escalationEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 const trusts=first.trusts.map(t=>({...t,expectedTransferId:transferId}));
 return {bundle,receipts,trusts,expectedRecipientIds:[...first.ids],
  pinnedTransferDigest:null};
}
function entry052(transfer,sequence=1,previousHash=receiptGenesis.head){
 const r=verifyEscalationEvidenceTransfer(transfer.bundle,transfer.receipts,
  transfer.trusts,transfer.expectedRecipientIds,transfer.pinnedTransferDigest);
 assert.equal(r.ok,true);
 const body={schema:'NEO-052-RECEIPT-SUCCESSION-v1',
  sequence,previousHash,transferId:r.candidate.transferId,
  transferDigest:r.candidate.transferDigest,
  checkpointPosition:r.candidate.checkpointPosition};
 return {body,transfer,hash:escalationReceiptSuccessionEntryHash(body,transfer)};
}
function receiptHistory052(){
 const a=package051(),first=entry052(transfer052(a,'transfer-first'));
 const second=entry052(transfer052(a,'transfer-second'),2,first.hash);
 return [first,second];
}
const check052=(entries,floor=receiptGenesis)=>
 verifyEscalationReceiptSuccession(entries,floor);

const guardianA053=generateKeyPairSync('ed25519');
const guardianB053=generateKeyPairSync('ed25519');
function checkpoint053(){
 const receipts=receiptHistory052();
 const verified=verifyEscalationReceiptSuccession(receipts,receiptGenesis);
 assert.equal(verified.ok,true);
 const source={entries:receipts,trustedReceiptFloor:receiptGenesis};
 const body={schema:'NEO-053-RECEIPT-CHECKPOINT-v1',
  namespace,checkpointId:'receipt-checkpoint-053',sequence:1,
  previousHash:checkpointGenesis053.head,receiptPosition:verified.candidate.position};
 const attestations=[['guardian-a',guardianA053],['guardian-b',guardianB053]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:receiptCheckpointHash(body,attestations)};
 const custodianTrust=[['guardian-a',guardianA053],['guardian-b',guardianB053]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,expectedCustodianIds:['guardian-a','guardian-b']};
}
function next053(a,id='receipt-checkpoint-054'){
 const body={...a.seal.body,checkpointId:id,sequence:2,previousHash:a.seal.hash};
 const attestations=[['guardian-a',guardianA053],['guardian-b',guardianB053]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:a.source,seal:{body,attestations,
  hash:receiptCheckpointHash(body,attestations)},
  custodianTrust:a.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...a.expectedCustodianIds]};
}
const check053=(history,floor=checkpointGenesis053)=>
 verifyReceiptCheckpointHistory(history,floor);

function incident054(){
 const canonical=checkpoint053(),original=canonical.seal.body;
 const alternative={...original,receiptPosition:{count:2,head:'f'.repeat(64)}};
 const source={canonicalHistory:[canonical],canonicalFloor:checkpointGenesis053,
  trustedPredecessor:checkpointGenesis053,
  left:{body:original,attestation:canonical.seal.attestations[0]},
  right:{body:alternative,attestation:{custodianId:'guardian-a',
   signature:sign(null,receiptCheckpointPayload(alternative,'guardian-a'),
    guardianA053.privateKey).toString('base64')}},
  trust:canonical.custodianTrust[0]};
 const verdict=inspectReceiptCheckpointEquivocation(source.left,source.right,
   source.trust,source.trustedPredecessor);
 assert.equal(verdict.phase,'RECEIPT_CHECKPOINT_EQUIVOCATION_HOLD');
 const p=policy(),policyPin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const body={schema:'NEO-054-RECEIPT-INCIDENT-v1',namespace,sequence:1,
  previousHash:incidentGenesis054.head,incidentId:'incident-054',
  checkpointId:original.checkpointId,checkpointSequence:1,
  canonicalCheckpointHash:canonical.seal.hash,custodianId:'guardian-a',
  equivocationDigest:verdict.candidate.evidenceDigest,
  policyDigest:policyPin.digest,action:'ESCALATE_RECEIPT_EQUIVOCATION_HOLD'};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
   receiptIncidentReviewPayload(body,reviewerId,role),
   k.privateKey).toString('base64')}));
 const entry={body,reviews,hash:receiptIncidentEntryHash(body,reviews)};
 return {entries:[entry],evidence:[source],p,policyPin};
}
const check054=(f,floor=incidentGenesis054)=>verifyReceiptIncidentJournal(
 f.entries,f.evidence,f.p,f.policyPin,floor);

const audit055a=generateKeyPairSync('ed25519');
const audit055b=generateKeyPairSync('ed25519');
function checkpoint055(){
 const f=incident054(),verified=check054(f);
 assert.equal(verified.ok,true);
 const source={entries:f.entries,evidence:f.evidence,policy:f.p,
  policyPin:f.policyPin,trustedIncidentFloor:incidentGenesis054};
 const body={schema:'NEO-055-INCIDENT-CHECKPOINT-v1',
  namespace,checkpointId:'incident-checkpoint-055',sequence:1,
  previousHash:cpGenesis055.head,incidentPosition:verified.candidate.position};
 const attestations=[['incident-a',audit055a],['incident-b',audit055b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   incidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:incidentCheckpointHash(body,attestations)};
 const custodianTrust=[['incident-a',audit055a],['incident-b',audit055b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,expectedCustodianIds:['incident-a','incident-b']};
}
function next055(first,id='incident-checkpoint-056'){
 const body={...first.seal.body,checkpointId:id,
  sequence:2,previousHash:first.seal.hash};
 const attestations=[['incident-a',audit055a],['incident-b',audit055b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   incidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:incidentCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check055=(records,pin=cpGenesis055)=>verifyIncidentCheckpointHistory(records,pin);

const vault056a=generateKeyPairSync('ed25519'),vault056b=generateKeyPairSync('ed25519');
function transfer056(two=false){
 const first=checkpoint055();
 const records=two?[first,next055(first)]:[first];
 const bundle={schema:'NEO-056-INCIDENT-EVIDENCE-TRANSFER-v1',
  namespace,transferId:'incident-transfer-056',
  trustedCheckpointFloor:cpGenesis055,records,
  manifest:incidentEvidenceManifest(records)};
 const receipts=[['vault-a',vault056a],['vault-b',vault056b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   incidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 const trusts=[['vault-a',vault056a],['vault-b',vault056b]]
  .map(([recipientId,k])=>({namespace,recipientId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedTransferId:bundle.transferId}));
 return {bundle,receipts,trusts,expectedRecipientIds:['vault-a','vault-b']};
}
const check056=(f,pin=null)=>verifyIncidentEvidenceTransfer(
 f.bundle,f.receipts,f.trusts,f.expectedRecipientIds,pin);

function scopedTransfer057(base,transferId='transfer-057',extend=false){
 const records=extend?[...base.bundle.records,
  next055(base.bundle.records.at(-1))]:[...base.bundle.records];
 const bundle={...base.bundle,transferId,records,
  manifest:incidentEvidenceManifest(records)};
 const receipts=[['vault-a',vault056a],['vault-b',vault056b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   incidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 return {bundle,receipts,
  trusts:base.trusts.map(t=>({...t,expectedTransferId:transferId})),
  expectedRecipientIds:[...base.expectedRecipientIds],
  trustedTransferDigest:null};
}
function entry057(t,sequence=1,previousHash=register057Genesis.head){
 const v=verifyIncidentEvidenceTransfer(t.bundle,t.receipts,t.trusts,
  t.expectedRecipientIds,t.trustedTransferDigest);
 assert.equal(v.ok,true);
 const body={schema:'NEO-057-INCIDENT-TRANSFER-RECEIPT-v1',
  sequence,previousHash,transferId:v.candidate.transferId,
  transferDigest:v.candidate.transferDigest,
  checkpointPosition:v.candidate.checkpointPosition};
 return {body,transfer:t,hash:incidentTransferReceiptEntryHash(body,t)};
}
function history057(){
 const f=transfer056(),first=entry057(scopedTransfer057(f,'transfer-057a'));
 return [first,entry057(scopedTransfer057(f,'transfer-057b'),2,first.hash)];
}
const check057=(history,floor=register057Genesis)=>
 verifyIncidentTransferReceiptHistory(history,floor);

const witness058a=generateKeyPairSync('ed25519'),witness058b=generateKeyPairSync('ed25519');
function checkpoint058(){
 const entries=history057(),v=check057(entries);
 assert.equal(v.ok,true);
 const source={entries,trustedReceiptFloor:register057Genesis};
 const body={schema:'NEO-058-INCIDENT-RECEIPT-CHECKPOINT-v1',
  namespace,checkpointId:'receipt-058',sequence:1,
  previousHash:register058Genesis.head,receiptPosition:v.candidate.position};
 const attestations=[['witness-058-a',witness058a],['witness-058-b',witness058b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   incidentReceiptCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:incidentReceiptCheckpointHash(body,attestations)};
 const custodianTrust=[['witness-058-a',witness058a],['witness-058-b',witness058b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,
  expectedCustodianIds:['witness-058-a','witness-058-b']};
}
function next058(first,id='receipt-059'){
 const body={...first.seal.body,checkpointId:id,
  sequence:2,previousHash:first.seal.hash};
 const attestations=[['witness-058-a',witness058a],['witness-058-b',witness058b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   incidentReceiptCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:incidentReceiptCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check058=(rows,floor=register058Genesis)=>
 verifyIncidentReceiptCheckpointHistory(rows,floor);

function incident059(){
 const original=checkpoint058(),canonical=original.seal.body;
 const other={...canonical,receiptPosition:{count:2,head:'f'.repeat(64)}};
 const source={canonicalHistory:[original],canonicalFloor:register058Genesis,
  trustedPredecessor:register058Genesis,
  left:{body:canonical,attestation:original.seal.attestations[0]},
  right:{body:other,attestation:{custodianId:'witness-058-a',
   signature:sign(null,incidentReceiptCheckpointPayload(other,'witness-058-a'),
    witness058a.privateKey).toString('base64')}},
  trust:original.custodianTrust[0]};
 const verdict=inspectIncidentReceiptCheckpointConflict(source.left,source.right,
  source.trust,source.trustedPredecessor);
 assert.equal(verdict.phase,'INCIDENT_RECEIPT_CHECKPOINT_CONFLICT_HOLD');
 const p=policy(),policyPin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const body={schema:'NEO-059-INCIDENT-RECEIPT-EQUIVOCATION-v1',
  namespace,sequence:1,previousHash:register059Genesis.head,
  incidentId:'incident-059',checkpointId:canonical.checkpointId,
  checkpointSequence:1,canonicalCheckpointHash:original.seal.hash,
  custodianId:'witness-058-a',conflictDigest:verdict.candidate.evidenceDigest,
  policyDigest:policyPin.digest,
  action:'ESCALATE_RECEIPT_CHECKPOINT_CONFLICT_HOLD'};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
   incidentReceiptConflictReviewPayload(body,reviewerId,role),
   k.privateKey).toString('base64')}));
 return {entries:[{body,reviews,hash:incidentReceiptConflictEntryHash(body,reviews)}],
  evidence:[source],p,policyPin};
}
const check059=(f,floor=register059Genesis)=>verifyIncidentReceiptConflictJournal(
 f.entries,f.evidence,f.p,f.policyPin,floor);

const audit060a=generateKeyPairSync('ed25519'),audit060b=generateKeyPairSync('ed25519');
function checkpoint060(){
 const f=incident059(),verified=check059(f);assert.equal(verified.ok,true);
 const source={entries:f.entries,evidence:f.evidence,policy:f.p,
  policyPin:f.policyPin,trustedIncidentFloor:register059Genesis};
 const body={schema:'NEO-060-RECEIPT-INCIDENT-CHECKPOINT-v1',
  namespace,checkpointId:'incident-checkpoint-060',sequence:1,
  previousHash:register060Genesis.head,incidentPosition:verified.candidate.position};
 const attestations=[['audit-060-a',audit060a],['audit-060-b',audit060b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptIncidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:receiptIncidentCheckpointHash(body,attestations)};
 const custodianTrust=[['audit-060-a',audit060a],['audit-060-b',audit060b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,expectedCustodianIds:['audit-060-a','audit-060-b']};
}
function next060(first,id='incident-checkpoint-061'){
 const body={...first.seal.body,checkpointId:id,sequence:2,
  previousHash:first.seal.hash};
 const attestations=[['audit-060-a',audit060a],['audit-060-b',audit060b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptIncidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:receiptIncidentCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check060=(rows,floor=register060Genesis)=>
 verifyReceiptIncidentCheckpointHistory(rows,floor);

const archive061a=generateKeyPairSync('ed25519'),archive061b=generateKeyPairSync('ed25519');
function transfer061(two=false){
 const first=checkpoint060(),records=two?[first,next060(first)]:[first];
 const bundle={schema:'NEO-061-INCIDENT-EVIDENCE-TRANSFER-v1',
  namespace,transferId:'receipt-incident-transfer-061',
  trustedCheckpointFloor:register060Genesis,records,
  manifest:receiptIncidentEvidenceManifest(records)};
 const receipts=[['vault-061-a',archive061a],['vault-061-b',archive061b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   receiptIncidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 const trusts=[['vault-061-a',archive061a],['vault-061-b',archive061b]]
  .map(([recipientId,k])=>({namespace,recipientId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedTransferId:bundle.transferId}));
 return {bundle,receipts,trusts,expectedRecipientIds:['vault-061-a','vault-061-b']};
}
const check061=(f,pin=null)=>verifyReceiptIncidentEvidenceTransfer(
 f.bundle,f.receipts,f.trusts,f.expectedRecipientIds,pin);

function scopedTransfer062(base,transferId='receipt-transfer-062',append=false){
 const records=append?[...base.bundle.records,
  next060(base.bundle.records.at(-1))]:[...base.bundle.records];
 const bundle={...base.bundle,transferId,records,
  manifest:receiptIncidentEvidenceManifest(records)};
 const receipts=[['vault-061-a',archive061a],['vault-061-b',archive061b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   receiptIncidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 return {bundle,receipts,
  trusts:base.trusts.map(t=>({...t,expectedTransferId:transferId})),
  expectedRecipientIds:[...base.expectedRecipientIds],
  trustedTransferDigest:null};
}
function entry062(t,sequence=1,previousHash=register062Genesis.head){
 const v=verifyReceiptIncidentEvidenceTransfer(t.bundle,t.receipts,t.trusts,
  t.expectedRecipientIds,t.trustedTransferDigest);
 assert.equal(v.ok,true);
 const body={schema:'NEO-062-INCIDENT-TRANSFER-RECEIPT-v1',
  sequence,previousHash,transferId:v.candidate.transferId,
  transferDigest:v.candidate.transferDigest,
  checkpointPosition:v.candidate.checkpointPosition};
 return {body,transfer:t,hash:receiptIncidentTransferReceiptEntryHash(body,t)};
}
function history062(){
 const first=entry062(scopedTransfer062(transfer061(),'receipt-transfer-a'));
 const second=entry062(scopedTransfer062(transfer061(),'receipt-transfer-b'),
  2,first.hash);
 return [first,second];
}
const check062=(h,floor=register062Genesis)=>
 verifyReceiptIncidentTransferReceiptHistory(h,floor);

const audit063a=generateKeyPairSync('ed25519'),audit063b=generateKeyPairSync('ed25519');
function checkpoint063(){
 const entries=history062(),verified=check062(entries);
 assert.equal(verified.ok,true);
 const source={entries,trustedReceiptFloor:register062Genesis};
 const body={schema:'NEO-063-INCIDENT-RECEIPT-CHECKPOINT-v1',
  namespace,checkpointId:'transfer-checkpoint-063',sequence:1,
  previousHash:register063Genesis.head,receiptPosition:verified.candidate.position};
 const attestations=[['witness-063-a',audit063a],['witness-063-b',audit063b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptIncidentTransferCheckpointPayload(body,custodianId),
   k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:receiptIncidentTransferCheckpointHash(body,attestations)};
 const custodianTrust=[['witness-063-a',audit063a],['witness-063-b',audit063b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,
  expectedCustodianIds:['witness-063-a','witness-063-b']};
}
function next063(first,id='transfer-checkpoint-064'){
 const body={...first.seal.body,checkpointId:id,
  sequence:2,previousHash:first.seal.hash};
 const attestations=[['witness-063-a',audit063a],['witness-063-b',audit063b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptIncidentTransferCheckpointPayload(body,custodianId),
   k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:receiptIncidentTransferCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check063=(rows,pin=register063Genesis)=>verifyReceiptIncidentTransferCheckpointHistory(rows,pin);

function incident064(){
 const original=checkpoint063(),canonical=original.seal.body;
 const alternative={...canonical,receiptPosition:{count:2,head:'f'.repeat(64)}};
 const source={canonicalHistory:[original],canonicalFloor:register063Genesis,
  trustedPredecessor:register063Genesis,
  left:{body:canonical,attestation:original.seal.attestations[0]},
  right:{body:alternative,attestation:{custodianId:'witness-063-a',
   signature:sign(null,receiptIncidentTransferCheckpointPayload(alternative,'witness-063-a'),
    audit063a.privateKey).toString('base64')}},
  trust:original.custodianTrust[0]};
 const verdict=inspectReceiptIncidentTransferCheckpointConflict(source.left,
  source.right,source.trust,source.trustedPredecessor);
 assert.equal(verdict.phase,'RECEIPT_INCIDENT_TRANSFER_CHECKPOINT_CONFLICT_HOLD');
 const p=policy(),policyPin={version:p.version,digest:keyQuorumPolicyDigest(p)};
 const body={schema:'NEO-064-INCIDENT-RECEIPT-EQUIVOCATION-v1',
  namespace,sequence:1,previousHash:register064Genesis.head,
  incidentId:'receipt-incident-064',checkpointId:canonical.checkpointId,
  checkpointSequence:1,canonicalCheckpointHash:original.seal.hash,
  custodianId:'witness-063-a',conflictDigest:verdict.candidate.evidenceDigest,
  policyDigest:policyPin.digest,action:'ESCALATE_RECEIPT_CHECKPOINT_CONFLICT_HOLD'};
 const reviews=[['review-owner','OWNER',owner],['review-security','SECURITY',security]]
  .map(([reviewerId,role,k])=>({reviewerId,signature:sign(null,
   receiptTransferConflictReviewPayload(body,reviewerId,role),
   k.privateKey).toString('base64')}));
 return {entries:[{body,reviews,hash:receiptTransferConflictEntryHash(body,reviews)}],
  evidence:[source],p,policyPin};
}
const check064=(f,floor=register064Genesis)=>verifyReceiptTransferConflictJournal(
 f.entries,f.evidence,f.p,f.policyPin,floor);
const audit065a=generateKeyPairSync('ed25519'),audit065b=generateKeyPairSync('ed25519');
function checkpoint065(){
 const f=incident064(),verified=check064(f);assert.equal(verified.ok,true);
 const source={entries:f.entries,evidence:f.evidence,policy:f.p,
  policyPin:f.policyPin,trustedIncidentFloor:register064Genesis};
 const body={schema:'NEO-065-RECEIPT-INCIDENT-CHECKPOINT-v1',
  namespace,checkpointId:'incident-checkpoint-065',sequence:1,
  previousHash:register065Genesis.head,incidentPosition:verified.candidate.position};
 const attestations=[['audit-065-a',audit065a],['audit-065-b',audit065b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptTransferIncidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:receiptTransferIncidentCheckpointHash(body,attestations)};
 const custodianTrust=[['audit-065-a',audit065a],['audit-065-b',audit065b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,expectedCustodianIds:['audit-065-a','audit-065-b']};
}
function next065(first,id='incident-checkpoint-066'){
 const body={...first.seal.body,checkpointId:id,sequence:2,
  previousHash:first.seal.hash};
 const attestations=[['audit-065-a',audit065a],['audit-065-b',audit065b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptTransferIncidentCheckpointPayload(body,custodianId),k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:receiptTransferIncidentCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check065=(rows,floor=register065Genesis)=>
 verifyReceiptTransferIncidentCheckpointHistory(rows,floor);
const archive066a=generateKeyPairSync('ed25519'),archive066b=generateKeyPairSync('ed25519');
function transfer066(two=false){
 const first=checkpoint065(),records=two?[first,next065(first)]:[first];
 const bundle={schema:'NEO-066-INCIDENT-EVIDENCE-TRANSFER-v1',
  namespace,transferId:'receipt-transfer-incident-066',
  trustedCheckpointFloor:register065Genesis,records,
  manifest:receiptTransferIncidentEvidenceManifest(records)};
 const receipts=[['vault-066-a',archive066a],['vault-066-b',archive066b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   receiptTransferIncidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 const trusts=[['vault-066-a',archive066a],['vault-066-b',archive066b]]
  .map(([recipientId,k])=>({namespace,recipientId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedTransferId:bundle.transferId}));
 return {bundle,receipts,trusts,expectedRecipientIds:['vault-066-a','vault-066-b']};
}
const check066=(f,pin=null)=>verifyReceiptTransferIncidentEvidenceTransfer(
 f.bundle,f.receipts,f.trusts,f.expectedRecipientIds,pin);
function scopedTransfer067(base,transferId='receipt-transfer-067',append=false){
 const records=append?[...base.bundle.records,
  next065(base.bundle.records.at(-1))]:[...base.bundle.records];
 const bundle={...base.bundle,transferId,records,
  manifest:receiptTransferIncidentEvidenceManifest(records)};
 const receipts=[['vault-066-a',archive066a],['vault-066-b',archive066b]]
  .map(([recipientId,k])=>({recipientId,signature:sign(null,
   receiptTransferIncidentEvidenceReceiptPayload(bundle,recipientId),
   k.privateKey).toString('base64')}));
 return {bundle,receipts,
  trusts:base.trusts.map(t=>({...t,expectedTransferId:transferId})),
  expectedRecipientIds:[...base.expectedRecipientIds],
  trustedTransferDigest:null};
}
function entry067(t,sequence=1,previousHash=register067Genesis.head){
 const v=verifyReceiptTransferIncidentEvidenceTransfer(t.bundle,t.receipts,t.trusts,
  t.expectedRecipientIds,t.trustedTransferDigest);
 assert.equal(v.ok,true);
 const body={schema:'NEO-067-INCIDENT-TRANSFER-RECEIPT-v1',
  sequence,previousHash,transferId:v.candidate.transferId,
  transferDigest:v.candidate.transferDigest,
  checkpointPosition:v.candidate.checkpointPosition};
 return {body,transfer:t,hash:receiptTransferIncidentReceiptEntryHash(body,t)};
}
function history067(){
 const first=entry067(scopedTransfer067(transfer066(),'receipt-transfer-a'));
 const second=entry067(scopedTransfer067(transfer066(),'receipt-transfer-b'),
  2,first.hash);
 return [first,second];
}
const check067=(h,floor=register067Genesis)=>
 verifyReceiptTransferIncidentReceiptHistory(h,floor);
const audit068a=generateKeyPairSync('ed25519'),audit068b=generateKeyPairSync('ed25519');
function checkpoint068(){
 const entries=history067(),verified=check067(entries);
 assert.equal(verified.ok,true);
 const source={entries,trustedReceiptFloor:register067Genesis};
 const body={schema:'NEO-068-INCIDENT-RECEIPT-CHECKPOINT-v1',
  namespace,checkpointId:'transfer-checkpoint-068',sequence:1,
  previousHash:register068Genesis.head,receiptPosition:verified.candidate.position};
 const attestations=[['witness-068-a',audit068a],['witness-068-b',audit068b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptTransferIncidentReceiptCheckpointPayload(body,custodianId),
   k.privateKey).toString('base64')}));
 const seal={body,attestations,hash:receiptTransferIncidentReceiptCheckpointHash(body,attestations)};
 const custodianTrust=[['witness-068-a',audit068a],['witness-068-b',audit068b]]
  .map(([custodianId,k])=>({namespace,custodianId,publicKeyPem:pem(k),
   status:'ACTIVE',expectedCheckpointId:body.checkpointId}));
 return {source,seal,custodianTrust,
  expectedCustodianIds:['witness-068-a','witness-068-b']};
}
function next068(first,id='transfer-checkpoint-069'){
 const body={...first.seal.body,checkpointId:id,
  sequence:2,previousHash:first.seal.hash};
 const attestations=[['witness-068-a',audit068a],['witness-068-b',audit068b]]
  .map(([custodianId,k])=>({custodianId,signature:sign(null,
   receiptTransferIncidentReceiptCheckpointPayload(body,custodianId),
   k.privateKey).toString('base64')}));
 return {source:first.source,seal:{body,attestations,
  hash:receiptTransferIncidentReceiptCheckpointHash(body,attestations)},
  custodianTrust:first.custodianTrust.map(t=>({...t,expectedCheckpointId:id})),
  expectedCustodianIds:[...first.expectedCustodianIds]};
}
const check068=(rows,pin=register068Genesis)=>verifyReceiptTransferIncidentReceiptCheckpointHistory(rows,pin);
test('independently signed NEO-068 checkpoint verifies entire receipt chain, HOLD',()=>{
 const r=check068([checkpoint068()]);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'RECEIPT_TRANSFER_INCIDENT_RECEIPT_CHECKPOINT_HISTORY_VERIFIED_HOLD');
});
test('two sequential signed checkpoints bind original receipts',()=>{
 const a=checkpoint068(),b=next068(a);
 assert.equal(check068([a,b]).candidate.position.count,2);
});
test('signature array ordering never changes checkpoint hash',()=>{
 const a=checkpoint068(),original=a.seal.hash;a.seal.attestations.reverse();
 assert.equal(receiptTransferIncidentReceiptCheckpointHash(a.seal.body,a.seal.attestations),original);
 assert.equal(check068([a]).ok,true);
});
test('externally pinned exact checkpoint root is accepted',()=>{
 const a=checkpoint068();
 assert.equal(check068([a],{count:1,head:a.seal.hash}).ok,true);
});
test('external floor detects deletion of signed checkpoint',()=>{
 const a=checkpoint068();
 assert.equal(check068([],{count:1,head:a.seal.hash}).reason,
 'INCIDENT_RECEIPT_CHECKPOINT_ROLLBACK');
});
test('external floor detects competing checkpoint history',()=>{
 const a=checkpoint068();
 assert.equal(check068([a],{count:1,head:'f'.repeat(64)}).reason,
 'TRUSTED_INCIDENT_RECEIPT_CHECKPOINT_FORK');
});
test('replay of old checkpoint ID rejected',()=>{
 const a=checkpoint068(),b=next068(a,a.seal.body.checkpointId);
 assert.equal(check068([a,b]).reason,'REPLAYED_INCIDENT_RECEIPT_CHECKPOINT_ID');
});
test('tampered predecessor hash refused',()=>{
 const a=checkpoint068(),b=next068(a);
 b.seal.body.previousHash='f'.repeat(64);
 assert.equal(check068([a,b]).reason,'BROKEN_INCIDENT_RECEIPT_CHECKPOINT_CHAIN');
});
test('missing witness signature refused',()=>{
 const a=checkpoint068();a.seal.attestations.pop();
 assert.equal(check068([a]).reason,'INVALID_INCIDENT_RECEIPT_CUSTODIAN_ROSTER');
});
test('duplicate witness cannot satisfy second approval',()=>{
 const a=checkpoint068();a.seal.attestations[1]={...a.seal.attestations[0]};
 assert.equal(check068([a]).reason,'INVALID_OR_DUPLICATE_RECEIPT_ATTESTATION');
});
test('same key used by two witness IDs refused',()=>{
 const a=checkpoint068();a.custodianTrust[1].publicKeyPem=pem(audit068a);
 assert.equal(check068([a]).reason,'NONINDEPENDENT_INCIDENT_RECEIPT_CUSTODIAN');
});
test('original archive recipient key cannot be audit witness',()=>{
 const a=checkpoint068();a.custodianTrust[0].publicKeyPem=pem(archive066a);
 assert.equal(check068([a]).reason,'NONINDEPENDENT_INCIDENT_RECEIPT_CUSTODIAN');
});
test('NEO-060 incident checkpoint key cannot be audit witness',()=>{
 const a=checkpoint068();a.custodianTrust[0].publicKeyPem=pem(audit065a);
 assert.equal(check068([a]).reason,'NONINDEPENDENT_INCIDENT_RECEIPT_CUSTODIAN');
});
test('revoked checkpoint witness key rejected',()=>{
 const a=checkpoint068();a.custodianTrust[0].status='REVOKED';
 assert.equal(check068([a]).reason,'INVALID_OR_REVOKED_RECEIPT_CUSTODIAN');
});
test('forged Ed25519 witness signature rejected',()=>{
 const a=checkpoint068();a.seal.attestations[0].signature=sign(null,
  receiptTransferIncidentReceiptCheckpointPayload(a.seal.body,'witness-068-a'),
  forged.privateKey).toString('base64');
 assert.equal(check068([a]).reason,'FORGED_RECEIPT_CHECKPOINT_ATTESTATION');
});
test('historical original archive artifact byte corruption invalidates checkpoint',()=>{
 const a=checkpoint068(),stack=[a.source];
 let changed=false;
 while(stack.length){
  const v=stack.pop();
  if(v===null||typeof v!=='object')continue;
  if(v.artifactId==='file-001'&&typeof v.base64==='string'){
   v.base64='YmFk';changed=true;break;
  }
  for(const item of Object.values(v))stack.push(item);
 }
 assert.equal(changed,true,'Original artifact must be present in source proof');
 assert.match(check068([a]).reason,/^RECEIPT_/);
});
test('original vault receipt forgery invalidates checkpoint',()=>{
 const a=checkpoint068();a.source.entries[0].transfer.receipts[0].signature='a'.repeat(88);
 assert.match(check068([a]).reason,/^RECEIPT_/);
});
test('tampered checkpoint SHA-256 refused',()=>{
 const a=checkpoint068();a.seal.hash='f'.repeat(64);
 assert.equal(check068([a]).reason,'TAMPERED_INCIDENT_RECEIPT_CHECKPOINT_HASH');
});
test('witness identity cannot silently rotate keys',()=>{
 const a=checkpoint068(),b=next068(a),other=generateKeyPairSync('ed25519');
 b.custodianTrust[0].publicKeyPem=pem(other);
 b.seal.attestations[0].signature=sign(null,
  receiptTransferIncidentReceiptCheckpointPayload(b.seal.body,'witness-068-a'),
  other.privateKey).toString('base64');
 b.seal.hash=receiptTransferIncidentReceiptCheckpointHash(b.seal.body,b.seal.attestations);
 assert.equal(check068([a,b]).reason,'RECEIPT_CUSTODIAN_KEY_CHANGED');
});
test('two signed contrary receipt positions prove conflict HOLD only',()=>{
 const a=checkpoint068(),other={...a.seal.body,
  receiptPosition:{count:2,head:'f'.repeat(64)}};
 const left={body:a.seal.body,attestation:a.seal.attestations[0]};
 const right={body:other,attestation:{custodianId:'witness-068-a',
  signature:sign(null,receiptTransferIncidentReceiptCheckpointPayload(other,'witness-068-a'),
  audit068a.privateKey).toString('base64')}};
 const r=inspectReceiptTransferIncidentReceiptCheckpointConflict(left,right,
  a.custodianTrust[0],register068Genesis);
 assert.equal(r.phase,'RECEIPT_TRANSFER_INCIDENT_RECEIPT_CHECKPOINT_CONFLICT_HOLD');
 assert.equal(r.authorized,false);
});
test('identical signed checkpoint never establishes conflict',()=>{
 const a=checkpoint068(),statement={body:a.seal.body,attestation:a.seal.attestations[0]};
 assert.equal(inspectReceiptTransferIncidentReceiptCheckpointConflict(statement,statement,
  a.custodianTrust[0],register068Genesis).phase,'NO_PROVEN_CONFLICT');
});
test('forged competing signed checkpoint does not establish conflict',()=>{
 const a=checkpoint068(),other={...a.seal.body,
  receiptPosition:{count:2,head:'f'.repeat(64)}};
 const left={body:a.seal.body,attestation:a.seal.attestations[0]};
 const right={body:other,attestation:{custodianId:'witness-068-a',
  signature:sign(null,receiptTransferIncidentReceiptCheckpointPayload(other,'witness-068-a'),
   forged.privateKey).toString('base64')}};
 assert.equal(inspectReceiptTransferIncidentReceiptCheckpointConflict(left,right,
  a.custodianTrust[0],register068Genesis).reason,'UNVERIFIED_RECEIPT_CHECKPOINT_CLAIM');
});
test('different independently trusted predecessor denies conflict attribution',()=>{
 const a=checkpoint068(),statement={body:a.seal.body,attestation:a.seal.attestations[0]};
 assert.equal(inspectReceiptTransferIncidentReceiptCheckpointConflict(statement,statement,
  a.custodianTrust[0],{count:0,head:'f'.repeat(64)}).reason,
 'UNRELATED_CHECKPOINT_CLAIMS');
});
test('malformed input and invalid checkpoint payload are denied',()=>{
 assert.equal(check068(null).ok,false);
 assert.throws(()=>receiptTransferIncidentReceiptCheckpointPayload({},'witness-068-a'),
 /INVALID_INCIDENT_RECEIPT_CHECKPOINT/);
});

const rosterPin069=rows=>({namespace,digest:receiptCheckpointCustodianRosterDigest(namespace,
 rows[0].custodianTrust.map(t=>({custodianId:t.custodianId,publicKeyPem:t.publicKeyPem})))});
const check069=(rows,pin=rosterPin069(rows),floor=register068Genesis)=>
 verifyReceiptCheckpointCustodianContinuity(rows,floor,pin);
test('NEO-069 independently pinned unchanged custodian roster verifies HOLD',()=>{
 const a=checkpoint068(),b=next068(a),rows=[a,b],pin=rosterPin069(rows);
 const r=check069(rows,pin);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.rosterDigest,pin.digest);
});
test('NEO-069 roster permutation is canonical and accepted',()=>{
 const a=checkpoint068(),b=next068(a),rows=[a,b],pin=rosterPin069(rows);
 b.custodianTrust.reverse();b.expectedCustodianIds.reverse();b.seal.attestations.reverse();
 assert.equal(check069(rows,pin).ok,true);
});
test('NEO-069 appended legitimate signer is not silently allowed',()=>{
 const a=checkpoint068(),b=next068(a),other=generateKeyPairSync('ed25519');
 b.custodianTrust.push({namespace,custodianId:'witness-068-c',
  publicKeyPem:pem(other),status:'ACTIVE',expectedCheckpointId:b.seal.body.checkpointId});
 b.expectedCustodianIds.push('witness-068-c');
 b.seal.attestations.push({custodianId:'witness-068-c',signature:sign(null,
  receiptTransferIncidentReceiptCheckpointPayload(b.seal.body,'witness-068-c'),
  other.privateKey).toString('base64')});
 b.seal.hash=receiptTransferIncidentReceiptCheckpointHash(b.seal.body,b.seal.attestations);
 const r=check069([a,b],rosterPin069([a]));
 assert.equal(r.reason,'NEO_069_ROSTER_DRIFT_HOLD');assert.equal(r.authorized,false);
});
test('NEO-069 removed signer cannot silently reduce quorum',()=>{
 const a=checkpoint068(),b=next068(a),other=generateKeyPairSync('ed25519');
 // Replace a two-person roster with two genuinely signing people, dropping witness B.
 b.custodianTrust[1]={namespace,custodianId:'witness-068-c',publicKeyPem:pem(other),
  status:'ACTIVE',expectedCheckpointId:b.seal.body.checkpointId};
 b.expectedCustodianIds[1]='witness-068-c';
 b.seal.attestations[1]={custodianId:'witness-068-c',signature:sign(null,
  receiptTransferIncidentReceiptCheckpointPayload(b.seal.body,'witness-068-c'),
  other.privateKey).toString('base64')};
 b.seal.hash=receiptTransferIncidentReceiptCheckpointHash(b.seal.body,b.seal.attestations);
 assert.equal(check069([a,b],rosterPin069([a])).reason,'NEO_069_ROSTER_DRIFT_HOLD');
});
test('NEO-069 untrusted attacker-selected pin cannot replace independently pinned roster',()=>{
 const a=checkpoint068(),b=next068(a);
 const trusted=rosterPin069([a]);
 const untrusted={...trusted,digest:'f'.repeat(64)};
 assert.equal(check069([a,b],untrusted).reason,'NEO_069_ROSTER_DRIFT_HOLD');
});
test('NEO-069 tampered original NEO-067 evidence is rejected upstream',()=>{
 const a=checkpoint068(),rows=[a],pin=rosterPin069(rows);
 a.source.entries[0].hash='f'.repeat(64);
 assert.match(check069(rows,pin).reason,/^NEO_068_/);
});
test('NEO-069 external checkpoint floor fork is rejected upstream',()=>{
 const a=checkpoint068(),rows=[a],pin=rosterPin069(rows);
 assert.equal(check069(rows,pin,{count:1,head:'f'.repeat(64)}).reason,
 'NEO_068_TRUSTED_INCIDENT_RECEIPT_CHECKPOINT_FORK');
});
test('NEO-069 rejects absent or malformed independent custody pin',()=>{
 const a=checkpoint068(),rows=[a];
 assert.equal(verifyReceiptCheckpointCustodianContinuity(rows,register068Genesis,null)
  .reason,'INVALID_NEO_069_INPUT');
 assert.equal(check069(rows,{namespace,digest:'INVALID'}).ok,false);
});
test('NEO-069 refuses evidence-free empty checkpoint history',()=>{
 const r=verifyReceiptCheckpointCustodianContinuity([],register068Genesis,
  {namespace,digest:'f'.repeat(64)});
 assert.equal(r.reason,'NEO_069_NO_CHECKPOINT_EVIDENCE');
});
test('NEO-069 rejects duplicate custodian identities in roster digest',()=>{
 const a=checkpoint068(),roster=a.custodianTrust.map(t=>({
  custodianId:t.custodianId,publicKeyPem:t.publicKeyPem}));
 roster[1].custodianId=roster[0].custodianId;
 assert.throws(()=>receiptCheckpointCustodianRosterDigest(namespace,roster),
  /INVALID_NEO_069_ROSTER/);
});
