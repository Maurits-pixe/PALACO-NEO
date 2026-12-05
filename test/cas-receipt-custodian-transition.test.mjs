import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {receiptCheckpointCustodianRosterDigest} from '../src/cas-receipt-checkpoint-custodian-continuity.mjs';
import {custodianTransitionPayload,verifyCustodianTransitionEvidence} from '../src/cas-receipt-custodian-transition.mjs';

const namespace='PALACO-NEO-TEST';
const pem=k=>k.publicKey.export({type:'spki',format:'pem'});
function fixture(){
 const old=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const next=[old[0],generateKeyPairSync('ed25519')];
 const owner=generateKeyPairSync('ed25519'),security=generateKeyPairSync('ed25519');
 const oldRoster=old.map((k,i)=>({custodianId:'custodian-'+(i+1),publicKeyPem:pem(k)}));
 const newRoster=next.map((k,i)=>({custodianId:'custodian-'+(i===0?1:3),publicKeyPem:pem(k)}));
 const checkpointFloor={count:1,head:'a'.repeat(64)};
 const previousRosterDigest=receiptCheckpointCustodianRosterDigest(namespace,oldRoster);
 const proposedRosterDigest=receiptCheckpointCustodianRosterDigest(namespace,newRoster);
 const body={schema:'NEO-070-CUSTODIAN-TRANSITION-v1',namespace,
  transitionId:'transition-070',sequence:2,checkpointFloor,
  previousRosterDigest,proposedRosterDigest,action:'PROPOSE_ROSTER_CHANGE_HOLD'};
 const reviewerTrust=[
  {reviewerId:'owner-070',role:'OWNER',publicKeyPem:pem(owner),status:'ACTIVE'},
  {reviewerId:'security-070',role:'SECURITY',publicKeyPem:pem(security),status:'ACTIVE'}];
 const signRole=(role,signerId,key)=>({role,signerId,
  signature:sign(null,custodianTransitionPayload(body,role,signerId),
   key.privateKey).toString('base64')});
 const attestations=[
  ...old.map((key,i)=>signRole('OLD_CUSTODIAN','custodian-'+(i+1),key)),
  signRole('NEW_CUSTODIAN','custodian-1',next[0]),
  signRole('NEW_CUSTODIAN','custodian-3',next[1]),
  signRole('OWNER','owner-070',owner),
  signRole('SECURITY','security-070',security)];
 const trusted={namespace,checkpointFloor:{...checkpointFloor},rosterDigest:previousRosterDigest};
 return {body,oldRoster,newRoster,attestations,reviewerTrust,trusted,
  old,next,owner,security};
}
const check=f=>verifyCustodianTransitionEvidence(f.body,f.oldRoster,f.newRoster,
 f.attestations,f.reviewerTrust,f.trusted);
test('NEO-070 all historical and proposed custodians plus both reviewers verify HOLD',()=>{
 const r=check(fixture());assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CUSTODIAN_TRANSITION_EVIDENCE_VERIFIED_HOLD');
});
test('NEO-070 rejects omitted old custodian acceptance',()=>{
 const f=fixture();f.attestations.shift();
 assert.equal(check(f).reason,'NEO_070_ATTESTATION_QUORUM_MISSING');
});
test('NEO-070 rejects omitted incoming custodian acceptance',()=>{
 const f=fixture();f.attestations.splice(3,1);
 assert.equal(check(f).reason,'NEO_070_ATTESTATION_QUORUM_MISSING');
});
test('NEO-070 rejects missing SECURITY review',()=>{
 const f=fixture();f.attestations.pop();
 assert.equal(check(f).reason,'NEO_070_ATTESTATION_QUORUM_MISSING');
});
test('NEO-070 rejects substituted reviewer public key',()=>{
 const f=fixture();f.reviewerTrust[0].publicKeyPem=pem(generateKeyPairSync('ed25519'));
 assert.equal(check(f).reason,'NEO_070_FORGED_SIGNATURE');
});
test('NEO-070 rejects stale independently pinned previous roster',()=>{
 const f=fixture();f.trusted.rosterDigest='f'.repeat(64);
 assert.equal(check(f).reason,'NEO_070_INDEPENDENT_PIN_MISMATCH');
});
test('NEO-070 rejects changed proposed roster after signing',()=>{
 const f=fixture();f.newRoster[1].publicKeyPem=pem(generateKeyPairSync('ed25519'));
 assert.equal(check(f).reason,'NEO_070_INDEPENDENT_PIN_MISMATCH');
});
test('NEO-070 rejects different checkpoint floor',()=>{
 const f=fixture();f.trusted.checkpointFloor.head='f'.repeat(64);
 assert.equal(check(f).reason,'NEO_070_INDEPENDENT_PIN_MISMATCH');
});
test('NEO-070 rejects a replayed signer instead of second reviewer',()=>{
 const f=fixture();f.attestations[5]={...f.attestations[4]};
 assert.equal(check(f).reason,'NEO_070_UNEXPECTED_OR_REPLAYED_SIGNER');
});
test('NEO-070 refuses reviewer reuse of custodian key',()=>{
 const f=fixture();f.reviewerTrust[0].publicKeyPem=f.oldRoster[0].publicKeyPem;
 assert.equal(check(f).reason,'NEO_070_NONINDEPENDENT_REVIEWER');
});
test('NEO-070 refuses duplicate reviewer role',()=>{
 const f=fixture();f.reviewerTrust[1].role='OWNER';
 assert.equal(check(f).reason,'NEO_070_INVALID_REVIEWER');
});
test('NEO-070 refuses invalid external custody pins',()=>{
 const f=fixture();f.trusted=null;
 assert.equal(check(f).reason,'INVALID_NEO_070_INPUT');
});
test('NEO-070 refuses forged custodian signature',()=>{
 const f=fixture();f.attestations[0].signature=
  sign(null,custodianTransitionPayload(f.body,'OLD_CUSTODIAN','custodian-1'),
   generateKeyPairSync('ed25519').privateKey).toString('base64');
 assert.equal(check(f).reason,'NEO_070_FORGED_SIGNATURE');
});
test('NEO-070 evidence digest is order-independent for identical rosters',()=>{
 const f=fixture();f.newRoster.reverse();f.oldRoster.reverse();
 assert.equal(check(f).ok,true);
});
test('NEO-070 always rejects unchanged roster proposed as transition',()=>{
 const f=fixture();f.body.proposedRosterDigest=f.body.previousRosterDigest;
 assert.equal(check(f).reason,'INVALID_NEO_070_INPUT');
});
