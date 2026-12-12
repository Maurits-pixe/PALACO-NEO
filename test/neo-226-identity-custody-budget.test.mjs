import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {withHistoricalScanBudget as scope,verifyBudgetedHistoricalSignature as verify} from '../src/historical-witness-key-separation.mjs';
import {keyRegistryDigest} from '../src/key-registry.mjs';
import {reviewPayload} from '../src/approval-review.mjs';
import {verifyRepairCheckpoint as entry0} from '../src/cas-repair-checkpoint.mjs';
import {assessReplicaArchive as entry1} from '../src/cas-replica-recovery.mjs';
import {verifyCustodyLineage as entry2} from '../src/cas-custody-lineage.mjs';
import {verifyCaseHandoff as entry3} from '../src/cas-case-custody.mjs';
import {inspectWitnessEquivocation as entry4} from '../src/cas-witness-equivocation.mjs';
import {verifyWitnessEquivocationDossier as entry5} from '../src/cas-witness-equivocation.mjs';
import {classifyWitnessEscalation as entry6} from '../src/cas-witness-equivocation.mjs';
import {verifyEscalationJournal as entry7} from '../src/cas-escalation-journal.mjs';
import {verifyRegistryAttestation as entry8} from '../src/key-registry.mjs';
import {verifyDualReview as entry9} from '../src/approval-review.mjs';
const entries=[[entry0,'cas-repair-checkpoint','verifyRepairCheckpoint','hold',true],
[entry1,'cas-replica-recovery','assessReplicaArchive','hold',true],
[entry2,'cas-custody-lineage','verifyCustodyLineage','hold',true],
[entry3,'cas-case-custody','verifyCaseHandoff','candidate',true],
[entry4,'cas-witness-equivocation','inspectWitnessEquivocation','dossier',true],
[entry5,'cas-witness-equivocation','verifyWitnessEquivocationDossier','stateDossier',true],
[entry6,'cas-witness-equivocation','classifyWitnessEscalation','stateDossier',true],
[entry7,'cas-escalation-journal','verifyEscalationJournal','candidate',true],
[entry8,'key-registry','verifyRegistryAttestation','anchor',false],
[entry9,'approval-review','verifyDualReview','simple',true]];
const reason='NEO_220_SIGNATURE_LIMIT';
const base={ok:false,reason,authorized:false};
const denial={...base,phase:'HOLD',candidate:null};
const expected={hold:denial,candidate:{...base,candidate:null},dossier:{...base,dossier:null},stateDossier:{phase:'HOLD',reason,authorized:false,dossier:null},anchor:{...base,anchor:null},simple:base};
for(const [entry,path,name,shape,sig] of entries){
 test('NEO-226 '+name+' scoped entry wiring',()=>{
  const source=readFileSync(new URL('../src/'+path+'.mjs',import.meta.url),'utf8');
  assert.ok(source.includes('return withHistoricalScanBudget(()=>'+name+'Internal('));
  if(sig)assert.match(source,/verifyBudgetedHistoricalSignature as (?:edVerify|verifySignature)/);
  assert.equal(typeof entry,'function');
 });
}
const key=generateKeyPairSync('ed25519'),message=Buffer.from('NEO-226 scoped fixture');
const signature=sign(null,message,key.privateKey);
const check=()=>verify(null,message,key.publicKey,signature);
test('NEO-226 exhausted scope preserves ten denial contracts before input access',()=>{
 const poison=new Proxy({}, {get(){throw Error('must not inspect');},ownKeys(){throw Error('must not enumerate');}});
 const r=scope(()=>{
  for(let i=0;i<8192;i++)assert.equal(check(),true);
  assert.equal(check(),false);
  for(const [entry,,,shape] of entries)assert.deepEqual(entry(...Array(14).fill(poison)),expected[shape]);
  return {ok:true};
 });
 assert.deepEqual(r,denial);
 assert.equal(scope(()=>({ok:check(),authorized:false})).ok,true);
});
const owner=generateKeyPairSync('ed25519'),security=generateKeyPairSync('ed25519'),registryKey=generateKeyPairSync('ed25519');
const pem=k=>k.publicKey.export({type:'spki',format:'pem'});
const ns='neo226-test';
const row={id:'registry-key',publicKeyPem:pem(registryKey),status:'ACTIVE',fromCount:0,throughCount:10};
const before={version:1,namespace:ns,keys:[row]};
const after={version:2,namespace:ns,keys:[{...row,status:'REVOKED'}]};
const b={version:1,digest:keyRegistryDigest(before)},a={version:2,digest:keyRegistryDigest(after)};
const payload=reviewPayload(ns,b,a);
const signReview=(id,k)=>({reviewerId:id,signature:sign(null,payload,k.privateKey).toString('base64')});
const trust=(id,role,key)=>({id,role,publicKeyPem:key});
const ownerTrust=trust('owner-001','OWNER',pem(owner));
const securityTrust=trust('security-001','SECURITY',pem(security));
const review=(second,secondTrust)=>entry9(before,after,b,a,[signReview('owner-001',owner),signReview('security-001',second)],[ownerTrust,secondTrust],ns);
test('NEO-226 independently signed OWNER and SECURITY review still succeeds without authority',()=>{
 assert.deepEqual(review(security,securityTrust),{ok:true,reason:'DUAL_REVIEW_VERIFIED_NO_AUTHORITY',authorized:false});
});
test('NEO-226 same key under two role identities rejected despite valid signatures',()=>{
 assert.deepEqual(review(owner,{...securityTrust,publicKeyPem:pem(owner)}),{ok:false,reason:'NONINDEPENDENT_REVIEWER_KEY',authorized:false});
});
test('NEO-226 alternate PEM encoding does not bypass shared-key rejection',()=>{
 assert.equal(review(owner,{...securityTrust,publicKeyPem:pem(owner).replaceAll('\n','\r\n')}).reason,'NONINDEPENDENT_REVIEWER_KEY');
});
test('NEO-226 invalid signature still rejected before key independence claim',()=>{
 assert.equal(review(owner,securityTrust).reason,'UNTRUSTED_OR_INVALID_SIGNATURE');
});
