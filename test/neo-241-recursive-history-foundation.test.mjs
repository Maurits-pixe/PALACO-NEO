import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {verifyCheckpointWitnessSuccessionProposalRegister197 as register197} from '../src/cas-receipt-signer-succession-checkpoint-witness-register-197.mjs';
import * as C198 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-198.mjs';
import * as H199 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-199.mjs';
import * as C202 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-202.mjs';
import * as H203 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-203.mjs';
import * as C206 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import * as H207 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';
import * as C210 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import * as H211 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
import * as T200 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-200.mjs';
import * as R201 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-201.mjs';
import * as T204 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-204.mjs';
import * as R205 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';
import * as T208 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import * as R209 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
const checkpoints={198:C198,202:C202,206:C206,210:C210};
const histories={198:H199,202:H203,206:H207,210:H211};
const transitions={200:T200,204:T204,208:T208};
const registers={201:R201,205:R205,209:R209};
// Public, deterministic TEST-ONLY keys; never production trust or custody.
const namespace='neo241-fixture',zero='0'.repeat(64),genesis={count:0,head:zero};
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const pos=head=>({count:1,head});
function identity(id){
 const seed=sha(['PALACO-NEO-241-PUBLIC-TEST-KEY-v1',id]);
 const privateKey=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey);
 return {id,privateKey,publicKey,pem:publicKey.export({type:'spki',format:'pem'}),fp:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};
}
const pair=id=>[identity(id+'-a'),identity(id+'-b')];
const roster=g=>g.map(k=>({namespace,custodianId:k.id,publicKeyPem:k.pem,status:'ACTIVE'}));
const root=(v,g)=>sha(['PALACO-NEO-'+v+'-INDEPENDENT-WITNESS-ROOT-v1',namespace,g.map(k=>[k.id,k.fp]).sort((a,b)=>cmp(a[0],b[0]))]);
const pin=(v,g)=>({namespace,witnessDigest:root(v,g)});
const signed=(k,msg)=>sign(null,msg,k.privateKey).toString('base64');
const cpPayload=(v,b,id)=>bytes(['PALACO-NEO-'+v+'-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const trPayload=(v,b,role,id)=>bytes(['PALACO-NEO-'+v+'-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
function fixture(){
 const layers=[],fingerprints=[];
 let entries=[],floor=genesis;
 // Only the empty 197 register is a verified starting point.
 // The fictional 197 commitment is never inserted as an accepted record.
 let prior={sequence:1,transitionId:'missing-197',head:sha(['MISSING-197']),proposedWitnessDigest:sha(['MISSING-197-SUCCESSOR'])};
 let context={register:[],upstream:{},registerFloor:genesis,checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace,witnessDigest:sha(['MISSING-194-PIN'])},checkpointFloor:genesis,trustedReviewers:[]};
 const baseContext=context;
 for(const v of [198,202,206,210]){
  const old=pair('witness-'+v);
  fingerprints.push(...old.map(k=>k.fp));
  const body={schema:'NEO-'+v+'-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-'+v,sequence:1,previousHash:zero,registerPosition:pos(prior.head),registerHistoryDigest:sha(['PALACO-NEO-'+v+'-WITNESS-SUCCESSION-PREFIX-v1',[[1,prior.transitionId,prior.head,prior.proposedWitnessDigest]]]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
  const attestations=old.map(k=>({custodianId:k.id,signature:signed(k,cpPayload(v,body,k.id))}));
  const cp={body,attestations,hash:sha(['PALACO-NEO-'+v+'-SIGNED-CHECKPOINT-v1',cpPayload(v,body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
  const layer={v,prior,entries,context,floor,cp,roster:roster(old),pin:pin(v,old),old};
  layers.push(layer);
  if(v===210)break;
  const t=v+2,r=v+3,next=pair('successor-'+t),review=pair('reviewer-'+t);
  fingerprints.push(...next.map(k=>k.fp),...review.map(k=>k.fp));
  const reviewers=review.map((k,i)=>({reviewerId:k.id,role:i===0?'OWNER':'SECURITY',publicKeyPem:k.pem,status:'ACTIVE'}));
  const proposal={schema:'NEO-'+t+'-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-'+t,checkpointPosition:pos(cp.hash),registerPosition:pos(prior.head),previousWitnessDigest:root(v,old),proposedWitnessDigest:root(v,next),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
  const signers=[...old.map(k=>['OLD_CHECKPOINT_WITNESS',k]),...next.map(k=>['NEW_CHECKPOINT_WITNESS',k]),['OWNER',review[0]],['SECURITY',review[1]]];
  const signatures=signers.map(([role,k])=>({role,signerId:k.id,signature:signed(k,trPayload(t,proposal,role,k.id))}));
  const rows=signatures.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
  const pinned=reviewers.map((x,i)=>[x.role,x.reviewerId,x.status,review[i].fp]);
  const entry={sequence:1,previousHash:zero,proposal,newRoster:roster(next),attestations:signatures,reviewers,hash:sha(['PALACO-NEO-'+r+'-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,root(v,next),rows,pinned])};
  context={register:entries,upstream:context,registerFloor:floor,checkpoints:[cp],witnessSnapshots:[layer.roster],externalWitnessPin:layer.pin,checkpointFloor:pos(cp.hash),trustedReviewers:reviewers};
  Object.assign(layer,{entry,signers,nextContext:context});
  entries=[entry];floor=pos(entry.hash);
  prior={sequence:1,transitionId:proposal.transitionId,head:entry.hash,proposedWitnessDigest:proposal.proposedWitnessDigest};
 }
 return {layers,fingerprints,baseContext};
}
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);};
const gap=v=>v===198?'NEO_198_EMPTY_REGISTER':Array.from({length:4},(_,i)=>'NEO_'+(v-1-i)+'_').join('')+gap(v-4);
const args=l=>[l.entries,l.context,l.floor,[l.cp],l.roster,l.pin,pos(l.cp.hash)];
const historyArgs=l=>[l.entries,l.context,l.floor,[l.cp],[l.roster],l.pin,pos(l.cp.hash)];
const plain=f=>f.layers.map(l=>({v:l.v,cp:l.cp,entry:l.entry??null,roster:l.roster,pin:l.pin,context:l.context}));
test('NEO-241 deterministic recursive history has twenty distinct test key identities',()=>{
 const f=fixture();assert.equal(f.fingerprints.length,20);assert.equal(new Set(f.fingerprints).size,20);assert.deepEqual(plain(f),plain(fixture()));
});
test('NEO-241 actual base 197 register is empty evidence only',()=>{
 const r=register197([],fixture().baseContext,genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
for(const v of [198,202,206,210]){
 test('NEO-241 independent checkpoint '+v+' matches native signatures, prefix, root and production hash',()=>{
  const l=fixture().layers.find(x=>x.v===v),m=checkpoints[v];
  assert.equal(m['checkpointWitnessSuccessionWitnessDigest'+v](namespace,l.roster),l.pin.witnessDigest);
  assert.equal(m['checkpointWitnessSuccessionPrefixDigest'+v]([l.prior]),l.cp.body.registerHistoryDigest);
  for(const [i,a] of l.cp.attestations.entries()){
   const p=cpPayload(v,l.cp.body,a.custodianId);
   assert.deepEqual(m['checkpointWitnessSuccessionPayload'+v](l.cp.body,a.custodianId),p);
   assert.equal(verify(null,p,l.old[i].publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(m['checkpointWitnessSuccessionHash'+v](l.cp.body,l.cp.attestations),l.cp.hash);
 });
 test('NEO-241 real checkpoint '+v+' propagates exact missing 197 proof',()=>{
  const l=fixture().layers.find(x=>x.v===v);
  denied(checkpoints[v]['verifyCheckpointWitnessSuccessionCheckpoints'+v](...args(l)),gap(v));
 });
 test('NEO-241 real continuity '+(v+1)+' propagates missing 197 proof',()=>{
  const l=fixture().layers.find(x=>x.v===v);
  denied(histories[v]['verifyHistoricalCheckpointWitnessSuccessionWitnesses'+(v+1)](...historyArgs(l)),'NEO_'+v+'_'+gap(v));
 });
 if(v!==210){
  const t=v+2,r=v+3;
  test('NEO-241 independent transition '+t+' six signatures and register '+r+' hash match',()=>{
   const l=fixture().layers.find(x=>x.v===v),e=l.entry;
   for(const [i,a] of e.attestations.entries()){
    const p=trPayload(t,e.proposal,a.role,a.signerId);
    assert.deepEqual(transitions[t]['checkpointWitnessSuccessionPayload'+t](e.proposal,a.role,a.signerId),p);
    assert.equal(verify(null,p,l.signers[i][1].publicKey,Buffer.from(a.signature,'base64')),true);
   }
   assert.equal(registers[r]['checkpointWitnessSuccessionProposalEntryHash'+r](1,zero,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
  });
  test('NEO-241 real register '+r+' denies absent historical foundation',()=>{
   const l=fixture().layers.find(x=>x.v===v);
   denied(registers[r]['verifyCheckpointWitnessSuccessionProposalRegister'+r]([l.entry],l.nextContext,pos(l.entry.hash)),'NEO_'+t+'_NEO_'+(v+1)+'_NEO_'+v+'_'+gap(v));
  });
 }
}
test('NEO-241 final envelope verifies but cannot substitute for full chain',()=>{
 const l=fixture().layers.at(-1),r=C210.verifyCheckpointWitnessEnvelope210(l.cp,l.roster,l.pin);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 denied(H211.verifyHistoricalCheckpointWitnessSuccessionWitnesses211(...historyArgs(l)),'NEO_210_'+gap(210));
});
