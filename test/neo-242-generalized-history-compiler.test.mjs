import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {verifyCheckpointWitnessSuccessionProposalRegister093 as register093} from '../src/cas-receipt-signer-succession-checkpoint-witness-register.mjs';
import * as C94 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints.mjs';
import * as H95 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity.mjs';
import * as C98 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-098.mjs';
import * as H99 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-099.mjs';
import * as C102 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-102.mjs';
import * as H103 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-103.mjs';
import * as C106 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-106.mjs';
import * as H107 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-107.mjs';
import * as C110 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-110.mjs';
import * as H111 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-111.mjs';
import * as C114 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-114.mjs';
import * as H115 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-115.mjs';
import * as C118 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-118.mjs';
import * as H119 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-119.mjs';
import * as C122 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-122.mjs';
import * as H123 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-123.mjs';
import * as C126 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-126.mjs';
import * as H127 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-127.mjs';
import * as C130 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-130.mjs';
import * as H131 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-131.mjs';
import * as C134 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-134.mjs';
import * as H135 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-135.mjs';
import * as C138 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-138.mjs';
import * as H139 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-139.mjs';
import * as C142 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-142.mjs';
import * as H143 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-143.mjs';
import * as C146 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-146.mjs';
import * as H147 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-147.mjs';
import * as C150 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-150.mjs';
import * as H151 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-151.mjs';
import * as C154 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-154.mjs';
import * as H155 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-155.mjs';
import * as C158 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-158.mjs';
import * as H159 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-159.mjs';
import * as C162 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-162.mjs';
import * as H163 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-163.mjs';
import * as C166 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-166.mjs';
import * as H167 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-167.mjs';
import * as C170 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-170.mjs';
import * as H171 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-171.mjs';
import * as C174 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-174.mjs';
import * as H175 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-175.mjs';
import * as C178 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-178.mjs';
import * as H179 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-179.mjs';
import * as C182 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-182.mjs';
import * as H183 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-183.mjs';
import * as C186 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-186.mjs';
import * as H187 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-187.mjs';
import * as C190 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-190.mjs';
import * as H191 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-191.mjs';
import * as C194 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-194.mjs';
import * as H195 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-195.mjs';
import * as C198 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-198.mjs';
import * as H199 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-199.mjs';
import * as C202 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-202.mjs';
import * as H203 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-203.mjs';
import * as C206 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-206.mjs';
import * as H207 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-207.mjs';
import * as C210 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';
import * as H211 from '../src/cas-receipt-signer-succession-checkpoint-witness-history-continuity-211.mjs';
import * as T96 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-096.mjs';
import * as T100 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-100.mjs';
import * as T104 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-104.mjs';
import * as T108 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-108.mjs';
import * as T112 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-112.mjs';
import * as T116 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-116.mjs';
import * as T120 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-120.mjs';
import * as T124 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-124.mjs';
import * as T128 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-128.mjs';
import * as T132 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-132.mjs';
import * as T136 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-136.mjs';
import * as T140 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-140.mjs';
import * as T144 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-144.mjs';
import * as T148 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-148.mjs';
import * as T152 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-152.mjs';
import * as T156 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-156.mjs';
import * as T160 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-160.mjs';
import * as T164 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-164.mjs';
import * as T168 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-168.mjs';
import * as T172 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-172.mjs';
import * as T176 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-176.mjs';
import * as T180 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-180.mjs';
import * as T184 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-184.mjs';
import * as T188 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-188.mjs';
import * as T192 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-192.mjs';
import * as T196 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-196.mjs';
import * as T200 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-200.mjs';
import * as T204 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-204.mjs';
import * as T208 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';
import * as R97 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-097.mjs';
import * as R101 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-101.mjs';
import * as R105 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-105.mjs';
import * as R109 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-109.mjs';
import * as R113 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-113.mjs';
import * as R117 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-117.mjs';
import * as R121 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-121.mjs';
import * as R125 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-125.mjs';
import * as R129 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-129.mjs';
import * as R133 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-133.mjs';
import * as R137 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-137.mjs';
import * as R141 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-141.mjs';
import * as R145 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-145.mjs';
import * as R149 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-149.mjs';
import * as R153 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-153.mjs';
import * as R157 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-157.mjs';
import * as R161 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-161.mjs';
import * as R165 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-165.mjs';
import * as R169 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-169.mjs';
import * as R173 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-173.mjs';
import * as R177 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-177.mjs';
import * as R181 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-181.mjs';
import * as R185 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-185.mjs';
import * as R189 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-189.mjs';
import * as R193 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-193.mjs';
import * as R197 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-197.mjs';
import * as R201 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-201.mjs';
import * as R205 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';
import * as R209 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-209.mjs';
const checkpoints={94:C94,98:C98,102:C102,106:C106,110:C110,114:C114,118:C118,122:C122,126:C126,130:C130,134:C134,138:C138,142:C142,146:C146,150:C150,154:C154,158:C158,162:C162,166:C166,170:C170,174:C174,178:C178,182:C182,186:C186,190:C190,194:C194,198:C198,202:C202,206:C206,210:C210};
const histories={94:H95,98:H99,102:H103,106:H107,110:H111,114:H115,118:H119,122:H123,126:H127,130:H131,134:H135,138:H139,142:H143,146:H147,150:H151,154:H155,158:H159,162:H163,166:H167,170:H171,174:H175,178:H179,182:H183,186:H187,190:H191,194:H195,198:H199,202:H203,206:H207,210:H211};
const transitions={96:T96,100:T100,104:T104,108:T108,112:T112,116:T116,120:T120,124:T124,128:T128,132:T132,136:T136,140:T140,144:T144,148:T148,152:T152,156:T156,160:T160,164:T164,168:T168,172:T172,176:T176,180:T180,184:T184,188:T188,192:T192,196:T196,200:T200,204:T204,208:T208};
const registers={97:R97,101:R101,105:R105,109:R109,113:R113,117:R117,121:R121,125:R125,129:R129,133:R133,137:R137,141:R141,145:R145,149:R149,153:R153,157:R157,161:R161,165:R165,169:R169,173:R173,177:R177,181:R181,185:R185,189:R189,193:R193,197:R197,201:R201,205:R205,209:R209};
const versions=[94,98,102,106,110,114,118,122,126,130,134,138,142,146,150,154,158,162,166,170,174,178,182,186,190,194,198,202,206,210];
const fmt=v=>String(v).padStart(3,'0');
// Public, deterministic TEST-ONLY keys; never production trust or custody.
const namespace='neo242-fixture',zero='0'.repeat(64),genesis={count:0,head:zero};
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const pos=head=>({count:1,head});
function identity(id){
 const seed=sha(['PALACO-NEO-242-PUBLIC-TEST-KEY-v1',id]);
 const privateKey=createPrivateKey({key:Buffer.from('302e020100300506032b657004220420'+seed,'hex'),format:'der',type:'pkcs8'});
 const publicKey=createPublicKey(privateKey);
 return {id,privateKey,publicKey,pem:publicKey.export({type:'spki',format:'pem'}),fp:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')};
}
const pair=id=>[identity(id+'-a'),identity(id+'-b')];
const roster=g=>g.map(k=>({namespace,custodianId:k.id,publicKeyPem:k.pem,status:'ACTIVE'}));
const root=(v,g)=>sha(['PALACO-NEO-'+fmt(v)+'-INDEPENDENT-WITNESS-ROOT-v1',namespace,g.map(k=>[k.id,k.fp]).sort((a,b)=>cmp(a[0],b[0]))]);
const pin=(v,g)=>({namespace,witnessDigest:root(v,g)});
const signed=(k,msg)=>sign(null,msg,k.privateKey).toString('base64');
const cpPayload=(v,b,id)=>bytes(['PALACO-NEO-'+fmt(v)+'-WITNESS-SUCCESSION-CHECKPOINT-v1',b.namespace,b.checkpointId,b.sequence,b.previousHash,b.registerPosition.count,b.registerPosition.head,b.registerHistoryDigest,b.action,id]);
const trPayload=(v,b,role,id)=>bytes(['PALACO-NEO-'+fmt(v)+'-CHECKPOINT-WITNESS-SUCCESSION-v1',b.schema,b.namespace,b.transitionId,b.checkpointPosition.count,b.checkpointPosition.head,b.registerPosition.count,b.registerPosition.head,b.previousWitnessDigest,b.proposedWitnessDigest,b.action,role,id]);
function fixture(){
 const layers=[],fingerprints=[];
 let entries=[],floor=genesis;
 // Only the empty 093 register is a verified starting point.
 // The fictional 093 commitment is never inserted as an accepted record.
 let prior={sequence:1,transitionId:'missing-093',head:sha(['MISSING-093']),proposedWitnessDigest:sha(['MISSING-093-SUCCESSOR'])};
 let context={register:[],upstream:{},registerFloor:genesis,checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace,witnessDigest:sha(['MISSING-090-PIN'])},checkpointFloor:genesis};
 const baseContext=context;
 for(const v of versions){
  const old=pair('witness-'+v);
  fingerprints.push(...old.map(k=>k.fp));
  const body={schema:'NEO-'+fmt(v)+'-WITNESS-SUCCESSION-CHECKPOINT-v1',namespace,checkpointId:'checkpoint-'+v,sequence:1,previousHash:zero,registerPosition:pos(prior.head),registerHistoryDigest:sha(['PALACO-NEO-'+fmt(v)+'-WITNESS-SUCCESSION-PREFIX-v1',[[1,prior.transitionId,prior.head,prior.proposedWitnessDigest]]]),action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'};
  const attestations=old.map(k=>({custodianId:k.id,signature:signed(k,cpPayload(v,body,k.id))}));
  const cp={body,attestations,hash:sha(['PALACO-NEO-'+fmt(v)+'-SIGNED-CHECKPOINT-v1',cpPayload(v,body,'checkpoint-hash').toString('base64'),attestations.map(a=>[a.custodianId,a.signature]).sort((a,b)=>cmp(a[0],b[0]))])};
  const layer={v,prior,entries,context,floor,cp,roster:roster(old),pin:pin(v,old),old};
  layers.push(layer);
  if(v===210)break;
  const t=v+2,r=v+3,next=pair('successor-'+t),review=pair('reviewer-'+t);
  fingerprints.push(...next.map(k=>k.fp),...review.map(k=>k.fp));
  const reviewers=review.map((k,i)=>({reviewerId:k.id,role:i===0?'OWNER':'SECURITY',publicKeyPem:k.pem,status:'ACTIVE'}));
  const proposal={schema:'NEO-'+fmt(t)+'-CHECKPOINT-WITNESS-SUCCESSION-v1',namespace,transitionId:'transition-'+t,checkpointPosition:pos(cp.hash),registerPosition:pos(prior.head),previousWitnessDigest:root(v,old),proposedWitnessDigest:root(v,next),action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'};
  const signers=[...old.map(k=>['OLD_CHECKPOINT_WITNESS',k]),...next.map(k=>['NEW_CHECKPOINT_WITNESS',k]),['OWNER',review[0]],['SECURITY',review[1]]];
  const signatures=signers.map(([role,k])=>({role,signerId:k.id,signature:signed(k,trPayload(t,proposal,role,k.id))}));
  const rows=signatures.map(a=>[a.role,a.signerId,a.signature]).sort((a,b)=>cmp(a[0],b[0])||cmp(a[1],b[1])||cmp(a[2],b[2]));
  const pinned=reviewers.map((x,i)=>[x.role,x.reviewerId,x.status,review[i].fp]);
  const entry={sequence:1,previousHash:zero,proposal,newRoster:roster(next),attestations:signatures,reviewers,hash:sha(['PALACO-NEO-'+fmt(r)+'-CHECKPOINT-WITNESS-SUCCESSION-PROPOSAL-REGISTER-v1',1,zero,proposal,root(v,next),rows,pinned])};
  context={register:entries,upstream:context,registerFloor:floor,checkpoints:[cp],witnessSnapshots:[layer.roster],externalWitnessPin:layer.pin,checkpointFloor:pos(cp.hash)};
  if(r>=133)context.trustedReviewers=reviewers;
  Object.assign(layer,{entry,signers,nextContext:context});
  entries=[entry];floor=pos(entry.hash);
  prior={sequence:1,transitionId:proposal.transitionId,head:entry.hash,proposedWitnessDigest:proposal.proposedWitnessDigest};
 }
 return {layers,fingerprints,baseContext};
}
const denied=(r,reason)=>{assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);};
const gap=v=>v===94?'NEO_094_EMPTY_REGISTER':Array.from({length:4},(_,i)=>'NEO_'+fmt(v-1-i)+'_').join('')+gap(v-4);
const args=l=>[l.entries,l.context,l.floor,[l.cp],l.roster,l.pin,pos(l.cp.hash)];
const historyArgs=l=>[l.entries,l.context,l.floor,[l.cp],[l.roster],l.pin,pos(l.cp.hash)];
const plain=f=>f.layers.map(l=>({v:l.v,cp:l.cp,entry:l.entry??null,roster:l.roster,pin:l.pin,context:l.context}));
const compiled=fixture();
test('NEO-242 deterministic recursive history has 176 distinct test key identities',()=>{
 assert.equal(compiled.fingerprints.length,176);assert.equal(new Set(compiled.fingerprints).size,176);assert.deepEqual(plain(compiled),plain(fixture()));
});
test('NEO-242 actual base 093 register is empty evidence only',()=>{
 const r=register093([],compiled.baseContext,genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
for(const v of versions){
 test('NEO-242 independent checkpoint '+v+' matches native signatures, prefix, root and production hash',()=>{
  const l=compiled.layers.find(x=>x.v===v),m=checkpoints[v];
  assert.equal(m['checkpointWitnessSuccessionWitnessDigest'+fmt(v)](namespace,l.roster),l.pin.witnessDigest);
  assert.equal(m['checkpointWitnessSuccessionPrefixDigest'+fmt(v)]([l.prior]),l.cp.body.registerHistoryDigest);
  for(const [i,a] of l.cp.attestations.entries()){
   const p=cpPayload(v,l.cp.body,a.custodianId);
   assert.deepEqual(m['checkpointWitnessSuccessionPayload'+fmt(v)](l.cp.body,a.custodianId),p);
   assert.equal(verify(null,p,l.old[i].publicKey,Buffer.from(a.signature,'base64')),true);
  }
  assert.equal(m['checkpointWitnessSuccessionHash'+fmt(v)](l.cp.body,l.cp.attestations),l.cp.hash);
 });
 test('NEO-242 real checkpoint '+v+' propagates exact missing 093 proof',()=>{
  const l=compiled.layers.find(x=>x.v===v);
  denied(checkpoints[v]['verifyCheckpointWitnessSuccessionCheckpoints'+fmt(v)](...args(l)),gap(v));
 });
 test('NEO-242 real continuity '+(v+1)+' propagates missing 093 proof',()=>{
  const l=compiled.layers.find(x=>x.v===v);
  denied(histories[v]['verifyHistoricalCheckpointWitnessSuccessionWitnesses'+fmt(v+1)](...historyArgs(l)),'NEO_'+fmt(v)+'_'+gap(v));
 });
 if(v!==210){
  const t=v+2,r=v+3;
  test('NEO-242 independent transition '+t+' six signatures and register '+r+' hash match',()=>{
   const l=compiled.layers.find(x=>x.v===v),e=l.entry;
   for(const [i,a] of e.attestations.entries()){
    const p=trPayload(t,e.proposal,a.role,a.signerId);
    assert.deepEqual(transitions[t]['checkpointWitnessSuccessionPayload'+fmt(t)](e.proposal,a.role,a.signerId),p);
    assert.equal(verify(null,p,l.signers[i][1].publicKey,Buffer.from(a.signature,'base64')),true);
   }
   assert.equal(registers[r]['checkpointWitnessSuccessionProposalEntryHash'+fmt(r)](1,zero,e.proposal,e.newRoster,e.attestations,e.reviewers),e.hash);
  });
  test('NEO-242 real register '+r+' denies absent historical foundation',()=>{
   const l=compiled.layers.find(x=>x.v===v);
   denied(registers[r]['verifyCheckpointWitnessSuccessionProposalRegister'+fmt(r)]([l.entry],l.nextContext,pos(l.entry.hash)),'NEO_'+fmt(t)+'_NEO_'+fmt(v+1)+'_NEO_'+fmt(v)+'_'+gap(v));
  });
 }
}
test('NEO-242 final envelope verifies but cannot substitute for full chain',()=>{
 const l=compiled.layers.at(-1),r=C210.verifyCheckpointWitnessEnvelope210(l.cp,l.roster,l.pin);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);
 denied(H211.verifyHistoricalCheckpointWitnessSuccessionWitnesses211(...historyArgs(l)),'NEO_210_'+gap(210));
});

test('NEO-242 exact legacy and explicit reviewer context boundary',()=>{
 for(const l of compiled.layers.slice(0,-1)){
  assert.equal(Object.hasOwn(l.nextContext,'trustedReviewers'),l.v+3>=133);
  if(l.v+3>=133)assert.deepEqual(l.nextContext.trustedReviewers,l.entry.reviewers);
 }
});
test('NEO-242 all 30 checkpoints and 29 proposal registers link to computed predecessors',()=>{
 assert.equal(compiled.layers.length,30);
 assert.equal(compiled.layers.reduce((n,l)=>n+l.cp.attestations.length+(l.entry?.attestations.length??0),0),234);
 for(let i=1;i<compiled.layers.length;i++){
  const prev=compiled.layers[i-1],cur=compiled.layers[i];
  assert.equal(cur.cp.body.registerPosition.head,prev.entry.hash);
  assert.equal(cur.entries[0].hash,prev.entry.hash);
  assert.equal(cur.context.checkpointFloor.head,prev.cp.hash);
 }
});
