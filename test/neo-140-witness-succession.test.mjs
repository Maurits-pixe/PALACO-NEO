import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload140 as payload,
 verifyCheckpointWitnessSuccession140 as check}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-140.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-140-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo140',transitionId:'transition-140',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const reviewer=(id,role,key)=>({reviewerId:id,role,
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const reviewers=()=>[reviewer('owner-001','OWNER',keys[0]),
 reviewer('security-001','SECURITY',keys[1])];
const invoke=(p=proposal(),r=reviewers(),trusted=reviewers())=>
 check([],{},null,[],[],{namespace:'neo140',witnessDigest:a},null,p,[],[],r,trusted);
const denied=x=>{assert.equal(x.ok,false);assert.equal(x.phase,'HOLD');
 assert.equal(x.authorized,false);assert.equal(x.candidate,null);};

test('NEO-140 Ed25519 signing domain is deterministic',()=>{
 assert.deepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-001'));
 assert.match(payload(proposal(),'OWNER','owner-001').toString(),/PALACO-NEO-140/);
});
test('NEO-140 signature is role-specific',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-140 signature is signer-specific',()=>{
 assert.notDeepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-002'));
});
for(const [name,mutate] of [
 ['wrong schema',p=>{p.schema='NEO-136-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation attempt',p=>{p.action='ACTIVATE';}],
 ['same witness roots',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra activation flag',p=>{p.activate=true;}],
 ['negative checkpoint count',p=>{p.checkpointPosition.count=-1;}],
 ['malformed checkpoint hash',p=>{p.checkpointPosition.head='invalid';}],
 ['noncanonical proposed root',p=>{p.proposedWitnessDigest='B'.repeat(64);}],
 ['bad namespace',p=>{p.namespace='';}],
 ['invalid transition ID',p=>{p.transitionId='with spaces';}]
 ])test('NEO-140 refuses '+name,()=>{const p=proposal();mutate(p);denied(invoke(p));});
test('NEO-140 refuses absent independently supplied reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-140 refuses partial reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),reviewers().slice(0,1)));
});
test('NEO-140 refuses partial reviewer evidence',()=>{
 denied(invoke(proposal(),reviewers().slice(0,1),reviewers()));
});
test('NEO-140 rejects invalid signing role',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_140_SIGNING_PAYLOAD/);
});
test('NEO-140 refuses absent NEO-139 checkpoint proof',()=>{
 denied(invoke());
});
test('NEO-140 refuses invalid witness root pin',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});
test('NEO-140 refuses missing endorsements',()=>{
 denied(check([],{},null,[],[],{namespace:'neo140',witnessDigest:a},
 null,proposal(),[],null,reviewers(),reviewers()));
});

test('NEO-140 rejects duplicate trusted reviewer role',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],role:'OWNER'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects duplicate trusted reviewer identity',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects reused trusted reviewer Ed25519 keys',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:trusted[0].publicKeyPem};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects revoked trusted SECURITY reviewer',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],status:'REVOKED'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects malformed trusted reviewer public key',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:'invalid'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects privileged fields in independently pinned reviewer roster',()=>{
 const trusted=reviewers();trusted[0]={...trusted[0],authorize:true};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-140 rejects duplicate submitted reviewer identity',()=>{
 const r=reviewers();r[1]={...r[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),r,reviewers()));
});
test('NEO-140 signer bytes bind checkpoint positions',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-140 signer bytes bind proposed witness root',()=>{
 const a=proposal(),b=proposal();b.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});

test('NEO-140 requires role-specific signed current witness endorsements',()=>{
 const p=proposal();
 const current=payload(p,'OLD_CHECKPOINT_WITNESS','witness-current');
 const next=payload(p,'NEW_CHECKPOINT_WITNESS','witness-current');
 assert.notDeepEqual(current,next);
});
test('NEO-140 binds historical register position in owner signature',()=>{
 const a=proposal(),b=proposal();b.registerPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-140 binds historical namespace in security signature',()=>{
 const a=proposal(),b=proposal();b.namespace='other-namespace';
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-140 rejects incorrect historical checkpoint sequence',()=>{
 const p=proposal();p.checkpointPosition.count=0;denied(invoke(p));
});
test('NEO-140 rejects incorrect historical register sequence',()=>{
 const p=proposal();p.registerPosition.count=65;denied(invoke(p));
});
test('NEO-140 rejects unexpected field in historical position',()=>{
 const p=proposal();p.registerPosition.activate=true;denied(invoke(p));
});
test('NEO-140 rejects noncanonical transition namespace',()=>{
 const p=proposal();p.namespace='bad namespace';denied(invoke(p));
});
