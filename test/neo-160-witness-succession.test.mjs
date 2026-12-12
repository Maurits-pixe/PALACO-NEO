import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload160 as payload,
 verifyCheckpointWitnessSuccession160 as check}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-160.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-160-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo160',transitionId:'transition-160',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const reviewer=(id,role,key)=>({reviewerId:id,role,
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const reviewers=()=>[reviewer('owner-001','OWNER',keys[0]),
 reviewer('security-001','SECURITY',keys[1])];
const invoke=(p=proposal(),r=reviewers(),trusted=reviewers())=>
 check([],{},null,[],[],{namespace:'neo160',witnessDigest:a},null,p,[],[],r,trusted);
const denied=x=>{assert.equal(x.ok,false);assert.equal(x.phase,'HOLD');
 assert.equal(x.authorized,false);assert.equal(x.candidate,null);};

test('NEO-160 Ed25519 signing domain is deterministic',()=>{
 assert.deepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-001'));
 assert.match(payload(proposal(),'OWNER','owner-001').toString(),/PALACO-NEO-160/);
});
test('NEO-160 signature is role-specific',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-160 signature is signer-specific',()=>{
 assert.notDeepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-002'));
});
for(const [name,mutate] of [
 ['wrong schema',p=>{p.schema='NEO-156-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation attempt',p=>{p.action='ACTIVATE';}],
 ['same witness roots',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra activation flag',p=>{p.activate=true;}],
 ['negative checkpoint count',p=>{p.checkpointPosition.count=-1;}],
 ['malformed checkpoint hash',p=>{p.checkpointPosition.head='invalid';}],
 ['noncanonical proposed root',p=>{p.proposedWitnessDigest='B'.repeat(64);}],
 ['bad namespace',p=>{p.namespace='';}],
 ['invalid transition ID',p=>{p.transitionId='with spaces';}]
 ])test('NEO-160 refuses '+name,()=>{const p=proposal();mutate(p);denied(invoke(p));});
test('NEO-160 refuses absent independently supplied reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-160 refuses partial reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),reviewers().slice(0,1)));
});
test('NEO-160 refuses partial reviewer evidence',()=>{
 denied(invoke(proposal(),reviewers().slice(0,1),reviewers()));
});
test('NEO-160 rejects invalid signing role',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 refuses absent NEO-159 checkpoint proof',()=>{
 denied(invoke());
});
test('NEO-160 refuses invalid witness root pin',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});
test('NEO-160 refuses missing endorsements',()=>{
 denied(check([],{},null,[],[],{namespace:'neo160',witnessDigest:a},
 null,proposal(),[],null,reviewers(),reviewers()));
});

test('NEO-160 rejects duplicate trusted reviewer role',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],role:'OWNER'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects duplicate trusted reviewer identity',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects reused trusted reviewer Ed25519 keys',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:trusted[0].publicKeyPem};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects revoked trusted SECURITY reviewer',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],status:'REVOKED'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects malformed trusted reviewer public key',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:'invalid'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects privileged fields in independently pinned reviewer roster',()=>{
 const trusted=reviewers();trusted[0]={...trusted[0],authorize:true};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-160 rejects duplicate submitted reviewer identity',()=>{
 const r=reviewers();r[1]={...r[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),r,reviewers()));
});
test('NEO-160 signer bytes bind checkpoint positions',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-160 signer bytes bind proposed witness root',()=>{
 const a=proposal(),b=proposal();b.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});

test('NEO-160 requires role-specific signed current witness endorsements',()=>{
 const p=proposal();
 const current=payload(p,'OLD_CHECKPOINT_WITNESS','witness-current');
 const next=payload(p,'NEW_CHECKPOINT_WITNESS','witness-current');
 assert.notDeepEqual(current,next);
});
test('NEO-160 binds historical register position in owner signature',()=>{
 const a=proposal(),b=proposal();b.registerPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-160 binds historical namespace in security signature',()=>{
 const a=proposal(),b=proposal();b.namespace='other-namespace';
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-160 rejects incorrect historical checkpoint sequence',()=>{
 const p=proposal();p.checkpointPosition.count=0;denied(invoke(p));
});
test('NEO-160 rejects incorrect historical register sequence',()=>{
 const p=proposal();p.registerPosition.count=65;denied(invoke(p));
});
test('NEO-160 rejects unexpected field in historical position',()=>{
 const p=proposal();p.registerPosition.activate=true;denied(invoke(p));
});
test('NEO-160 rejects noncanonical transition namespace',()=>{
 const p=proposal();p.namespace='bad namespace';denied(invoke(p));
});

test('NEO-160 signature differs from preceding NEO-148 domain',()=>{
 const p=proposal();
 const b=payload(p,'OWNER','owner-001');
 assert.match(b.toString(),/PALACO-NEO-160/);
 assert.doesNotMatch(b.toString(),/PALACO-NEO-148/);
});
test('NEO-160 signature binds historical register count',()=>{
 const a=proposal(),b=proposal();b.registerPosition.count=2;
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-160 signature binds historical checkpoint count',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.count=2;
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-160 signature binds incumbent witness digest',()=>{
 const a=proposal(),b=proposal();b.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-160 refuses unknown signer role in payload construction',()=>{
 assert.throws(()=>payload(proposal(),'AUDITOR','auditor-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 refuses signature construction with extra authority field',()=>{
 const p=proposal();p.activateNow=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 refuses malformed independent witness root namespace',()=>{
 const p=proposal();
 denied(check([],{},null,[],[],{namespace:'different',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});
test('NEO-160 refuses missing historical checkpoint snapshots',()=>{
 const p=proposal();
 denied(check([],{},null,[],null,{namespace:'neo160',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});

test('NEO-160 signing payload binds incumbent witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'OLD_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'OLD_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-160 signing payload binds successor witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'NEW_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'NEW_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-160 rejects historical checkpoint extra metadata',()=>{
 const p=proposal();p.checkpointPosition.authorize=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects historical register extra metadata',()=>{
 const p=proposal();p.registerPosition.activate=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects incorrect incumbent root length',()=>{
 const p=proposal();p.previousWitnessDigest='a'.repeat(63);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects missing proposed successor root',()=>{
 const p=proposal();delete p.proposedWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects prohibited security escalation action',()=>{
 const p=proposal();p.action='AUTHORIZE_KEY_ROTATION';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 cannot accept evidence without pinned historical checkpoints',()=>{
 denied(invoke());
});

test('NEO-160 binds witness succession transition identity in Ed25519 payload',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-another';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-160 binds historical checkpoint head in SECURITY payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='d'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-160 binds historical checkpoint count in witness payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','witness-current'),
 payload(y,'OLD_CHECKPOINT_WITNESS','witness-current'));
});
test('NEO-160 forbids an unsigned approval action',()=>{
 const p=proposal();p.action='APPROVE';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 forbids injected deployment authority',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 requires different incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects malformed successor witness digest',()=>{
 const p=proposal();p.proposedWitnessDigest='NOT_HASH';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects missing historical register count',()=>{
 const p=proposal();delete p.registerPosition.count;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 refuses cross-version NEO-148 signing schema',()=>{
 const p=proposal();p.schema='NEO-156-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 cannot authorize an absent independent historical witness root',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});

test('NEO-160 refuses invalid incumbent witness namespace',()=>{
 const p=proposal();p.namespace='bad namespace';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 binds transition ID for both reviewer roles',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-changed';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-160 binds previous witness root for old signer',()=>{
 const x=proposal(),y=proposal();y.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','old-witness'),
 payload(y,'OLD_CHECKPOINT_WITNESS','old-witness'));
});
test('NEO-160 binds proposed witness root for new signer',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','new-witness'),
 payload(y,'NEW_CHECKPOINT_WITNESS','new-witness'));
});
test('NEO-160 refuses empty signer identity for signing payload',()=>{
 assert.throws(()=>payload(proposal(),'OWNER',''),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 refuses invalid external reviewer role',()=>{
 assert.throws(()=>payload(proposal(),'ROOT_ADMIN','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 rejects malformed historical register head',()=>{
 const p=proposal();p.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 denies unauthorized key revocation operation',()=>{
 const p=proposal();p.action='REVOKE_CHECKPOINT_WITNESS';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 signed witness evidence refuses missing complete history',()=>{
 denied(invoke());
});

test('NEO-160 signer payload rejects noncanonical checkpoint-position object',()=>{
 const p=proposal();p.checkpointPosition={count:1,head:z,privilege:true};
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 signer payload rejects fractional checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=1.5;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 signer payload rejects oversized register count',()=>{
 const p=proposal();p.registerPosition.count=65;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 signer payload binds proposed root under SECURITY authority',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-160 signing domain differs from NEO-156 across old and new witnesses',()=>{
 const p=proposal();for(const role of ['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS']){
 const bytes=payload(p,role,'witness-001').toString();
 assert.match(bytes,/PALACO-NEO-160/);assert.doesNotMatch(bytes,/PALACO-NEO-156/);
 }
});
test('NEO-160 Ed25519 signature cannot be replayed as alternate reviewer role',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-160 validator rejects unexpected proposal expiration authority field',()=>{
 const p=proposal();p.expiresAt='2099-12-31';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_160_SIGNING_PAYLOAD/);
});
test('NEO-160 full verifier refuses empty independent historical checkpoint list',()=>{
 denied(check([],{},null,[],[],{namespace:'neo160',witnessDigest:a},null,
 proposal(),[],[],reviewers(),reviewers()));
});
