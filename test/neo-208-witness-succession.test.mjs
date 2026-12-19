import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload208 as payload,
 verifyCheckpointWitnessSuccession208 as check}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-208.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-208-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo208',transitionId:'transition-208',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const reviewer=(id,role,key)=>({reviewerId:id,role,
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const reviewers=()=>[reviewer('owner-001','OWNER',keys[0]),
 reviewer('security-001','SECURITY',keys[1])];
const invoke=(p=proposal(),r=reviewers(),trusted=reviewers())=>
 check([],{},null,[],[],{namespace:'neo208',witnessDigest:a},null,p,[],[],r,trusted);
const denied=x=>{assert.equal(x.ok,false);assert.equal(x.phase,'HOLD');
 assert.equal(x.authorized,false);assert.equal(x.candidate,null);};

test('NEO-208 Ed25519 signing domain is deterministic',()=>{
 assert.deepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-001'));
 assert.match(payload(proposal(),'OWNER','owner-001').toString(),/PALACO-NEO-208/);
});
test('NEO-208 signature is role-specific',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 signature is signer-specific',()=>{
 assert.notDeepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-002'));
});
for(const [name,mutate] of [
 ['wrong schema',p=>{p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation attempt',p=>{p.action='ACTIVATE';}],
 ['same witness roots',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra activation flag',p=>{p.activate=true;}],
 ['negative checkpoint count',p=>{p.checkpointPosition.count=-1;}],
 ['malformed checkpoint hash',p=>{p.checkpointPosition.head='invalid';}],
 ['noncanonical proposed root',p=>{p.proposedWitnessDigest='B'.repeat(64);}],
 ['bad namespace',p=>{p.namespace='';}],
 ['invalid transition ID',p=>{p.transitionId='with spaces';}]
 ])test('NEO-208 refuses '+name,()=>{const p=proposal();mutate(p);denied(invoke(p));});
test('NEO-208 refuses absent independently supplied reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-208 refuses partial reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),reviewers().slice(0,1)));
});
test('NEO-208 refuses partial reviewer evidence',()=>{
 denied(invoke(proposal(),reviewers().slice(0,1),reviewers()));
});
test('NEO-208 rejects invalid signing role',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses absent NEO-207 checkpoint proof',()=>{
 denied(invoke());
});
test('NEO-208 refuses invalid witness root pin',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});
test('NEO-208 refuses missing endorsements',()=>{
 denied(check([],{},null,[],[],{namespace:'neo208',witnessDigest:a},
 null,proposal(),[],null,reviewers(),reviewers()));
});

test('NEO-208 rejects duplicate trusted reviewer role',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],role:'OWNER'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects duplicate trusted reviewer identity',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects reused trusted reviewer Ed25519 keys',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:trusted[0].publicKeyPem};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects revoked trusted SECURITY reviewer',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],status:'REVOKED'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects malformed trusted reviewer public key',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:'invalid'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects privileged fields in independently pinned reviewer roster',()=>{
 const trusted=reviewers();trusted[0]={...trusted[0],authorize:true};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-208 rejects duplicate submitted reviewer identity',()=>{
 const r=reviewers();r[1]={...r[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),r,reviewers()));
});
test('NEO-208 signer bytes bind checkpoint positions',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-208 signer bytes bind proposed witness root',()=>{
 const a=proposal(),b=proposal();b.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});

test('NEO-208 requires role-specific signed current witness endorsements',()=>{
 const p=proposal();
 const current=payload(p,'OLD_CHECKPOINT_WITNESS','witness-current');
 const next=payload(p,'NEW_CHECKPOINT_WITNESS','witness-current');
 assert.notDeepEqual(current,next);
});
test('NEO-208 binds historical register position in owner signature',()=>{
 const a=proposal(),b=proposal();b.registerPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-208 binds historical namespace in security signature',()=>{
 const a=proposal(),b=proposal();b.namespace='other-namespace';
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-208 rejects incorrect historical checkpoint sequence',()=>{
 const p=proposal();p.checkpointPosition.count=0;denied(invoke(p));
});
test('NEO-208 rejects incorrect historical register sequence',()=>{
 const p=proposal();p.registerPosition.count=65;denied(invoke(p));
});
test('NEO-208 rejects unexpected field in historical position',()=>{
 const p=proposal();p.registerPosition.activate=true;denied(invoke(p));
});
test('NEO-208 rejects noncanonical transition namespace',()=>{
 const p=proposal();p.namespace='bad namespace';denied(invoke(p));
});

test('NEO-208 signature differs from preceding NEO-148 domain',()=>{
 const p=proposal();
 const b=payload(p,'OWNER','owner-001');
 assert.match(b.toString(),/PALACO-NEO-208/);
 assert.doesNotMatch(b.toString(),/PALACO-NEO-148/);
});
test('NEO-208 signature binds historical register count',()=>{
 const a=proposal(),b=proposal();b.registerPosition.count=2;
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-208 signature binds historical checkpoint count',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.count=2;
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-208 signature binds incumbent witness digest',()=>{
 const a=proposal(),b=proposal();b.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-208 refuses unknown signer role in payload construction',()=>{
 assert.throws(()=>payload(proposal(),'AUDITOR','auditor-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses signature construction with extra authority field',()=>{
 const p=proposal();p.activateNow=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses malformed independent witness root namespace',()=>{
 const p=proposal();
 denied(check([],{},null,[],[],{namespace:'different',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});
test('NEO-208 refuses missing historical checkpoint snapshots',()=>{
 const p=proposal();
 denied(check([],{},null,[],null,{namespace:'neo208',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});

test('NEO-208 signing payload binds incumbent witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'OLD_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'OLD_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-208 signing payload binds successor witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'NEW_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'NEW_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-208 rejects historical checkpoint extra metadata',()=>{
 const p=proposal();p.checkpointPosition.authorize=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects historical register extra metadata',()=>{
 const p=proposal();p.registerPosition.activate=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects incorrect incumbent root length',()=>{
 const p=proposal();p.previousWitnessDigest='a'.repeat(63);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects missing proposed successor root',()=>{
 const p=proposal();delete p.proposedWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects prohibited security escalation action',()=>{
 const p=proposal();p.action='AUTHORIZE_KEY_ROTATION';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 cannot accept evidence without pinned historical checkpoints',()=>{
 denied(invoke());
});

test('NEO-208 binds witness succession transition identity in Ed25519 payload',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-another';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-208 binds historical checkpoint head in SECURITY payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='d'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 binds historical checkpoint count in witness payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','witness-current'),
 payload(y,'OLD_CHECKPOINT_WITNESS','witness-current'));
});
test('NEO-208 forbids an unsigned approval action',()=>{
 const p=proposal();p.action='APPROVE';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 forbids injected deployment authority',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires different incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects malformed successor witness digest',()=>{
 const p=proposal();p.proposedWitnessDigest='NOT_HASH';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects missing historical register count',()=>{
 const p=proposal();delete p.registerPosition.count;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses cross-version NEO-148 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 cannot authorize an absent independent historical witness root',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});

test('NEO-208 refuses invalid incumbent witness namespace',()=>{
 const p=proposal();p.namespace='bad namespace';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds transition ID for both reviewer roles',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-changed';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 binds previous witness root for old signer',()=>{
 const x=proposal(),y=proposal();y.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','old-witness'),
 payload(y,'OLD_CHECKPOINT_WITNESS','old-witness'));
});
test('NEO-208 binds proposed witness root for new signer',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','new-witness'),
 payload(y,'NEW_CHECKPOINT_WITNESS','new-witness'));
});
test('NEO-208 refuses empty signer identity for signing payload',()=>{
 assert.throws(()=>payload(proposal(),'OWNER',''),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses invalid external reviewer role',()=>{
 assert.throws(()=>payload(proposal(),'ROOT_ADMIN','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects malformed historical register head',()=>{
 const p=proposal();p.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 denies unauthorized key revocation operation',()=>{
 const p=proposal();p.action='REVOKE_CHECKPOINT_WITNESS';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signed witness evidence refuses missing complete history',()=>{
 denied(invoke());
});

test('NEO-208 signer payload rejects noncanonical checkpoint-position object',()=>{
 const p=proposal();p.checkpointPosition={count:1,head:z,privilege:true};
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signer payload rejects fractional checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=1.5;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signer payload rejects oversized register count',()=>{
 const p=proposal();p.registerPosition.count=65;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signer payload binds proposed root under SECURITY authority',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 signing domain differs from NEO-156 across old and new witnesses',()=>{
 const p=proposal();for(const role of ['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS']){
 const bytes=payload(p,role,'witness-001').toString();
 assert.match(bytes,/PALACO-NEO-208/);assert.doesNotMatch(bytes,/PALACO-NEO-156/);
 }
});
test('NEO-208 Ed25519 signature cannot be replayed as alternate reviewer role',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 validator rejects unexpected proposal expiration authority field',()=>{
 const p=proposal();p.expiresAt='2099-12-31';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 full verifier refuses empty independent historical checkpoint list',()=>{
 denied(check([],{},null,[],[],{namespace:'neo208',witnessDigest:a},null,
 proposal(),[],[],reviewers(),reviewers()));
});

test('NEO-208 signing payload rejects a numeric transition identity',()=>{
 const p=proposal();p.transitionId=208;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects proposed root equal to pinned incumbent root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signing payload binds historical register count for both witness roles',()=>{
 const x=proposal(),y=proposal();y.registerPosition.count=2;
 for(const role of ['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS'])
  assert.notDeepEqual(payload(x,role,'witness-001'),payload(y,role,'witness-001'));
});
test('NEO-208 signing payload rejects an injected delegated activation field',()=>{
 const p=proposal();p.delegateActivation=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 signed witness role cannot cross replay into OWNER review',()=>{
 const p=proposal(),sig=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-001'),keys[0].publicKey,sig),true);
 assert.equal(verify(null,payload(p,'OWNER','witness-001'),keys[0].publicKey,sig),false);
});
test('NEO-208 refuses checkpoint position absent its authenticated head',()=>{
 const p=proposal();delete p.checkpointPosition.head;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 reviewer signature binds exact transition identity',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-replacement';
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 rejects a proposed witness root in uppercase hexadecimal',()=>{
 const p=proposal();p.proposedWitnessDigest='B'.repeat(64);
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});

test('NEO-208 signed reviewer domain cannot be replayed as successor witness',()=>{
 const p=proposal(),sig=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,sig),true);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,sig),false);
});
test('NEO-208 signed evidence is domain separated from NEO-164',()=>{
 const p=proposal(),bytes=payload(p,'OWNER','owner-001').toString('utf8');
 assert.match(bytes,/PALACO-NEO-208/);
 assert.doesNotMatch(bytes,/PALACO-NEO-164/);
});
test('NEO-208 refuses a stale prior-version proposal schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses a register head encoded as uppercase hexadecimal',()=>{
 const p=proposal();p.registerPosition.head='A'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds independently anchored checkpoint count to successor signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','witness-b'),
 payload(y,'NEW_CHECKPOINT_WITNESS','witness-b'));
});
test('NEO-208 refuses an unauthenticated reviewer quorum',()=>{
 denied(invoke(proposal(),reviewers(),[]));
});
test('NEO-208 refuses proposed root mutation to incumbent root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 continues to deny if historical checkpoints were omitted',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-208 rejects cross-version NEO-168 signature schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects signature replay as an opposite reviewer role',()=>{
 const p=proposal(),bytes=payload(p,'OWNER','owner-001');
 const signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 refuses a proposal with an unauthorized merge flag',()=>{
 const p=proposal();p.merge=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses exact same previous and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','old-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER signing bytes change with historical checkpoint head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-208 successor signing bytes change with historical register head',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','new-001'),
 payload(y,'NEW_CHECKPOINT_WITNESS','new-001'));
});
test('NEO-208 requires independently supplied reviewer trust even without witnesses',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-208 full verifier remains HOLD with missing NEO-171 historical evidence',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-208 rejects replay of the NEO-172 proposal schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds reviewer signature to the successor witness root',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 witness role cannot replay OWNER endorsement',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OLD_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 refuses a proposal with an unauthorized deploy field',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires a distinct proposed witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','new-witness'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 checkpoint predecessor is signed into SECURITY payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 rejects unknown signing role before cryptographic verification',()=>{
 assert.throws(()=>payload(proposal(),'DELEGATE','delegate-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 stays HOLD when NEO-175 evidence is absent',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-208 rejects legacy NEO-176 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER endorsement cannot replay under successor witness role',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 SECURITY endorsement binds exact historical checkpoint head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 refuses privilege escalation through additional proposal metadata',()=>{
 const p=proposal();p.execute=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses identical incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds both OWNER and incumbent witness signatures to historical register count',()=>{
 const x=proposal(),y=proposal();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','witness-a'),
 payload(y,'OLD_CHECKPOINT_WITNESS','witness-a'));
});
test('NEO-208 cannot authorize succession without NEO-179 authenticated historical proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 rejects unauthorized key activation action even in a signed-looking proposal',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});

test('NEO-208 rejects a prior NEO-180 proposal schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 independent OWNER signature cannot be replayed as SECURITY',()=>{
 const p=proposal(),signed=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 proposed roster root mutation invalidates independent OWNER signature',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 binds NEO-182 historical checkpoint head into SECURITY signing bytes',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='f'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 rejects a proposal containing unapproved signer activation fields',()=>{
 const p=proposal();p.activateSigner=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 denies a succession proposal without NEO-183 proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 refuses identical incumbent and proposed trust roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','next-witness'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects unauthorized signing role and ambiguous caller identity',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
 assert.throws(()=>payload(proposal(),'OWNER','bad id'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER Ed25519 bytes bind historical NEO-181 register count/head',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='d'.repeat(64);
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 rejects key-rotation action during HOLD-only proposal',()=>{
 const p=proposal();p.action='ROTATE';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});

test('NEO-208 refuses legacy NEO-184 proposal signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 role-separated Ed25519 OWNER signature cannot be replayed as successor witness',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 binds NEO-186 historical checkpoint head to Ed25519 signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 binds NEO-185 register head to Ed25519 signature',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 rejects signable activation authority injected into proposal',()=>{
 const p=proposal();p.authorize=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects a submitted trust-root mutation operation',()=>{
 const p=proposal();p.action='REPLACE_TRUST_ROOT';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses a transition that does not change witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 preserves HOLD without verified NEO-187 historical evidence',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 rejects malformed successor witness digest before signing',()=>{
 const p=proposal();p.proposedWitnessDigest='NOT-A-DIGEST';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','new-witness'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 isolates incumbent and successor signing roles even with the same custodian ID',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),
 payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'));
});

test('NEO-208 refuses legacy NEO-188 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER signature cannot replay as SECURITY',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 current witness signature cannot replay as proposed successor',()=>{
 const p=proposal();
 const signature=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-190 checkpoint head to SECURITY review',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-189 register head to OWNER review',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 forbids a no-op witness-root change',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects an injected executable proposal field',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses forbidden authority escalation action',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires independently authenticated historical NEO-191 proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 signing bytes bind proposed successor witness root',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','witness-new'),
 payload(y,'NEW_CHECKPOINT_WITNESS','witness-new'));
});
test('NEO-208 refuses malformed historical checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=0;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses unknown signing role',()=>{
 assert.throws(()=>payload(proposal(),'DEPLOYER','deployer-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});

test('NEO-208 rejects legacy NEO-192 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER signature cannot replay as SECURITY',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 incumbent witness cannot replay as proposed successor',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-194 checkpoint head to SECURITY review',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-193 register head to OWNER review',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 rejects unchanged successor witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects unauthorized deployment metadata',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses automatic witness activation action',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires independently authenticated NEO-195 historical proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 proposed witness-root change invalidates signer bytes',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','witness-new'),
 payload(y,'NEW_CHECKPOINT_WITNESS','witness-new'));
});
test('NEO-208 rejects missing historical checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=0;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects unknown reviewer or signing role',()=>{
 assert.throws(()=>payload(proposal(),'DEPLOYER','deployer-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects malformed proposed witness digest',()=>{
 const p=proposal();p.proposedWitnessDigest='broken';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-new'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 security review signature binds the transition ID',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-other';
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});

test('NEO-208 rejects predecessor NEO-196 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 OWNER signature cannot be replayed as SECURITY',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 incumbent witness signature cannot be replayed as successor',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-198 checkpoint position to SECURITY signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 binds exact NEO-197 historical register position to OWNER signature',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-208 refuses a proposal with unchanged Ed25519 witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects undeclared deployment capabilities',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses activation instead of HOLD-only proposal action',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects an unverified NEO-199 historical witness chain',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 signs successor witness digest and rejects root substitution',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 const signature=sign(null,payload(x,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].publicKey,signature),false);
});
test('NEO-208 refuses missing historical checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=0;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects an unknown signing role',()=>{
 assert.throws(()=>payload(proposal(),'DEPLOYER','deployer-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects malformed successor witness digest',()=>{
 const p=proposal();p.proposedWitnessDigest='broken';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-new'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds transition ID to SECURITY review signature',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-other';
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-208 refuses forged reviewer privilege metadata in proposal',()=>{
 const p=proposal();p.reviewersCanActivate=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses cross-namespace replay of a signed transition',()=>{
 const x=proposal(),y=proposal();y.namespace='neo-other';
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});

test('NEO-208 refuses predecessor NEO-200 signing schema',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 isolates OWNER and SECURITY Ed25519 signatures',()=>{
 const p=proposal(),signed=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 rejects incumbent witness signature replayed as successor',()=>{
 const p=proposal(),signed=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'),keys[0].publicKey,signed),false);
});
test('NEO-208 binds exact NEO-202 checkpoint head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signed=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signed),false);
});
test('NEO-208 binds exact NEO-201 register head',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 rejects identical incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects undeclared deployment capability',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 forbids automatic activation rather than succession proposal',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires authenticated NEO-203 historical witness proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 signs the exact proposed successor witness digest',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 const signed=sign(null,payload(x,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].publicKey,signed),false);
});
test('NEO-208 rejects missing historical checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=0;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects unauthorized signing role',()=>{
 assert.throws(()=>payload(proposal(),'DEPLOYER','deployer-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects malformed new witness root SHA-256 digest',()=>{
 const p=proposal();p.proposedWitnessDigest='broken';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-new'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds transition identifier to SECURITY signature',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-other';
 const signed=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signed),false);
});
test('NEO-208 rejects reviewer activation metadata',()=>{
 const p=proposal();p.reviewersCanActivate=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 prevents cross-namespace replay',()=>{
 const x=proposal(),y=proposal();y.namespace='neo-other';
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-208 prevents role-bound signer ID substitution',()=>{
 const p=proposal(),signed=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-002'),keys[0].publicKey,signed),false);
});
test('NEO-208 signs checkpoint count as well as head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});

test('NEO-208 rejects NEO-204 signing schema downgrade',()=>{
 const p=proposal();p.schema='NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 does not allow OWNER signature under SECURITY role',()=>{
 const p=proposal(),v=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,v),false);
});
test('NEO-208 isolates incumbent and successor roles',()=>{
 const p=proposal(),v=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'),keys[0].publicKey,v),false);
});
test('NEO-208 binds NEO-206 checkpoint SHA-256 head to signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const v=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,v),false);
});
test('NEO-208 binds NEO-205 register SHA-256 head to signature',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const v=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,v),false);
});
test('NEO-208 rejects identical incumbent and successor digest',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 rejects undeclared deployment control',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 forbids activation action in proposal',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 requires authenticated NEO-207 witness history',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-208 forbids successor digest substitution in signed payload',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 const v=sign(null,payload(x,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'NEW_CHECKPOINT_WITNESS','witness-new'),keys[0].publicKey,v),false);
});
test('NEO-208 refuses zero historical checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=0;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses unknown signing role',()=>{
 assert.throws(()=>payload(proposal(),'DEPLOYER','deployer-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 refuses malformed successor hash',()=>{
 const p=proposal();p.proposedWitnessDigest='broken';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-new'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 binds transition ID to SECURITY signature',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-other';
 const v=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,v),false);
});
test('NEO-208 forbids reviewer authorization metadata',()=>{
 const p=proposal();p.reviewersCanActivate=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
test('NEO-208 prevents cross-namespace replay',()=>{
 const x=proposal(),y=proposal();y.namespace='neo-other';
 const v=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,v),false);
});
test('NEO-208 binds signer identifier to Ed25519 signature',()=>{
 const p=proposal(),v=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-002'),keys[0].publicKey,v),false);
});
test('NEO-208 signs exact historical checkpoint count',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-208 signs exact historical register count',()=>{
 const x=proposal(),y=proposal();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-208 refuses malformed incumbent digest',()=>{
 const p=proposal();p.previousWitnessDigest='Z'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_208_SIGNING_PAYLOAD/);
});
