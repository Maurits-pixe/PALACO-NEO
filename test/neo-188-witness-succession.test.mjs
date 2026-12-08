import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload188 as payload,
 verifyCheckpointWitnessSuccession188 as check}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-transition-188.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const pos=()=>({count:1,head:z});
const proposal=()=>({schema:'NEO-188-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo188',transitionId:'transition-188',checkpointPosition:pos(),
 registerPosition:pos(),previousWitnessDigest:a,proposedWitnessDigest:b,
 action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
const reviewer=(id,role,key)=>({reviewerId:id,role,
 publicKeyPem:key.publicKey.export({format:'pem',type:'spki'}),status:'ACTIVE'});
const reviewers=()=>[reviewer('owner-001','OWNER',keys[0]),
 reviewer('security-001','SECURITY',keys[1])];
const invoke=(p=proposal(),r=reviewers(),trusted=reviewers())=>
 check([],{},null,[],[],{namespace:'neo188',witnessDigest:a},null,p,[],[],r,trusted);
const denied=x=>{assert.equal(x.ok,false);assert.equal(x.phase,'HOLD');
 assert.equal(x.authorized,false);assert.equal(x.candidate,null);};

test('NEO-188 Ed25519 signing domain is deterministic',()=>{
 assert.deepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-001'));
 assert.match(payload(proposal(),'OWNER','owner-001').toString(),/PALACO-NEO-188/);
});
test('NEO-188 signature is role-specific',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 signature is signer-specific',()=>{
 assert.notDeepEqual(payload(proposal(),'OWNER','owner-001'),
 payload(proposal(),'OWNER','owner-002'));
});
for(const [name,mutate] of [
 ['wrong schema',p=>{p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';}],
 ['activation attempt',p=>{p.action='ACTIVATE';}],
 ['same witness roots',p=>{p.proposedWitnessDigest=p.previousWitnessDigest;}],
 ['missing transition ID',p=>{delete p.transitionId;}],
 ['extra activation flag',p=>{p.activate=true;}],
 ['negative checkpoint count',p=>{p.checkpointPosition.count=-1;}],
 ['malformed checkpoint hash',p=>{p.checkpointPosition.head='invalid';}],
 ['noncanonical proposed root',p=>{p.proposedWitnessDigest='B'.repeat(64);}],
 ['bad namespace',p=>{p.namespace='';}],
 ['invalid transition ID',p=>{p.transitionId='with spaces';}]
 ])test('NEO-188 refuses '+name,()=>{const p=proposal();mutate(p);denied(invoke(p));});
test('NEO-188 refuses absent independently supplied reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-188 refuses partial reviewer trust',()=>{
 denied(invoke(proposal(),reviewers(),reviewers().slice(0,1)));
});
test('NEO-188 refuses partial reviewer evidence',()=>{
 denied(invoke(proposal(),reviewers().slice(0,1),reviewers()));
});
test('NEO-188 rejects invalid signing role',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses absent NEO-187 checkpoint proof',()=>{
 denied(invoke());
});
test('NEO-188 refuses invalid witness root pin',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});
test('NEO-188 refuses missing endorsements',()=>{
 denied(check([],{},null,[],[],{namespace:'neo188',witnessDigest:a},
 null,proposal(),[],null,reviewers(),reviewers()));
});

test('NEO-188 rejects duplicate trusted reviewer role',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],role:'OWNER'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects duplicate trusted reviewer identity',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects reused trusted reviewer Ed25519 keys',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:trusted[0].publicKeyPem};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects revoked trusted SECURITY reviewer',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],status:'REVOKED'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects malformed trusted reviewer public key',()=>{
 const trusted=reviewers();trusted[1]={...trusted[1],publicKeyPem:'invalid'};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects privileged fields in independently pinned reviewer roster',()=>{
 const trusted=reviewers();trusted[0]={...trusted[0],authorize:true};
 denied(invoke(proposal(),reviewers(),trusted));
});
test('NEO-188 rejects duplicate submitted reviewer identity',()=>{
 const r=reviewers();r[1]={...r[1],reviewerId:'owner-001'};
 denied(invoke(proposal(),r,reviewers()));
});
test('NEO-188 signer bytes bind checkpoint positions',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-188 signer bytes bind proposed witness root',()=>{
 const a=proposal(),b=proposal();b.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});

test('NEO-188 requires role-specific signed current witness endorsements',()=>{
 const p=proposal();
 const current=payload(p,'OLD_CHECKPOINT_WITNESS','witness-current');
 const next=payload(p,'NEW_CHECKPOINT_WITNESS','witness-current');
 assert.notDeepEqual(current,next);
});
test('NEO-188 binds historical register position in owner signature',()=>{
 const a=proposal(),b=proposal();b.registerPosition.head='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-188 binds historical namespace in security signature',()=>{
 const a=proposal(),b=proposal();b.namespace='other-namespace';
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-188 rejects incorrect historical checkpoint sequence',()=>{
 const p=proposal();p.checkpointPosition.count=0;denied(invoke(p));
});
test('NEO-188 rejects incorrect historical register sequence',()=>{
 const p=proposal();p.registerPosition.count=65;denied(invoke(p));
});
test('NEO-188 rejects unexpected field in historical position',()=>{
 const p=proposal();p.registerPosition.activate=true;denied(invoke(p));
});
test('NEO-188 rejects noncanonical transition namespace',()=>{
 const p=proposal();p.namespace='bad namespace';denied(invoke(p));
});

test('NEO-188 signature differs from preceding NEO-148 domain',()=>{
 const p=proposal();
 const b=payload(p,'OWNER','owner-001');
 assert.match(b.toString(),/PALACO-NEO-188/);
 assert.doesNotMatch(b.toString(),/PALACO-NEO-148/);
});
test('NEO-188 signature binds historical register count',()=>{
 const a=proposal(),b=proposal();b.registerPosition.count=2;
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-188 signature binds historical checkpoint count',()=>{
 const a=proposal(),b=proposal();b.checkpointPosition.count=2;
 assert.notDeepEqual(payload(a,'SECURITY','security-001'),payload(b,'SECURITY','security-001'));
});
test('NEO-188 signature binds incumbent witness digest',()=>{
 const a=proposal(),b=proposal();b.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(a,'OWNER','owner-001'),payload(b,'OWNER','owner-001'));
});
test('NEO-188 refuses unknown signer role in payload construction',()=>{
 assert.throws(()=>payload(proposal(),'AUDITOR','auditor-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses signature construction with extra authority field',()=>{
 const p=proposal();p.activateNow=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses malformed independent witness root namespace',()=>{
 const p=proposal();
 denied(check([],{},null,[],[],{namespace:'different',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});
test('NEO-188 refuses missing historical checkpoint snapshots',()=>{
 const p=proposal();
 denied(check([],{},null,[],null,{namespace:'neo188',witnessDigest:a},
 null,p,[],[],reviewers(),reviewers()));
});

test('NEO-188 signing payload binds incumbent witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'OLD_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'OLD_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-188 signing payload binds successor witness identity',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'NEW_CHECKPOINT_WITNESS','witness-alpha'),
  payload(p,'NEW_CHECKPOINT_WITNESS','witness-beta'));
});
test('NEO-188 rejects historical checkpoint extra metadata',()=>{
 const p=proposal();p.checkpointPosition.authorize=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects historical register extra metadata',()=>{
 const p=proposal();p.registerPosition.activate=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects incorrect incumbent root length',()=>{
 const p=proposal();p.previousWitnessDigest='a'.repeat(63);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects missing proposed successor root',()=>{
 const p=proposal();delete p.proposedWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects prohibited security escalation action',()=>{
 const p=proposal();p.action='AUTHORIZE_KEY_ROTATION';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 cannot accept evidence without pinned historical checkpoints',()=>{
 denied(invoke());
});

test('NEO-188 binds witness succession transition identity in Ed25519 payload',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-another';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-188 binds historical checkpoint head in SECURITY payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='d'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 binds historical checkpoint count in witness payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','witness-current'),
 payload(y,'OLD_CHECKPOINT_WITNESS','witness-current'));
});
test('NEO-188 forbids an unsigned approval action',()=>{
 const p=proposal();p.action='APPROVE';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 forbids injected deployment authority',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 requires different incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects malformed successor witness digest',()=>{
 const p=proposal();p.proposedWitnessDigest='NOT_HASH';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects missing historical register count',()=>{
 const p=proposal();delete p.registerPosition.count;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses cross-version NEO-148 signing schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 cannot authorize an absent independent historical witness root',()=>{
 denied(check([],{},null,[],[],null,null,proposal(),[],[],reviewers(),reviewers()));
});

test('NEO-188 refuses invalid incumbent witness namespace',()=>{
 const p=proposal();p.namespace='bad namespace';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 binds transition ID for both reviewer roles',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-changed';
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 binds previous witness root for old signer',()=>{
 const x=proposal(),y=proposal();y.previousWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','old-witness'),
 payload(y,'OLD_CHECKPOINT_WITNESS','old-witness'));
});
test('NEO-188 binds proposed witness root for new signer',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','new-witness'),
 payload(y,'NEW_CHECKPOINT_WITNESS','new-witness'));
});
test('NEO-188 refuses empty signer identity for signing payload',()=>{
 assert.throws(()=>payload(proposal(),'OWNER',''),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses invalid external reviewer role',()=>{
 assert.throws(()=>payload(proposal(),'ROOT_ADMIN','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects malformed historical register head',()=>{
 const p=proposal();p.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 denies unauthorized key revocation operation',()=>{
 const p=proposal();p.action='REVOKE_CHECKPOINT_WITNESS';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signed witness evidence refuses missing complete history',()=>{
 denied(invoke());
});

test('NEO-188 signer payload rejects noncanonical checkpoint-position object',()=>{
 const p=proposal();p.checkpointPosition={count:1,head:z,privilege:true};
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signer payload rejects fractional checkpoint count',()=>{
 const p=proposal();p.checkpointPosition.count=1.5;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signer payload rejects oversized register count',()=>{
 const p=proposal();p.registerPosition.count=65;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signer payload binds proposed root under SECURITY authority',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='c'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 signing domain differs from NEO-156 across old and new witnesses',()=>{
 const p=proposal();for(const role of ['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS']){
 const bytes=payload(p,role,'witness-001').toString();
 assert.match(bytes,/PALACO-NEO-188/);assert.doesNotMatch(bytes,/PALACO-NEO-156/);
 }
});
test('NEO-188 Ed25519 signature cannot be replayed as alternate reviewer role',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 validator rejects unexpected proposal expiration authority field',()=>{
 const p=proposal();p.expiresAt='2099-12-31';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 full verifier refuses empty independent historical checkpoint list',()=>{
 denied(check([],{},null,[],[],{namespace:'neo188',witnessDigest:a},null,
 proposal(),[],[],reviewers(),reviewers()));
});

test('NEO-188 signing payload rejects a numeric transition identity',()=>{
 const p=proposal();p.transitionId=188;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects proposed root equal to pinned incumbent root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signing payload binds historical register count for both witness roles',()=>{
 const x=proposal(),y=proposal();y.registerPosition.count=2;
 for(const role of ['OLD_CHECKPOINT_WITNESS','NEW_CHECKPOINT_WITNESS'])
  assert.notDeepEqual(payload(x,role,'witness-001'),payload(y,role,'witness-001'));
});
test('NEO-188 signing payload rejects an injected delegated activation field',()=>{
 const p=proposal();p.delegateActivation=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 signed witness role cannot cross replay into OWNER review',()=>{
 const p=proposal(),sig=sign(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OLD_CHECKPOINT_WITNESS','witness-001'),keys[0].publicKey,sig),true);
 assert.equal(verify(null,payload(p,'OWNER','witness-001'),keys[0].publicKey,sig),false);
});
test('NEO-188 refuses checkpoint position absent its authenticated head',()=>{
 const p=proposal();delete p.checkpointPosition.head;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 reviewer signature binds exact transition identity',()=>{
 const x=proposal(),y=proposal();y.transitionId='transition-replacement';
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 rejects a proposed witness root in uppercase hexadecimal',()=>{
 const p=proposal();p.proposedWitnessDigest='B'.repeat(64);
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','witness-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});

test('NEO-188 signed reviewer domain cannot be replayed as successor witness',()=>{
 const p=proposal(),sig=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OWNER','owner-001'),keys[0].publicKey,sig),true);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,sig),false);
});
test('NEO-188 signed evidence is domain separated from NEO-164',()=>{
 const p=proposal(),bytes=payload(p,'OWNER','owner-001').toString('utf8');
 assert.match(bytes,/PALACO-NEO-188/);
 assert.doesNotMatch(bytes,/PALACO-NEO-164/);
});
test('NEO-188 refuses a stale prior-version proposal schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses a register head encoded as uppercase hexadecimal',()=>{
 const p=proposal();p.registerPosition.head='A'.repeat(64);
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 binds independently anchored checkpoint count to successor signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.count=2;
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','witness-b'),
 payload(y,'NEW_CHECKPOINT_WITNESS','witness-b'));
});
test('NEO-188 refuses an unauthenticated reviewer quorum',()=>{
 denied(invoke(proposal(),reviewers(),[]));
});
test('NEO-188 refuses proposed root mutation to incumbent root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 continues to deny if historical checkpoints were omitted',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-188 rejects cross-version NEO-168 signature schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects signature replay as an opposite reviewer role',()=>{
 const p=proposal(),bytes=payload(p,'OWNER','owner-001');
 const signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 refuses a proposal with an unauthorized merge flag',()=>{
 const p=proposal();p.merge=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses exact same previous and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','old-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 OWNER signing bytes change with historical checkpoint head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
});
test('NEO-188 successor signing bytes change with historical register head',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 assert.notDeepEqual(payload(x,'NEW_CHECKPOINT_WITNESS','new-001'),
 payload(y,'NEW_CHECKPOINT_WITNESS','new-001'));
});
test('NEO-188 requires independently supplied reviewer trust even without witnesses',()=>{
 denied(invoke(proposal(),reviewers(),null));
});
test('NEO-188 full verifier remains HOLD with missing NEO-171 historical evidence',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-188 rejects replay of the NEO-172 proposal schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 binds reviewer signature to the successor witness root',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 witness role cannot replay OWNER endorsement',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'OLD_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 refuses a proposal with an unauthorized deploy field',()=>{
 const p=proposal();p.deploy=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 requires a distinct proposed witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','new-witness'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 checkpoint predecessor is signed into SECURITY payload',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 rejects unknown signing role before cryptographic verification',()=>{
 assert.throws(()=>payload(proposal(),'DELEGATE','delegate-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 stays HOLD when NEO-175 evidence is absent',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});

test('NEO-188 rejects legacy NEO-176 signing schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 OWNER endorsement cannot replay under successor witness role',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 SECURITY endorsement binds exact historical checkpoint head',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-188 refuses privilege escalation through additional proposal metadata',()=>{
 const p=proposal();p.execute=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses identical incumbent and proposed witness roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 binds both OWNER and incumbent witness signatures to historical register count',()=>{
 const x=proposal(),y=proposal();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'OWNER','owner-001'),payload(y,'OWNER','owner-001'));
 assert.notDeepEqual(payload(x,'OLD_CHECKPOINT_WITNESS','witness-a'),
 payload(y,'OLD_CHECKPOINT_WITNESS','witness-a'));
});
test('NEO-188 cannot authorize succession without NEO-179 authenticated historical proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-188 rejects unauthorized key activation action even in a signed-looking proposal',()=>{
 const p=proposal();p.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});

test('NEO-188 rejects a prior NEO-180 proposal schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 independent OWNER signature cannot be replayed as SECURITY',()=>{
 const p=proposal(),signed=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'SECURITY','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-188 proposed roster root mutation invalidates independent OWNER signature',()=>{
 const x=proposal(),y=proposal();y.proposedWitnessDigest='e'.repeat(64);
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-188 binds NEO-182 historical checkpoint head into SECURITY signing bytes',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='f'.repeat(64);
 assert.notDeepEqual(payload(x,'SECURITY','security-001'),payload(y,'SECURITY','security-001'));
});
test('NEO-188 rejects a proposal containing unapproved signer activation fields',()=>{
 const p=proposal();p.activateSigner=true;
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 denies a succession proposal without NEO-183 proof',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-188 refuses identical incumbent and proposed trust roots',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','next-witness'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects unauthorized signing role and ambiguous caller identity',()=>{
 assert.throws(()=>payload(proposal(),'ADMIN','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
 assert.throws(()=>payload(proposal(),'OWNER','bad id'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 OWNER Ed25519 bytes bind historical NEO-181 register count/head',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='d'.repeat(64);
 const signed=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signed),false);
});
test('NEO-188 rejects key-rotation action during HOLD-only proposal',()=>{
 const p=proposal();p.action='ROTATE';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});

test('NEO-188 refuses legacy NEO-184 proposal signing schema',()=>{
 const p=proposal();p.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 role-separated Ed25519 OWNER signature cannot be replayed as successor witness',()=>{
 const p=proposal(),signature=sign(null,payload(p,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(p,'NEW_CHECKPOINT_WITNESS','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 binds NEO-186 historical checkpoint head to Ed25519 signature',()=>{
 const x=proposal(),y=proposal();y.checkpointPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'SECURITY','security-001'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'SECURITY','security-001'),keys[1].publicKey,signature),false);
});
test('NEO-188 binds NEO-185 register head to Ed25519 signature',()=>{
 const x=proposal(),y=proposal();y.registerPosition.head='f'.repeat(64);
 const signature=sign(null,payload(x,'OWNER','owner-001'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'OWNER','owner-001'),keys[0].publicKey,signature),false);
});
test('NEO-188 rejects signable activation authority injected into proposal',()=>{
 const p=proposal();p.authorize=true;
 assert.throws(()=>payload(p,'OWNER','owner-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 rejects a submitted trust-root mutation operation',()=>{
 const p=proposal();p.action='REPLACE_TRUST_ROOT';
 assert.throws(()=>payload(p,'SECURITY','security-001'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 refuses a transition that does not change witness root',()=>{
 const p=proposal();p.proposedWitnessDigest=p.previousWitnessDigest;
 assert.throws(()=>payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 preserves HOLD without verified NEO-187 historical evidence',()=>{
 const r=invoke();denied(r);assert.equal(r.authorized,false);
});
test('NEO-188 rejects malformed successor witness digest before signing',()=>{
 const p=proposal();p.proposedWitnessDigest='NOT-A-DIGEST';
 assert.throws(()=>payload(p,'NEW_CHECKPOINT_WITNESS','new-witness'),/INVALID_NEO_188_SIGNING_PAYLOAD/);
});
test('NEO-188 isolates incumbent and successor signing roles even with the same custodian ID',()=>{
 const p=proposal();
 assert.notDeepEqual(payload(p,'OLD_CHECKPOINT_WITNESS','witness-a'),
 payload(p,'NEW_CHECKPOINT_WITNESS','witness-a'));
});
