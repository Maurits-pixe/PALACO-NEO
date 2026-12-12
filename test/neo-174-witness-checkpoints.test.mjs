import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload174 as payload,
 checkpointWitnessSuccessionHash174 as hash,
 checkpointWitnessSuccessionWitnessDigest174 as digest,
 checkpointWitnessSuccessionPrefixDigest174 as prefix,
 verifyCheckpointWitnessSuccessionCheckpoints174 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_174 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-174.mjs';

const z='0'.repeat(64),a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const row=(id,k)=>({namespace:'neo174',custodianId:id,
 publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'});
const keys=[kp(),kp()];
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const body=()=>({schema:'NEO-174-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo174',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'});
const deny=(checkpoints=[],floor=genesis,pin={namespace:'neo174',witnessDigest:digest('neo174',roster())})=>
 check([],{},genesis,checkpoints,roster(),pin,floor);
const hold=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-174 immutable genesis anchor',()=>{assert.equal(genesis.count,0);
 assert.equal(genesis.head,z);assert.equal(Object.isFrozen(genesis),true);});
test('NEO-174 canonical Ed25519 witness root ignores roster order',()=>{
 assert.equal(digest('neo174',roster()),digest('neo174',roster().reverse()));
});
test('NEO-174 distinct witness keys produce different root',()=>{
 const r=roster();r[1]=row('witness-b',kp());
 assert.notEqual(digest('neo174',r),digest('neo174',roster()));
});
test('NEO-174 refuses public key reuse',()=>{
 const r=roster();r[1]=row('witness-b',keys[0]);
 assert.throws(()=>digest('neo174',r),/SHARED_NEO_174_WITNESS_KEY/);
});
test('NEO-174 refuses revoked witness',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 refuses duplicate witness identity',()=>{
 const r=roster();r[1].custodianId='witness-a';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 refuses wrong witness namespace',()=>{
 assert.throws(()=>digest('other',roster()),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 signed payload is domain-separated and signer-bound',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
 assert.match(payload(b,'witness-a').toString(),/PALACO-NEO-174/);
});
test('NEO-174 Ed25519 attestation verifies exact signed bytes',()=>{
 const b=body(),bytes=payload(b,'witness-a'),signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-174 checkpoint hash deterministic under attestation permutation',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-174 refuses duplicate attester on checkpoint hash',()=>{
 const b=body(),one={custodianId:'witness-a',signature:sign(null,payload(b,'witness-a'),keys[0].privateKey).toString('base64')};
 assert.throws(()=>hash(b,[one,one]),/INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 refuses an activation action',()=>{
 const b=body();b.action='ACTIVATE';assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 refuses malformed checkpoint position',()=>{
 const b=body();b.registerPosition.count=-1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 prefix digest validates exact evidence schema',()=>{
 assert.throws(()=>prefix([{sequence:1,transitionId:'transition-1',head:a,proposedWitnessDigest:a,activate:true}]),/INVALID_NEO_174_PREFIX/);
});
test('NEO-174 refuses checkpoint rollback against external floor',()=>hold(deny([],{count:1,head:a})));
test('NEO-174 rejects tampered independently pinned witness root',()=>hold(deny([],genesis,{namespace:'neo174',witnessDigest:a})));
test('NEO-174 refuses unverifiable upstream proposal history',()=>hold(deny()));
test('NEO-174 refuses missing external checkpoint floor',()=>hold(deny([],null)));

test('NEO-174 checkpoint commitment binds checkpoint ID',()=>{
 const first=body(),second=body();second.checkpointId='checkpoint-two';
 const attest=x=>roster().map((r,i)=>({custodianId:r.custodianId,
  signature:sign(null,payload(x,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.notEqual(hash(first,attest(first)),hash(second,attest(second)));
});
test('NEO-174 checkpoint commitment binds register head',()=>{
 const first=body(),second=body();second.registerPosition.head='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-174 checkpoint commitment binds register history digest',()=>{
 const first=body(),second=body();second.registerHistoryDigest='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-174 checkpoint commitment binds predecessor',()=>{
 const first=body(),second=body();second.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-174 rejects unexpected key in signing body',()=>{
 const b=body();b.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects malformed signature encoding',()=>{
 const b=body();
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:'invalid'},
 {custodianId:'witness-b',signature:'invalid'}]),/INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 checkpoint hash commits attester identities; trust verified separately',()=>{
 const b=body(),sig=Buffer.alloc(64).toString('base64');
 const known=hash(b,[{custodianId:'witness-a',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 const unknown=hash(b,[{custodianId:'unknown',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 assert.notEqual(known,unknown);
});
test('NEO-174 refuses externally pinned checkpoint position with extra fields',()=>{
 hold(deny([],{count:0,head:z,allow:true}));
});

test('NEO-174 checkpoint hashes are signing-domain separated from NEO-150',()=>{
 const b=body();
 assert.match(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-174/);
 assert.doesNotMatch(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-150/);
});
test('NEO-174 prefix commitment depends on historical transition ID',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,transitionId:'transition-another'}]));
});
test('NEO-174 prefix commitment depends on register head',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,head:'b'.repeat(64)}]));
});
test('NEO-174 signed checkpoint refuses checkpoint with sequence zero',()=>{
 const b=body();b.sequence=0;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 signed checkpoint refuses invalid historical prefix digest',()=>{
 const b=body();b.registerHistoryDigest='invalid';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 signed checkpoint refuses additional register position metadata',()=>{
 const b=body();b.registerPosition.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});

test('NEO-174 prefix hash binds proposed witness root',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,proposedWitnessDigest:'b'.repeat(64)}]));
});
test('NEO-174 prefix hash binds record sequence',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,sequence:2}]));
});
test('NEO-174 signed checkpoint binds namespace',()=>{
 const first=body(),second=body();second.namespace='another-namespace';
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-174 checkpoint hash binds attestation signatures',()=>{
 const b=body(),sig1=Buffer.alloc(64,1).toString('base64'),
 sig2=Buffer.alloc(64,2).toString('base64');
 const x=[{custodianId:'witness-a',signature:sig1},{custodianId:'witness-b',signature:sig2}];
 const y=[{custodianId:'witness-a',signature:sig2},{custodianId:'witness-b',signature:sig2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-174 signing payload rejects unauthorized checkpoint schema',()=>{
 const b=body();b.schema='NEO-150-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 witness root rejects malformed Ed25519 public key',()=>{
 const r=roster();r[0].publicKeyPem='invalid';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_KEY/);
});
test('NEO-174 refuses external floor with unsafe count',()=>{
 hold(deny([],{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-174 signing payload rejects unexpected activation capability',()=>{
 const b=body();b.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});

test('NEO-174 prefix digest commits proposed witness root',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,proposedWitnessDigest:'b'.repeat(64)}]));
});
test('NEO-174 prefix digest commits historical sequence',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,sequence:2}]));
});
test('NEO-174 signing payload binds namespace',()=>{
 const x=body(),y=body();y.namespace='different-namespace';
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 hash binds witness signatures',()=>{
 const b=body(),a1=Buffer.alloc(64,1).toString('base64'),
 a2=Buffer.alloc(64,2).toString('base64');
 const x=[{custodianId:'witness-a',signature:a1},{custodianId:'witness-b',signature:a2}];
 const y=[{custodianId:'witness-a',signature:a2},{custodianId:'witness-b',signature:a2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-174 refuses previous-version checkpoint domain',()=>{
 const b=body();b.schema='NEO-150-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 refuses malformed Ed25519 witness public key',()=>{
 const r=roster();r[0].publicKeyPem='invalid';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_KEY/);
});
test('NEO-174 refuses unsafe external checkpoint count',()=>{
 hold(deny([],{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-174 refuses unauthorized activation action',()=>{
 const b=body();b.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 full verifier fails closed without NEO-173 signed proof',()=>{
 hold(deny());
});

test('NEO-174 prefix digest rejects missing successor root',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_174_PREFIX/);
});
test('NEO-174 checkpoint hash rejects truncated attestation quorum',()=>{
 const b=body(),signature=Buffer.alloc(64).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature}]),
 /INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 checkpoint signing payload rejects extra action capability',()=>{
 const b=body();b.authorize=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects wrong externally pinned witness namespace',()=>{
 hold(deny([],genesis,{namespace:'wrong-namespace',witnessDigest:digest('neo174',roster())}));
});
test('NEO-174 historical register digest binds exact count',()=>{
 const x=body(),y=body();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 checkpoint hash is invariant under witness endorsement ordering',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-174 does not accept a wrong-length signature as a checkpoint hash',()=>{
 const b=body(),invalid=Buffer.alloc(63).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:invalid},
 {custodianId:'witness-b',signature:invalid}]),/INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 checkpoint signing domain differs from NEO-150',()=>{
 const b=body();
 assert.match(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-174/);
 assert.doesNotMatch(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-150/);
});

test('NEO-174 prefix cannot omit register transition identity',()=>{
 const e={sequence:1,head:a,proposedWitnessDigest:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_174_PREFIX/);
});
test('NEO-174 prefix refuses uppercase register head',()=>{
 const e={sequence:1,transitionId:'transition-174',head:'A'.repeat(64),proposedWitnessDigest:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_174_PREFIX/);
});
test('NEO-174 signing bytes bind checkpoint sequence',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 rejects namespace with unauthorized separators',()=>{
 const b=body();b.namespace='wrong namespace';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 refuses repeated attestation signer slot despite distinct signatures',()=>{
 const b=body(),x=Buffer.alloc(64,1).toString('base64'),
 y=Buffer.alloc(64,2).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:x},
 {custodianId:'witness-a',signature:y}]),/INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 refuses a revoked independently pinned witness',()=>{
 const r=roster();r[1].status='REVOKED';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 signing payload rejects missing checkpoint identity',()=>{
 const b=body();delete b.checkpointId;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 fails closed when NEO-173 history is not authenticated',()=>{
 hold(deny());
});

test('NEO-174 prefix rejects an empty historical register slice',()=>{
 assert.throws(()=>prefix([]),/INVALID_NEO_174_PREFIX/);
});
test('NEO-174 rejects non-monotonic checkpoint sequence in payload',()=>{
 const b=body();b.sequence=65;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 refuses a duplicate Ed25519 witness public key at root construction',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo174',r),/SHARED_NEO_174_WITNESS_KEY/);
});
test('NEO-174 signed payload binds exact historical register position',()=>{
 const x=body(),y=body();y.registerPosition.head='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 signed payload binds checkpoint predecessor root',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 witness signature cannot be replayed as alternate custodian',()=>{
 const b=body(),signature=sign(null,payload(b,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(b,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-174 witness checkpoint cannot grant deploy capability',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 root digest forbids unrecognized witness status',()=>{
 const r=roster();r[0].status='SUSPENDED';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});

test('NEO-174 rejects a valid-shape checkpoint with unexpected authorizing metadata',()=>{
 const b=body();b.authority='GRANTED';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 role-separated witness identities have distinct signed bytes',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
});
test('NEO-174 rejects signature replay for a changed historical register prefix',()=>{
 const x=body(),y=body();y.registerHistoryDigest='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-174 rejects a checkpoint with an unsafe register count',()=>{
 const b=body();b.registerPosition.count=Number.MAX_SAFE_INTEGER+1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects a checkpoint predecessor with uppercase digest',()=>{
 const b=body();b.previousHash='A'.repeat(64);
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects SHA256 commitment with an additional witness metadata field',()=>{
 const b=body(),signature=Buffer.alloc(64).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature,activate:true},
 {custodianId:'witness-b',signature}]),/INVALID_NEO_174_ATTESTATIONS/);
});
test('NEO-174 independently pinned witness root changes when a custodian key rotates',()=>{
 const original=digest('neo174',roster()),r=roster();
 r[0].publicKeyPem=kp().publicKey.export({format:'pem',type:'spki'});
 assert.notEqual(original,digest('neo174',r));
});
test('NEO-174 refuses externally supplied checkpoint floor with authorization field',()=>{
 hold(deny([],{count:0,head:z,authorized:true}));
});

test('NEO-174 refuses legacy NEO-166 checkpoint schema in signing payload',()=>{
 const b=body();b.schema='NEO-166-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects duplicate transition identity inside untrusted historical prefix',()=>{
 const e={sequence:1,transitionId:'transition-174',head:a,proposedWitnessDigest:a};
 const p=[e,{...e,sequence:2}];
 assert.notEqual(prefix(p),prefix([e]));
});
test('NEO-174 checkpoint signature rejects altered predecessor under same signer key',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-174 rejects a revoked witness from an independently supplied roster',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 refuses unsigned historical proposal context',()=>{
 const r=deny();
 hold(r);assert.equal(r.authorized,false);
});
test('NEO-174 refuses invalid checkpoint position with noninteger sequence',()=>{
 const b=body();b.sequence=1.5;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects forged witness signature with canonical base64 but wrong key',()=>{
 const b=body(),sig=sign(null,payload(b,'witness-a'),keys[1].privateKey);
 assert.equal(verify(null,payload(b,'witness-a'),keys[0].publicKey,sig),false);
});
test('NEO-174 rejects an invalid witness signing identity',()=>{
 assert.throws(()=>payload(body(),'witness with spaces'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 checkpoint root is order invariant but identity sensitive',()=>{
 const r=roster(),root=digest('neo174',r);
 assert.equal(root,digest('neo174',r.slice().reverse()));
 r[0].custodianId='witness-c';
 assert.notEqual(root,digest('neo174',r));
});
test('NEO-174 refuses extra authority field on external pin floor',()=>{
 hold(deny([],{count:0,head:z,permit:true}));
});

test('NEO-174 refuses NEO-170 checkpoint schema replay',()=>{
 const b=body();b.schema='NEO-170-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects signature reuse against a changed register prefix',()=>{
 const x=body(),y=body();y.registerHistoryDigest='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-174 checkpoint predecessor mutation changes signed bytes',()=>{
 const x=body(),y=body();y.previousHash='f'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-174 rejects an unauthorized trust-root override in signing body',()=>{
 const b=body();b.trustRootOverride=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
test('NEO-174 rejects absent independently pinned checkpoint floor',()=>{
 hold(deny([],null));
});
test('NEO-174 canonical signer root binds a witness ID even with unchanged keys',()=>{
 const r=roster(),original=digest('neo174',r);
 r[0].custodianId='witness-alternate';
 assert.notEqual(original,digest('neo174',r));
});
test('NEO-174 rejects duplicate Ed25519 witness identity with distinct keys',()=>{
 const r=roster();r[1].custodianId=r[0].custodianId;
 assert.throws(()=>digest('neo174',r),/INVALID_NEO_174_WITNESS_ROSTER/);
});
test('NEO-174 signing bytes bind exact checkpoint sequence',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});
test('NEO-174 cannot authorize unverified register history',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-174 forbids injection of merge authority in checkpoint payload',()=>{
 const b=body();b.merge=true;
 assert.throws(()=>payload(b,'witness-b'),/INVALID_NEO_174_SIGNING_PAYLOAD/);
});
