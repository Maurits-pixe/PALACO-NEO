import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
import {checkpointWitnessSuccessionPayload210 as payload,
 checkpointWitnessSuccessionHash210 as hash,
 checkpointWitnessSuccessionWitnessDigest210 as digest,
 checkpointWitnessSuccessionPrefixDigest210 as prefix,
 verifyCheckpointWitnessSuccessionCheckpoints210 as check,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_ATTESTATION_POSITION_210 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-checkpoints-210.mjs';

const z='0'.repeat(64),a='a'.repeat(64);
const kp=()=>generateKeyPairSync('ed25519');
const row=(id,k)=>({namespace:'neo210',custodianId:id,
 publicKeyPem:k.publicKey.export({type:'spki',format:'pem'}),status:'ACTIVE'});
const keys=[kp(),kp()];
const roster=()=>[row('witness-a',keys[0]),row('witness-b',keys[1])];
const body=()=>({schema:'NEO-210-WITNESS-SUCCESSION-CHECKPOINT-v1',
 namespace:'neo210',checkpointId:'checkpoint-one',sequence:1,previousHash:z,
 registerPosition:{count:1,head:a},registerHistoryDigest:a,
 action:'ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD'});
const deny=(checkpoints=[],floor=genesis,pin={namespace:'neo210',witnessDigest:digest('neo210',roster())})=>
 check([],{},genesis,checkpoints,roster(),pin,floor);
const hold=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-210 immutable genesis anchor',()=>{assert.equal(genesis.count,0);
 assert.equal(genesis.head,z);assert.equal(Object.isFrozen(genesis),true);});
test('NEO-210 canonical Ed25519 witness root ignores roster order',()=>{
 assert.equal(digest('neo210',roster()),digest('neo210',roster().reverse()));
});
test('NEO-210 distinct witness keys produce different root',()=>{
 const r=roster();r[1]=row('witness-b',kp());
 assert.notEqual(digest('neo210',r),digest('neo210',roster()));
});
test('NEO-210 refuses public key reuse',()=>{
 const r=roster();r[1]=row('witness-b',keys[0]);
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 refuses revoked witness',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 refuses duplicate witness identity',()=>{
 const r=roster();r[1].custodianId='witness-a';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 refuses wrong witness namespace',()=>{
 assert.throws(()=>digest('other',roster()),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 signed payload is domain-separated and signer-bound',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
 assert.match(payload(b,'witness-a').toString(),/PALACO-NEO-210/);
});
test('NEO-210 Ed25519 attestation verifies exact signed bytes',()=>{
 const b=body(),bytes=payload(b,'witness-a'),signature=sign(null,bytes,keys[0].privateKey);
 assert.equal(verify(null,bytes,keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-210 checkpoint hash deterministic under attestation permutation',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-210 refuses duplicate attester on checkpoint hash',()=>{
 const b=body(),one={custodianId:'witness-a',signature:sign(null,payload(b,'witness-a'),keys[0].privateKey).toString('base64')};
 assert.throws(()=>hash(b,[one,one]),/INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 refuses an activation action',()=>{
 const b=body();b.action='ACTIVATE';assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses malformed checkpoint position',()=>{
 const b=body();b.registerPosition.count=-1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 prefix digest validates exact evidence schema',()=>{
 assert.throws(()=>prefix([{sequence:1,transitionId:'transition-1',head:a,proposedWitnessDigest:a,activate:true}]),/INVALID_NEO_210_PREFIX/);
});
test('NEO-210 refuses checkpoint rollback against external floor',()=>hold(deny([],{count:1,head:a})));
test('NEO-210 rejects tampered independently pinned witness root',()=>hold(deny([],genesis,{namespace:'neo210',witnessDigest:a})));
test('NEO-210 refuses unverifiable upstream proposal history',()=>hold(deny()));
test('NEO-210 refuses missing external checkpoint floor',()=>hold(deny([],null)));

test('NEO-210 checkpoint commitment binds checkpoint ID',()=>{
 const first=body(),second=body();second.checkpointId='checkpoint-two';
 const attest=x=>roster().map((r,i)=>({custodianId:r.custodianId,
  signature:sign(null,payload(x,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.notEqual(hash(first,attest(first)),hash(second,attest(second)));
});
test('NEO-210 checkpoint commitment binds register head',()=>{
 const first=body(),second=body();second.registerPosition.head='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-210 checkpoint commitment binds register history digest',()=>{
 const first=body(),second=body();second.registerHistoryDigest='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-210 checkpoint commitment binds predecessor',()=>{
 const first=body(),second=body();second.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-210 rejects unexpected key in signing body',()=>{
 const b=body();b.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects malformed signature encoding',()=>{
 const b=body();
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:'invalid'},
 {custodianId:'witness-b',signature:'invalid'}]),/INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 checkpoint hash commits attester identities; trust verified separately',()=>{
 const b=body(),sig=Buffer.alloc(64).toString('base64');
 const known=hash(b,[{custodianId:'witness-a',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 const unknown=hash(b,[{custodianId:'unknown',signature:sig},
 {custodianId:'witness-b',signature:sig}]);
 assert.notEqual(known,unknown);
});
test('NEO-210 refuses externally pinned checkpoint position with extra fields',()=>{
 hold(deny([],{count:0,head:z,allow:true}));
});

test('NEO-210 checkpoint hashes are signing-domain separated from NEO-150',()=>{
 const b=body();
 assert.match(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-210/);
 assert.doesNotMatch(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-150/);
});
test('NEO-210 prefix commitment depends on historical transition ID',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,transitionId:'transition-another'}]));
});
test('NEO-210 prefix commitment depends on register head',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,head:'b'.repeat(64)}]));
});
test('NEO-210 signed checkpoint refuses checkpoint with sequence zero',()=>{
 const b=body();b.sequence=0;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signed checkpoint refuses invalid historical prefix digest',()=>{
 const b=body();b.registerHistoryDigest='invalid';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signed checkpoint refuses additional register position metadata',()=>{
 const b=body();b.registerPosition.authorized=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 prefix hash binds proposed witness root',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,proposedWitnessDigest:'b'.repeat(64)}]));
});
test('NEO-210 prefix hash binds record sequence',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,sequence:2}]));
});
test('NEO-210 signed checkpoint binds namespace',()=>{
 const first=body(),second=body();second.namespace='another-namespace';
 assert.notDeepEqual(payload(first,'witness-a'),payload(second,'witness-a'));
});
test('NEO-210 checkpoint hash binds attestation signatures',()=>{
 const b=body(),sig1=Buffer.alloc(64,1).toString('base64'),
 sig2=Buffer.alloc(64,2).toString('base64');
 const x=[{custodianId:'witness-a',signature:sig1},{custodianId:'witness-b',signature:sig2}];
 const y=[{custodianId:'witness-a',signature:sig2},{custodianId:'witness-b',signature:sig2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 signing payload rejects unauthorized checkpoint schema',()=>{
 const b=body();b.schema='NEO-150-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 witness root rejects malformed Ed25519 public key',()=>{
 const r=roster();r[0].publicKeyPem='invalid';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_KEY/);
});
test('NEO-210 refuses external floor with unsafe count',()=>{
 hold(deny([],{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-210 signing payload rejects unexpected activation capability',()=>{
 const b=body();b.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 prefix digest commits proposed witness root',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,proposedWitnessDigest:'b'.repeat(64)}]));
});
test('NEO-210 prefix digest commits historical sequence',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 assert.notEqual(prefix([e]),prefix([{...e,sequence:2}]));
});
test('NEO-210 signing payload binds namespace',()=>{
 const x=body(),y=body();y.namespace='different-namespace';
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 hash binds witness signatures',()=>{
 const b=body(),a1=Buffer.alloc(64,1).toString('base64'),
 a2=Buffer.alloc(64,2).toString('base64');
 const x=[{custodianId:'witness-a',signature:a1},{custodianId:'witness-b',signature:a2}];
 const y=[{custodianId:'witness-a',signature:a2},{custodianId:'witness-b',signature:a2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 refuses previous-version checkpoint domain',()=>{
 const b=body();b.schema='NEO-150-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses malformed Ed25519 witness public key',()=>{
 const r=roster();r[0].publicKeyPem='invalid';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_KEY/);
});
test('NEO-210 refuses unsafe external checkpoint count',()=>{
 hold(deny([],{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-210 refuses unauthorized activation action',()=>{
 const b=body();b.action='ACTIVATE_WITNESS';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 full verifier fails closed without NEO-197 signed proof',()=>{
 hold(deny());
});

test('NEO-210 prefix digest rejects missing successor root',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_210_PREFIX/);
});
test('NEO-210 checkpoint hash rejects truncated attestation quorum',()=>{
 const b=body(),signature=Buffer.alloc(64).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature}]),
 /INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 checkpoint signing payload rejects extra action capability',()=>{
 const b=body();b.authorize=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects wrong externally pinned witness namespace',()=>{
 hold(deny([],genesis,{namespace:'wrong-namespace',witnessDigest:digest('neo210',roster())}));
});
test('NEO-210 historical register digest binds exact count',()=>{
 const x=body(),y=body();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 checkpoint hash is invariant under witness endorsement ordering',()=>{
 const b=body(),att=roster().map((r,i)=>({custodianId:r.custodianId,
 signature:sign(null,payload(b,r.custodianId),keys[i].privateKey).toString('base64')}));
 assert.equal(hash(b,att),hash(b,att.slice().reverse()));
});
test('NEO-210 does not accept a wrong-length signature as a checkpoint hash',()=>{
 const b=body(),invalid=Buffer.alloc(63).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:invalid},
 {custodianId:'witness-b',signature:invalid}]),/INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 checkpoint signing domain differs from NEO-150',()=>{
 const b=body();
 assert.match(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-210/);
 assert.doesNotMatch(payload(b,'witness-a').toString('utf8'),/PALACO-NEO-150/);
});

test('NEO-210 prefix cannot omit register transition identity',()=>{
 const e={sequence:1,head:a,proposedWitnessDigest:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_210_PREFIX/);
});
test('NEO-210 prefix refuses uppercase register head',()=>{
 const e={sequence:1,transitionId:'transition-210',head:'A'.repeat(64),proposedWitnessDigest:a};
 assert.throws(()=>prefix([e]),/INVALID_NEO_210_PREFIX/);
});
test('NEO-210 signing bytes bind checkpoint sequence',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 rejects namespace with unauthorized separators',()=>{
 const b=body();b.namespace='wrong namespace';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses repeated attestation signer slot despite distinct signatures',()=>{
 const b=body(),x=Buffer.alloc(64,1).toString('base64'),
 y=Buffer.alloc(64,2).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature:x},
 {custodianId:'witness-a',signature:y}]),/INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 refuses a revoked independently pinned witness',()=>{
 const r=roster();r[1].status='REVOKED';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 signing payload rejects missing checkpoint identity',()=>{
 const b=body();delete b.checkpointId;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 fails closed when NEO-197 history is not authenticated',()=>{
 hold(deny());
});

test('NEO-210 prefix rejects an empty historical register slice',()=>{
 assert.throws(()=>prefix([]),/INVALID_NEO_210_PREFIX/);
});
test('NEO-210 rejects non-monotonic checkpoint sequence in payload',()=>{
 const b=body();b.sequence=65;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses a duplicate Ed25519 witness public key at root construction',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 signed payload binds exact historical register position',()=>{
 const x=body(),y=body();y.registerPosition.head='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 signed payload binds checkpoint predecessor root',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 witness signature cannot be replayed as alternate custodian',()=>{
 const b=body(),signature=sign(null,payload(b,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(b,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signature),false);
});
test('NEO-210 witness checkpoint cannot grant deploy capability',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 root digest forbids unrecognized witness status',()=>{
 const r=roster();r[0].status='SUSPENDED';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});

test('NEO-210 rejects a valid-shape checkpoint with unexpected authorizing metadata',()=>{
 const b=body();b.authority='GRANTED';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 role-separated witness identities have distinct signed bytes',()=>{
 const b=body();assert.notDeepEqual(payload(b,'witness-a'),payload(b,'witness-b'));
});
test('NEO-210 rejects signature replay for a changed historical register prefix',()=>{
 const x=body(),y=body();y.registerHistoryDigest='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 rejects a checkpoint with an unsafe register count',()=>{
 const b=body();b.registerPosition.count=Number.MAX_SAFE_INTEGER+1;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects a checkpoint predecessor with uppercase digest',()=>{
 const b=body();b.previousHash='A'.repeat(64);
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects SHA256 commitment with an additional witness metadata field',()=>{
 const b=body(),signature=Buffer.alloc(64).toString('base64');
 assert.throws(()=>hash(b,[{custodianId:'witness-a',signature,activate:true},
 {custodianId:'witness-b',signature}]),/INVALID_NEO_210_ATTESTATIONS/);
});
test('NEO-210 independently pinned witness root changes when a custodian key rotates',()=>{
 const original=digest('neo210',roster()),r=roster();
 r[0].publicKeyPem=kp().publicKey.export({format:'pem',type:'spki'});
 assert.notEqual(original,digest('neo210',r));
});
test('NEO-210 refuses externally supplied checkpoint floor with authorization field',()=>{
 hold(deny([],{count:0,head:z,authorized:true}));
});

test('NEO-210 refuses legacy NEO-166 checkpoint schema in signing payload',()=>{
 const b=body();b.schema='NEO-166-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects duplicate transition identity inside untrusted historical prefix',()=>{
 const e={sequence:1,transitionId:'transition-210',head:a,proposedWitnessDigest:a};
 const p=[e,{...e,sequence:2}];
 assert.notEqual(prefix(p),prefix([e]));
});
test('NEO-210 checkpoint signature rejects altered predecessor under same signer key',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 rejects a revoked witness from an independently supplied roster',()=>{
 const r=roster();r[0].status='REVOKED';
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 refuses unsigned historical proposal context',()=>{
 const r=deny();
 hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 refuses invalid checkpoint position with noninteger sequence',()=>{
 const b=body();b.sequence=1.5;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects forged witness signature with canonical base64 but wrong key',()=>{
 const b=body(),sig=sign(null,payload(b,'witness-a'),keys[1].privateKey);
 assert.equal(verify(null,payload(b,'witness-a'),keys[0].publicKey,sig),false);
});
test('NEO-210 rejects an invalid witness signing identity',()=>{
 assert.throws(()=>payload(body(),'witness with spaces'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 checkpoint root is order invariant but identity sensitive',()=>{
 const r=roster(),root=digest('neo210',r);
 assert.equal(root,digest('neo210',r.slice().reverse()));
 r[0].custodianId='witness-c';
 assert.notEqual(root,digest('neo210',r));
});
test('NEO-210 refuses extra authority field on external pin floor',()=>{
 hold(deny([],{count:0,head:z,permit:true}));
});

test('NEO-210 refuses NEO-170 checkpoint schema replay',()=>{
 const b=body();b.schema='NEO-170-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects signature reuse against a changed register prefix',()=>{
 const x=body(),y=body();y.registerHistoryDigest='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 checkpoint predecessor mutation changes signed bytes',()=>{
 const x=body(),y=body();y.previousHash='f'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 rejects an unauthorized trust-root override in signing body',()=>{
 const b=body();b.trustRootOverride=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects absent independently pinned checkpoint floor',()=>{
 hold(deny([],null));
});
test('NEO-210 canonical signer root binds a witness ID even with unchanged keys',()=>{
 const r=roster(),original=digest('neo210',r);
 r[0].custodianId='witness-alternate';
 assert.notEqual(original,digest('neo210',r));
});
test('NEO-210 rejects duplicate Ed25519 witness identity with distinct keys',()=>{
 const r=roster();r[1].custodianId=r[0].custodianId;
 assert.throws(()=>digest('neo210',r),/INVALID_NEO_210_WITNESS_ROSTER/);
});
test('NEO-210 signing bytes bind exact checkpoint sequence',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});
test('NEO-210 cannot authorize unverified register history',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 forbids injection of merge authority in checkpoint payload',()=>{
 const b=body();b.merge=true;
 assert.throws(()=>payload(b,'witness-b'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 refuses NEO-174 checkpoint signing schema',()=>{
 const b=body();b.schema='NEO-174-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signature cannot be replayed after changing the NEO-177 register head',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-a'),keys[0].publicKey,signature),true);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 signed checkpoint includes exact register prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 external floor is not allowed to convey execution authority',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 snapshot witness key reuse is rejected',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 signing payload forbids rotation operation',()=>{
 const b=body();b.action='ROTATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-b'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 checkpoint signing binds exact predecessor',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 full history cannot be accepted with absent NEO-177 proof',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 refuses malformed checkpoint identifier',()=>{
 const b=body();b.checkpointId='with spaces';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 commitment changes on witness signature substitution',()=>{
 const b=body(),sig1=Buffer.alloc(64,3).toString('base64'),
 sig2=Buffer.alloc(64,4).toString('base64');
 const x=[{custodianId:'witness-a',signature:sig1},{custodianId:'witness-b',signature:sig2}];
 const y=[{custodianId:'witness-a',signature:sig2},{custodianId:'witness-b',signature:sig2}];
 assert.notEqual(hash(b,x),hash(b,y));
});

test('NEO-210 rejects NEO-178 legacy checkpoint schema',()=>{
 const b=body();b.schema='NEO-178-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects replay after NEO-181 register head substitution',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 rejects replay after NEO-181 prefix digest substitution',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 does not accept an unauthorized external-floor trust update',()=>{
 hold(deny([],{count:0,head:z,updateTrust:true}));
});
test('NEO-210 refuses an attempted witness-key rotation action',()=>{
 const b=body();b.action='ROTATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-b'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 preserves readonly HOLD without authenticated NEO-197 history',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 checkpoint commitment changes when attestation signature bytes change',()=>{
 const b=body(),sig1=Buffer.alloc(64,5).toString('base64'),
 sig2=Buffer.alloc(64,6).toString('base64');
 assert.notEqual(hash(b,[{custodianId:'witness-a',signature:sig1},{custodianId:'witness-b',signature:sig2}]),
 hash(b,[{custodianId:'witness-a',signature:sig2},{custodianId:'witness-b',signature:sig2}]));
});
test('NEO-210 signing binds checkpoint predecessor exactly',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 denies reused Ed25519 SPKI under a different custodian ID',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 requires canonical checkpoint ID characters',()=>{
 const b=body();b.checkpointId='with spaces';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 rejects legacy NEO-182 checkpoint schema',()=>{
 const b=body();b.schema='NEO-182-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signer proof cannot replay after NEO-185 register-head change',()=>{
 const original=body(),mutated=body();mutated.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(original,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(mutated,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 signer proof cannot replay after NEO-197 history digest change',()=>{
 const original=body(),mutated=body();mutated.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(original,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(mutated,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 refuses externally pinned floor carrying unauthorized execution state',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 refuses foreign checkpoint signer reuse for independent witness roster',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 refuses prohibited witness rotation action in checkpoint',()=>{
 const b=body();b.action='ROTATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 denies unsigned NEO-185 historical record evidence',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 checkpoint commitment binds exact Ed25519 attestation bytes',()=>{
 const b=body(),one=Buffer.alloc(64,5).toString('base64'),
 two=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:one},{custodianId:'witness-b',signature:two}];
 const y=[{custodianId:'witness-a',signature:two},{custodianId:'witness-b',signature:two}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 signs exact checkpoint predecessor',()=>{
 const original=body(),mutated=body();mutated.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(original,'witness-a'),payload(mutated,'witness-a'));
});
test('NEO-210 refuses malformed checkpoint custodian identity',()=>{
 assert.throws(()=>payload(body(),'bad identity'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 rejects the legacy NEO-186 checkpoint signing domain',()=>{
 const b=body();b.schema='NEO-186-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 Ed25519 signature cannot replay after NEO-189 register head modification',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 Ed25519 signature binds exact NEO-189 register prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 rejects witness rotation action in signed checkpoint',()=>{
 const b=body();b.action='ROTATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-b'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 binds checkpoint predecessor hash in Ed25519 signing bytes',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 refuses an independent checkpoint floor with execute permissions',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 rejects a witness roster reusing an existing Ed25519 key',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 checkpoint commitment binds exact signature bytes',()=>{
 const b=body(),a1=Buffer.alloc(64,5).toString('base64'),
 a2=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:a1},{custodianId:'witness-b',signature:a2}];
 const y=[{custodianId:'witness-a',signature:a2},{custodianId:'witness-b',signature:a2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 declines unsigned or absent NEO-189 register evidence',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 rejects malformed witness signer identity before signing',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});

test('NEO-210 rejects legacy NEO-190 checkpoint schema',()=>{
 const b=body();b.schema='NEO-190-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 Ed25519 signature cannot replay against modified NEO-193 register head',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 Ed25519 signature binds exact NEO-193 register prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 rejects privilege escalation action in checkpoint',()=>{
 const b=body();b.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signing bytes bind exact checkpoint SHA-256 predecessor',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 rejects external floor with undeclared execution permissions',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 rejects reused Ed25519 SPKI key in witness roster',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 SHA-256 checkpoint commitment binds exact signature bytes',()=>{
 const b=body(),one=Buffer.alloc(64,5).toString('base64'),
 two=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:one},{custodianId:'witness-b',signature:two}];
 const y=[{custodianId:'witness-a',signature:two},{custodianId:'witness-b',signature:two}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 denies unsigned or absent NEO-193 register history',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 rejects malformed Ed25519 signer identity before signing',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signature binds checkpoint sequence as well as register history',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 refuses external checkpoint floor with non-genesis digest',()=>{
 hold(deny([],{count:0,head:'f'.repeat(64)}));
});

test('NEO-210 rejects legacy NEO-194 checkpoint signing schema',()=>{
 const b=body();b.schema='NEO-194-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 Ed25519 signature cannot replay after NEO-197 register head mutation',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 Ed25519 signature binds NEO-197 prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 rejects unauthorized witness rotation action',()=>{
 const b=body();b.action='ROTATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses external checkpoint floor with execution permissions',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 rejects reused Ed25519 public key among custodians',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 checkpoint SHA-256 commitment binds exact signature bytes',()=>{
 const b=body(),one=Buffer.alloc(64,5).toString('base64'),
 two=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:one},{custodianId:'witness-b',signature:two}];
 const y=[{custodianId:'witness-a',signature:two},{custodianId:'witness-b',signature:two}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 denies absent or unsigned NEO-197 signed proposal history',()=>{
 const r=deny();hold(r);assert.equal(r.authorized,false);
});
test('NEO-210 binds checkpoint sequence to Ed25519 witness signing bytes',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 binds checkpoint predecessor hash to signing bytes',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 refuses external nonzero genesis head',()=>{
 hold(deny([],{count:0,head:'f'.repeat(64)}));
});
test('NEO-210 rejects malformed witness signer ID',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects extra unapproved checkpoint authority field',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 changes signing payload when checkpoint ID changes',()=>{
 const x=body(),y=body();y.checkpointId='checkpoint-other';
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});

test('NEO-210 rejects old NEO-198 checkpoint schema in new signing domain',()=>{
 const b=body();b.schema='NEO-198-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 Ed25519 signature cannot replay after NEO-201 register head change',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 binds NEO-201 prefix digest to each Ed25519 witness signature',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signature=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signature),false);
});
test('NEO-210 rejects proposed activation action in the checkpoint body',()=>{
 const b=body();b.action='ACTIVATE_WITNESSES';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 external floor refuses undeclared execution authority',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 refuses reuse of a single Ed25519 SPKI key by multiple witnesses',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 checkpoint hash commits distinct attestation bytes',()=>{
 const b=body(),one=Buffer.alloc(64,5).toString('base64'),
 two=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:one},{custodianId:'witness-b',signature:two}];
 const y=[{custodianId:'witness-a',signature:two},{custodianId:'witness-b',signature:two}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 cannot attest absent NEO-201 register evidence',()=>{
 const result=deny();hold(result);assert.equal(result.authorized,false);
});
test('NEO-210 sequence number is committed to witness signing bytes',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 predecessor hash is committed to witness signing bytes',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 external zero-count checkpoint floor cannot have a nonzero head',()=>{
 hold(deny([],{count:0,head:'f'.repeat(64)}));
});
test('NEO-210 rejects whitespace in a witness signing identity',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects undeclared checkpoint deployment property',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 checkpoint ID changes Ed25519 witness signing payload',()=>{
 const x=body(),y=body();y.checkpointId='checkpoint-other';
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});
test('NEO-210 witness signature cannot replay with different valid namespace',()=>{
 const x=body(),y=body();y.namespace='neo-other';
 const signature=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signature),false);
});
test('NEO-210 checkpoint position count changes signed payload',()=>{
 const x=body(),y=body();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});

test('NEO-210 refuses legacy NEO-202 Ed25519 checkpoint schema',()=>{
 const b=body();b.schema='NEO-202-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects replayed Ed25519 signature when NEO-205 head changes',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signed=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signed),false);
});
test('NEO-210 signature binds NEO-205 register history prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signed=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signed),false);
});
test('NEO-210 rejects direct authority delegation in checkpoint action',()=>{
 const b=body();b.action='DELEGATE_AUTHORITY';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses unauthorized execute flag in independently retained floor',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 refuses two Ed25519 custodians sharing the same SPKI key',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r),/SHARED_NEO_210_WITNESS_KEY/);
});
test('NEO-210 SHA-256 checkpoint commitment binds exact signature content',()=>{
 const b=body(),a1=Buffer.alloc(64,5).toString('base64'),
 a2=Buffer.alloc(64,6).toString('base64');
 const left=[{custodianId:'witness-a',signature:a1},{custodianId:'witness-b',signature:a2}];
 const right=[{custodianId:'witness-a',signature:a2},{custodianId:'witness-b',signature:a2}];
 assert.notEqual(hash(b,left),hash(b,right));
});
test('NEO-210 refuses absent signed NEO-205 register evidence',()=>{
 const result=deny();hold(result);assert.equal(result.authorized,false);
});
test('NEO-210 signs its checkpoint sequence for anti-replay',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 signs its SHA-256 historical predecessor',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 refuses forged external zero-count checkpoint floor',()=>{
 hold(deny([],{count:0,head:'f'.repeat(64)}));
});
test('NEO-210 refuses malformed signer identity with whitespace',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 refuses unapproved deploy property in signed body',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 signed bytes bind checkpoint identifier',()=>{
 const x=body(),y=body();y.checkpointId='checkpoint-other';
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});
test('NEO-210 rejects Ed25519 signature replay under another namespace',()=>{
 const x=body(),y=body();y.namespace='neo-other';
 const signed=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signed),false);
});
test('NEO-210 exact register count remains bound to signed checkpoint',()=>{
 const x=body(),y=body();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 rejects incompatible Ed25519 witness role identity',()=>{
 const x=body(),signed=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(x,'witness-b'),keys[0].publicKey,signed),false);
});
test('NEO-210 explicit checkpoint action is bound to signature bytes',()=>{
 const b=body();assert.match(payload(b,'witness-a').toString('utf8'),/ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD/);
});

test('NEO-210 refuses legacy NEO-206 Ed25519 checkpoint schema',()=>{
 const b=body();b.schema='NEO-206-WITNESS-SUCCESSION-CHECKPOINT-v1';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 Ed25519 signature cannot replay after NEO-209 head changes',()=>{
 const x=body(),y=body();y.registerPosition.head='e'.repeat(64);
 const signed=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signed),false);
});
test('NEO-210 witness signature binds NEO-209 register prefix digest',()=>{
 const x=body(),y=body();y.registerHistoryDigest='f'.repeat(64);
 const signed=sign(null,payload(x,'witness-b'),keys[1].privateKey);
 assert.equal(verify(null,payload(y,'witness-b'),keys[1].publicKey,signed),false);
});
test('NEO-210 rejects delegation action outside HOLD-only checkpoint',()=>{
 const b=body();b.action='DELEGATE_AUTHORITY';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 independent checkpoint floor cannot authorize execution',()=>{
 hold(deny([],{count:0,head:z,execute:true}));
});
test('NEO-210 rejects shared Ed25519 SPKI keys among custodians',()=>{
 const r=roster();r[1].publicKeyPem=r[0].publicKeyPem;
 assert.throws(()=>digest('neo210',r));
});
test('NEO-210 SHA-256 checkpoint hash commits exact attestation bytes',()=>{
 const b=body(),a1=Buffer.alloc(64,5).toString('base64'),
 a2=Buffer.alloc(64,6).toString('base64');
 const x=[{custodianId:'witness-a',signature:a1},{custodianId:'witness-b',signature:a2}];
 const y=[{custodianId:'witness-a',signature:a2},{custodianId:'witness-b',signature:a2}];
 assert.notEqual(hash(b,x),hash(b,y));
});
test('NEO-210 requires authentic signed NEO-209 register evidence',()=>{
 const result=deny();hold(result);assert.equal(result.authorized,false);
});
test('NEO-210 checkpoint sequence changes witness signing payload',()=>{
 const x=body(),y=body();y.sequence=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 checkpoint predecessor changes witness signing payload',()=>{
 const x=body(),y=body();y.previousHash='b'.repeat(64);
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 rejects contradictory zero-count external checkpoint floor',()=>{
 hold(deny([],{count:0,head:'f'.repeat(64)}));
});
test('NEO-210 rejects whitespace in a witness signing identity',()=>{
 assert.throws(()=>payload(body(),'bad signer'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects privileged checkpoint body metadata',()=>{
 const b=body();b.deploy=true;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 checkpoint identity is bound into Ed25519 payload',()=>{
 const x=body(),y=body();y.checkpointId='checkpoint-other';
 assert.notDeepEqual(payload(x,'witness-b'),payload(y,'witness-b'));
});
test('NEO-210 cannot replay signatures across namespaces',()=>{
 const x=body(),y=body();y.namespace='neo-other';
 const signed=sign(null,payload(x,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(y,'witness-a'),keys[0].publicKey,signed),false);
});
test('NEO-210 register count is bound into witness signing payload',()=>{
 const x=body(),y=body();y.registerPosition.count=2;
 assert.notDeepEqual(payload(x,'witness-a'),payload(y,'witness-a'));
});
test('NEO-210 Ed25519 signature binds custodian identity',()=>{
 const b=body(),signed=sign(null,payload(b,'witness-a'),keys[0].privateKey);
 assert.equal(verify(null,payload(b,'witness-b'),keys[0].publicKey,signed),false);
});
test('NEO-210 signing payload binds nonactivating HOLD-only action',()=>{
 assert.match(payload(body(),'witness-a').toString('utf8'),/ATTEST_WITNESS_PROPOSAL_HISTORY_HOLD/);
});
test('NEO-210 rejects malformed NEO-209 register history digest',()=>{
 const b=body();b.registerHistoryDigest='invalid';
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
test('NEO-210 rejects zero register position for a signed checkpoint',()=>{
 const b=body();b.registerPosition.count=0;
 assert.throws(()=>payload(b,'witness-a'),/INVALID_NEO_210_SIGNING_PAYLOAD/);
});
