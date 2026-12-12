import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionProposalEntryHash205 as entryHash,
 verifyCheckpointWitnessSuccessionProposalRegister205 as verify,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_205 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-205.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const key=()=>generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'});
const roster=()=>[{namespace:'neo205',custodianId:'witness-a',publicKeyPem:key(),status:'ACTIVE'},
 {namespace:'neo205',custodianId:'witness-b',publicKeyPem:key(),status:'ACTIVE'}];
const reviewers=()=>[{role:'OWNER',reviewerId:'owner-001',publicKeyPem:key(),status:'ACTIVE'},
 {role:'SECURITY',reviewerId:'security-001',publicKeyPem:key(),status:'ACTIVE'}];
const context=()=>({register:[],upstream:{},registerFloor:genesis,
 checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace:'neo205',witnessDigest:a},
 checkpointFloor:genesis,trustedReviewers:reviewers()});
const proposal=()=>({schema:'NEO-204-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo205',transitionId:'transition-205',checkpointPosition:{count:1,head:z},
 registerPosition:{count:1,head:z},previousWitnessDigest:a,
 proposedWitnessDigest:b,action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const entry=()=>({sequence:1,previousHash:z,proposal:proposal(),newRoster:roster(),
 attestations:[],reviewers:reviewers(),hash:a});
const denied=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-205 immutable independently anchored genesis',()=>{
 assert.deepEqual(genesis,{count:0,head:z});assert.equal(Object.isFrozen(genesis),true);
});
test('NEO-205 empty historical register stays HOLD without authority',()=>{
 const r=verify([],context(),genesis);assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-205 rejects absent independent register floor',()=>denied(verify([],context(),null)));
test('NEO-205 rejects noncanonical floor head',()=>denied(verify([],context(),{count:0,head:'X'.repeat(64)})));
test('NEO-205 rejects external genesis fork',()=>denied(verify([],context(),{count:0,head:a})));
test('NEO-205 rejects rollback below external floor',()=>denied(verify([],context(),{count:1,head:a})));
test('NEO-205 rejects unexpected external floor fields',()=>denied(verify([],context(),{count:0,head:z,activate:true})));
test('NEO-205 refuses missing context',()=>denied(verify([],null,genesis)));
test('NEO-205 refuses injected trusted context keys',()=>denied(verify([],{...context(),activate:true},genesis)));
test('NEO-205 refuses missing explicit trusted reviewer roster for evidence',()=>{
 const c=context();delete c.trustedReviewers;denied(verify([entry()],c,genesis));
});
test('NEO-205 refuses unpinned reviewer roster for evidence',()=>{
 const c=context();c.trustedReviewers=null;denied(verify([entry()],c,genesis));
});
test('NEO-205 refuses partial reviewer trust for evidence',()=>{
 const c=context();c.trustedReviewers=c.trustedReviewers.slice(0,1);
 denied(verify([entry()],c,genesis));
});
test('NEO-205 refuses invalid predecessor',()=>{
 const e=entry();e.previousHash=a;denied(verify([e],context(),genesis));
});
test('NEO-205 refuses nonmonotone sequence',()=>{
 const e=entry();e.sequence=2;denied(verify([e],context(),genesis));
});
test('NEO-205 refuses additional activation field',()=>{
 const e=entry();e.authorized=true;denied(verify([e],context(),genesis));
});
test('NEO-205 refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;denied(verify([e],context(),genesis));
});
test('NEO-205 does not accept unsigned NEO-204 proposal',()=>denied(verify([entry()],context(),genesis)));
test('NEO-205 refuses oversized evidence ledger',()=>{
 denied(verify(Array.from({length:65},entry),context(),genesis));
});
test('NEO-205 proposal entry hash is order-invariant for attestation and reviewer order',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,e.attestations,e.reviewers);
 assert.equal(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});
test('NEO-205 proposal entry hash binds predecessor and sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 assert.notEqual(h,entryHash(1,a,e.proposal,e.newRoster,[],e.reviewers));
 assert.notEqual(h,entryHash(2,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 proposal entry hash binds transition identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.transitionId='transition-other';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 proposal entry hash rejects shared witness key',()=>{
 const e=entry();e.newRoster[1].publicKeyPem=e.newRoster[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ROSTER/);
});
test('NEO-205 proposal entry hash rejects malformed reviewer key',()=>{
 const e=entry();e.reviewers[0].publicKeyPem='invalid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_REVIEWER_KEY/);
});

test('NEO-205 register commitment binds proposed witness public key',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[1].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 register commitment binds reviewer identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].reviewerId='owner-002';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 register commitment binds Ed25519 attestation bytes',()=>{
 const e=entry(),first=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,1).toString('base64')}],
 second=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,2).toString('base64')}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,first,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,second,e.reviewers));
});
test('NEO-205 register commitment rejects malformed attestation envelope',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[{role:'OWNER',signature:'x'}],e.reviewers),
 /INVALID_NEO_205_ATTESTATION/);
});

test('NEO-205 entry commitment refuses unrecognized proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-136-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 entry commitment refuses unauthorized activation action',()=>{
 const e=entry();e.proposal.action='ACTIVATE';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 entry commitment refuses additional proposal authority field',()=>{
 const e=entry();e.proposal.authorized=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 entry commitment refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 entry commitment rejects wrong namespace format',()=>{
 const e=entry();e.proposal.namespace='with spaces';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 register refuses duplicate entries with unverified historical signatures',()=>{
 const e=entry();const e2=entry();e2.sequence=2;e2.previousHash=e.hash;
 denied(verify([e,e2],context(),genesis));
});
test('NEO-205 cannot authorize empty register from a valid genesis anchor',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});

test('NEO-205 rejects historical NEO-140 schema in entry commitment',()=>{
 const e=entry();e.proposal.schema='NEO-140-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 proposal hash commits checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 proposal hash commits register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 proposed digest mismatch changes register commitment',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.proposedWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 register rejects invalid external pin count',()=>{
 denied(verify([],context(),{count:65,head:z}));
});
test('NEO-205 register rejects negative external pin count',()=>{
 denied(verify([],context(),{count:-1,head:z}));
});
test('NEO-205 register rejects an untrusted inherited reviewer list',()=>{
 const c=context();c.trustedReviewers=[{role:'OWNER',reviewerId:'owner-001'}];
 denied(verify([entry()],c,genesis));
});
test('NEO-205 canonical register hash is independent of reviewer order',()=>{
 const e=entry();
 assert.equal(entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});

test('NEO-205 rejects legacy NEO-144 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-144-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed attestation encoding at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'owner-001',signature:'invalid'}],e.reviewers),
  /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 rejects unexpected attestation role at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'ADMIN',signerId:'owner-001',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 rejects incorrect attestation signer syntax',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'with spaces',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 rejects inactive reviewer in hash input',()=>{
 const e=entry();e.reviewers[0].status='REVOKED';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_205_REVIEWER/);
});
test('NEO-205 rejects nonreviewer identity role in hash input',()=>{
 const e=entry();e.reviewers[0].role='ADMIN';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_205_REVIEWER/);
});
test('NEO-205 rejects invalid reviewer identity syntax',()=>{
 const e=entry();e.reviewers[0].reviewerId='owner name';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_205_REVIEWER/);
});
test('NEO-205 rejects missing reviewer quorum for entry commitment',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice(0,1)),
  /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 register commitment binds incumbent witness digest',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.previousWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 fails closed on truncated independently pinned history',()=>{
 denied(verify([],context(),{count:1,head:a}));
});

test('NEO-205 rejects duplicate reviewer roles at commitment boundary',()=>{
 const e=entry();e.reviewers[1].role='OWNER';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_205_REVIEWER/);
});
test('NEO-205 rejects duplicate reviewer identities at commitment boundary',()=>{
 const e=entry();e.reviewers[1].reviewerId=e.reviewers[0].reviewerId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_205_REVIEWER/);
});
test('NEO-205 rejects duplicate Ed25519 reviewer public keys',()=>{
 const e=entry();e.reviewers[1].publicKeyPem=e.reviewers[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_205_REVIEWER/);
});
test('NEO-205 rejects wrong previous proposal signing schema',()=>{
 const e=entry();e.proposal.schema='NEO-148-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 hash commits historical checkpoint sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 hash commits historical register sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 hash commits OWNER and SECURITY role association',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 const tmp=e.reviewers[0].role;e.reviewers[0].role=e.reviewers[1].role;
 e.reviewers[1].role=tmp;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects malformed proposal namespace before hashing',()=>{
 const e=entry();e.proposal.namespace='not valid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects extra privileged flags on signed register entries',()=>{
 const e=entry();e.merge=true;denied(verify([e],context(),genesis));
});
test('NEO-205 binds attestation signer roles to signature commitments',()=>{
 const e=entry(),signature=Buffer.alloc(64,6).toString('base64');
 const x=[{role:'OWNER',signerId:'owner-001',signature}];
 const y=[{role:'SECURITY',signerId:'owner-001',signature}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,x,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,y,e.reviewers));
});

test('NEO-205 refuses duplicate signer role and identity at commitment boundary',()=>{
 const e=entry(),signature=Buffer.alloc(64,3).toString('base64');
 const slot={role:'OWNER',signerId:'owner-001',signature};
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[slot,slot],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 refuses duplicated signer slot with different signature bytes',()=>{
 const e=entry(),a1=Buffer.alloc(64,1).toString('base64'),
 a2=Buffer.alloc(64,2).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:a1},
 {role:'OWNER',signerId:'owner-001',signature:a2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 distinguishes same signer in old and new witness roles',()=>{
 const e=entry(),signature=Buffer.alloc(64,4).toString('base64');
 const a=[{role:'OLD_CHECKPOINT_WITNESS',signerId:'witness-a',signature},
 {role:'NEW_CHECKPOINT_WITNESS',signerId:'witness-a',signature}];
 assert.match(entryHash(1,z,e.proposal,e.newRoster,a,e.reviewers),/^[0-9a-f]{64}$/);
});
test('NEO-205 rejects malformed signing bytes even for valid role',()=>{
 const e=entry();assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
 [{role:'OWNER',signerId:'owner-001',signature:'###'}],e.reviewers),
 /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 binds successor witnesses to NEO-202 root domain',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[0].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 does not accept a missing independent reviewer in upstream proof',()=>{
 const c=context();c.trustedReviewers=[];
 denied(verify([entry()],c,genesis));
});
test('NEO-205 rejects a downgraded legacy NEO-152 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-152-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 never authorizes empty trusted register',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.position.head,z);
});

test('NEO-205 refuses unauthorized top-level historical register metadata',()=>{
 const e=entry();e.issuedAuthority='OWNER';
 denied(verify([e],context(),genesis));
});
test('NEO-205 binding changes when signed transition action changes',()=>{
 const e=entry();e.proposal.action='ACTIVATE_WITNESS';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects a register floor with unsafe numeric count',()=>{
 denied(verify([],context(),{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-205 rejects a register floor with noninteger count',()=>{
 denied(verify([],context(),{count:0.5,head:z}));
});
test('NEO-205 refuses reviewer key reused across OWNER and SECURITY',()=>{
 const e=entry();e.reviewers[1].publicKeyPem=e.reviewers[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/DUPLICATE_NEO_205_REVIEWER/);
});
test('NEO-205 canonical commitment binds exact identity and role of reviewer',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].reviewerId='owner-999';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects a signature with a duplicate role-specific signer slot',()=>{
 const e=entry(),a1=Buffer.alloc(64,3).toString('base64'),
 a2=Buffer.alloc(64,4).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'SECURITY',signerId:'security-001',signature:a1},
 {role:'SECURITY',signerId:'security-001',signature:a2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 refuses unsigned candidate despite matching synthetic hash',()=>{
 const e=entry();e.hash=entryHash(e.sequence,e.previousHash,
 e.proposal,e.newRoster,e.attestations,e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 refuses cross-version NEO-156 signed evidence',()=>{
 const e=entry();e.proposal.schema='NEO-156-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 zero-entry register never grants signing authority',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});

test('NEO-205 rejects unsigned proposal even if entry commitment is perfectly recomputed',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 refuses duplicate signer slot with distinct signature values',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 binds proposed witness identities to canonical Ed25519 SPKI root',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[1].custodianId='witness-c';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 denies valid-shape replay of stale external floor',()=>{
 denied(verify([],context(),{count:1,head:a}));
});
test('NEO-205 refuses unauthorized trusted reviewer metadata',()=>{
 const c=context();c.trustedReviewers[0].activate=true;
 denied(verify([entry()],c,genesis));
});
test('NEO-205 entry commitment rejects mismatched successor roster namespace',()=>{
 const e=entry();e.newRoster[0].namespace='other';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ROSTER/);
});
test('NEO-205 rejects cross-domain legacy NEO-160 proposal',()=>{
 const e=entry();e.proposal.schema='NEO-160-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects invalid external floor with authority field',()=>{
 denied(verify([],context(),{...genesis,authorized:true}));
});
test('NEO-205 rejects role escalation in a signed attestation commitment',()=>{
 const e=entry(),signature=Buffer.alloc(64,9).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'ROOT_ADMIN',signerId:'owner-001',signature}],e.reviewers),
 /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 stays HOLD on canonical empty historical genesis',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});

test('NEO-205 rejects a floor with a wrong genesis head despite valid shape',()=>{
 denied(verify([],context(),{count:0,head:a}));
});
test('NEO-205 commitment rejects predecessor hash with uppercase characters',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,'A'.repeat(64),e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 commitment rejects cross-version NEO-164 transition',()=>{
 const e=entry();e.proposal.schema='NEO-164-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});
test('NEO-205 register identity is committed separately from successor key identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.transitionId='transition-replacement';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects inactive SECURITY reviewer at commitment construction',()=>{
 const e=entry();e.reviewers[1].status='REVOKED';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_REVIEWER/);
});
test('NEO-205 rejects missing signature role even for valid-looking Ed25519 data',()=>{
 const e=entry(),signature=Buffer.alloc(64,3).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
 [{signerId:'owner-001',signature}],e.reviewers),
 /INVALID_NEO_205_ATTESTATION/);
});
test('NEO-205 rejects an external floor that is beyond the available entries',()=>{
 denied(verify([],context(),{count:2,head:a}));
});
test('NEO-205 never treats hash-only candidate evidence as authorization',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 const r=verify([e],context(),genesis);denied(r);assert.equal(r.authorized,false);
});

test('NEO-205 refuses an inherited NEO-168 signature schema',()=>{
 const e=entry();e.proposal.schema='NEO-168-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 preserves authenticated empty-register genesis but never grants authority',()=>{
 const r=verify([],context(),genesis);assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-205 rejects immutable entry with the wrong SHA predecessor even if syntactically valid',()=>{
 const e=entry();e.previousHash='f'.repeat(64);
 denied(verify([e],context(),genesis));
});
test('NEO-205 rejects a floor count beyond recorded evidence',()=>{
 denied(verify([],context(),{count:1,head:a}));
});
test('NEO-205 refuses unauthorized deployment metadata on signed proposal',()=>{
 const e=entry();e.proposal.deploy=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 binds Ed25519 reviewer public key substitution at hash boundary',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 refuses reusing SECURITY signature slot with different encoded signatures',()=>{
 const e=entry(),sig1=Buffer.alloc(64,3).toString('base64'),
 sig2=Buffer.alloc(64,4).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'SECURITY',signerId:'security-001',signature:sig1},
 {role:'SECURITY',signerId:'security-001',signature:sig2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 never accepts a synthetic SHA commitment without authenticated historical signatures',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 const result=verify([e],context(),genesis);denied(result);
});

test('NEO-205 rejects previous NEO-172 proposal schema at commitment construction',()=>{
 const e=entry();e.proposal.schema='NEO-172-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 binds exact independent checkpoint hash in register entry',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects a duplicated Ed25519 signer slot even with distinct bytes',()=>{
 const e=entry(),first=Buffer.alloc(64,2).toString('base64'),
 second=Buffer.alloc(64,9).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:first},
 {role:'OWNER',signerId:'owner-001',signature:second}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 rejects unauthorized checkpoint writer override metadata',()=>{
 const e=entry();e.writerOverride=true;
 denied(verify([e],context(),genesis));
});
test('NEO-205 refuses a noncanonical externally pinned register root',()=>{
 denied(verify([],context(),{count:0,head:'A'.repeat(64)}));
});
test('NEO-205 retains immutable genesis and no authority on empty historical register',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.position.head,z);
});
test('NEO-205 refuses forged signature evidence even when its entry hash is correct',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,e.attestations,e.reviewers);
 const r=verify([e],context(),genesis);denied(r);
});
test('NEO-205 rejects unauthorized activation in signed proposal action',()=>{
 const e=entry();e.proposal.action='ACTIVATE';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});

test('NEO-205 rejects replaying NEO-176 schema under new register commitment',()=>{
 const e=entry();e.proposal.schema='NEO-176-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 SHA-256 binds exact NEO-202 historical checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 SHA-256 binds proposed NEO-202 witness roster membership',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[1].custodianId='witness-replacement';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects multiple endorsements for the exact same role and signer',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 independent genesis floor cannot be elevated to execution authority',()=>{
 denied(verify([],context(),{count:0,head:z,execute:true}));
});
test('NEO-205 refuses forked external genesis head without any proposal',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 rejects a noncanonical reviewer public key substitution at commitment',()=>{
 const e=entry();e.reviewers[0].publicKeyPem='not a key';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_REVIEWER_KEY/);
});
test('NEO-205 rejects a syntactically valid but unsigned proposal entry',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,e.attestations,e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 does not grant authorization for authenticated empty history',()=>{
 const result=verify([],context(),genesis);
 assert.equal(result.ok,true);assert.equal(result.authorized,false);
 assert.equal(result.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});
test('NEO-205 denies a proposed successor key rotation command',()=>{
 const e=entry();e.proposal.action='ROTATE';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_205_ENTRY/);
});

test('NEO-205 rejects legacy NEO-180 schema at the hash boundary',()=>{
 const e=entry();e.proposal.schema='NEO-180-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed checkpoint position before making commitment',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed register position before making commitment',()=>{
 const e=entry();e.proposal.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects identical incumbent and proposed roots before commitment',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed incumbent witness digest',()=>{
 const e=entry();e.proposal.previousWitnessDigest='invalid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 binds NEO-202 historical checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects reuse of a signer slot even with different signatures',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 denies missing external anti-rollback floor',()=>{
 denied(verify([],context(),null));
});
test('NEO-205 rejects a forked external genesis anchor',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 never authenticates unsigned proposals solely from correct SHA-256',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});

test('NEO-205 rejects predecessor NEO-184 proposal schema at commitment construction',()=>{
 const e=entry();e.proposal.schema='NEO-184-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses a proposed witness root identical to current root',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects zero historical NEO-202 checkpoint position',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects zero historical NEO-185 proposal-register position',()=>{
 const e=entry();e.proposal.registerPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses a malformed proposed roster root digest',()=>{
 const e=entry();e.proposal.proposedWitnessDigest='NOT_HASH';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 commits NEO-202 historical checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 commits NEO-185 historical register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='f'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 refuses an external rollback floor with unauthorized authority field',()=>{
 denied(verify([],context(),{count:0,head:z,authorize:true}));
});
test('NEO-205 refuses a forked independently supplied genesis head',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 does not authenticate unsigned NEO-204 proposal from hash alone',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 rejects duplicate role/signer endorsements within a commitment',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 refuses an attempted deployment action at hash construction',()=>{
 const e=entry();e.proposal.action='DEPLOY';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});

test('NEO-205 rejects legacy NEO-188 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-188-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects identical old and successor witness roots',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects zero NEO-202 checkpoint sequence position',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects invalid historical NEO-189 register head before hash',()=>{
 const e=entry();e.proposal.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects unauthorized deploy action in signed proposal',()=>{
 const e=entry();e.proposal.action='DEPLOY';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 commits exact historical NEO-202 checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='f'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 commits exact historical NEO-189 proposal register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 refuses unauthorized authority field in independent floor',()=>{
 denied(verify([],context(),{count:0,head:z,authorize:true}));
});
test('NEO-205 refuses independent genesis floor with non-genesis head',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 denies correctly hashed but unsigned NEO-204 proposal',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 rejects repeated signer role/ID slots before commitment',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 rejects noncanonical witness root digest',()=>{
 const e=entry();e.proposal.previousWitnessDigest='INVALID';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});

test('NEO-205 rejects NEO-192 schema downgrade at entry hash construction',()=>{
 const e=entry();e.proposal.schema='NEO-192-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses a proposed witness root equal to the incumbent root',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects zero NEO-202 checkpoint history count',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed NEO-193 register history head',()=>{
 const e=entry();e.proposal.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects unauthorized deployment action',()=>{
 const e=entry();e.proposal.action='DEPLOY';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 binds exact NEO-202 checkpoint position head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='f'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 binds exact NEO-193 register position head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects external antirollback anchor with authority field',()=>{
 denied(verify([],context(),{count:0,head:z,authorize:true}));
});
test('NEO-205 rejects externally submitted noncanonical genesis',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 rejects unsigned proposal even with correct SHA-256 entry digest',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 rejects repeated role and signer ID in signed register commitment',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 rejects malformed SHA-256 incumbent witness root',()=>{
 const e=entry();e.proposal.previousWitnessDigest='INVALID';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses unauthenticated reviewer roster on populated register',()=>{
 const e=entry(),ctx=context();ctx.trustedReviewers=[];
 denied(verify([e],ctx,genesis));
});
test('NEO-205 refuses invalid external count or head type',()=>{
 denied(verify([],context(),{count:'0',head:z}));
 denied(verify([],context(),{count:0,head:'NOT_A_HASH'}));
});

test('NEO-205 rejects legacy NEO-196 signed proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-196-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses identical incumbent and proposed witness roots',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects zero NEO-202 signed checkpoint position',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects malformed NEO-197 historical register position',()=>{
 const e=entry();e.proposal.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses executable deployment action instead of HOLD proposal',()=>{
 const e=entry();e.proposal.action='DEPLOY';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 commits exact NEO-202 historical checkpoint SHA-256 head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='f'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 commits exact NEO-197 historical register SHA-256 head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 fails closed on a privilege-bearing external count/head floor',()=>{
 denied(verify([],context(),{count:0,head:z,authorize:true}));
});
test('NEO-205 refuses a conflicting external genesis digest',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 does not mistake an unsigned NEO-204 proposal hash for authentication',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 refuses repeated role and signer ID attestations',()=>{
 const e=entry(),s1=Buffer.alloc(64,5).toString('base64'),
 s2=Buffer.alloc(64,6).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:s1},
 {role:'OWNER',signerId:'owner-001',signature:s2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 rejects malformed incumbent witness-root SHA-256 digest',()=>{
 const e=entry();e.proposal.previousWitnessDigest='INVALID';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects absent independently pinned reviewers for a populated register',()=>{
 const e=entry(),ctx=context();ctx.trustedReviewers=[];
 denied(verify([e],ctx,genesis));
});
test('NEO-205 refuses wrong-type or nonhex independent rollback floors',()=>{
 denied(verify([],context(),{count:'0',head:z}));
 denied(verify([],context(),{count:0,head:'NOT_A_HASH'}));
});
test('NEO-205 refuses activation authority smuggled into a transition object',()=>{
 const e=entry();e.proposal.activate=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 immutable genesis anchor cannot be assigned a forged digest',()=>{
 assert.equal(Object.isFrozen(genesis),true);
 assert.deepEqual(genesis,{count:0,head:z});
});

test('NEO-205 rejects deprecated NEO-200 succession signing schema',()=>{
 const e=entry();e.proposal.schema='NEO-200-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 rejects no-op successor root',()=>{
 const e=entry();e.proposal.proposedWitnessDigest=e.proposal.previousWitnessDigest;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses zero historical NEO-202 checkpoint count',()=>{
 const e=entry();e.proposal.checkpointPosition.count=0;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses invalid NEO-201 historical register head',()=>{
 const e=entry();e.proposal.registerPosition.head='Z'.repeat(64);
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 refuses an executable delegation action',()=>{
 const e=entry();e.proposal.action='DELEGATE_AUTHORITY';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 entry hash commits NEO-202 checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='f'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 entry hash commits NEO-201 signed register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='e'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-205 rejects authority metadata on independent rollback anchor',()=>{
 denied(verify([],context(),{count:0,head:z,mayAuthorize:true}));
});
test('NEO-205 rejects forged genesis history root',()=>{
 denied(verify([],context(),{count:0,head:'f'.repeat(64)}));
});
test('NEO-205 never accepts an unsigned entry merely because its hash is valid',()=>{
 const e=entry();e.hash=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-205 rejects duplicate signers across one role and ID',()=>{
 const e=entry(),a1=Buffer.alloc(64,7).toString('base64'),
 a2=Buffer.alloc(64,8).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:a1},
 {role:'OWNER',signerId:'owner-001',signature:a2}],e.reviewers),
 /DUPLICATE_NEO_205_SIGNER_SLOT/);
});
test('NEO-205 refuses invalid incumbent witness SHA-256 digest',()=>{
 const e=entry();e.proposal.previousWitnessDigest='NOT_A_DIGEST';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 requires independent reviewer trust for nonempty history',()=>{
 const e=entry(),ctx=context();ctx.trustedReviewers=[];
 denied(verify([e],ctx,genesis));
});
test('NEO-205 rejects noninteger independent floor count',()=>{
 denied(verify([],context(),{count:'0',head:z}));
});
test('NEO-205 rejects authorization injection in the proposed transition',()=>{
 const e=entry();e.proposal.activate=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_205_ENTRY/);
});
test('NEO-205 remains read-only with canonical empty genesis',()=>{
 assert.equal(Object.isFrozen(genesis),true);
 assert.deepEqual(genesis,{count:0,head:z});
});
test('NEO-205 rejects a malformed external floor digest',()=>{
 denied(verify([],context(),{count:0,head:'not-a-sha256'}));
});
test('NEO-205 binds transition ID to entry commitment',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.transitionId='transition-alternative';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
