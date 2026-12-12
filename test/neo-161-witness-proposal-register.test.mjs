import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionProposalEntryHash161 as entryHash,
 verifyCheckpointWitnessSuccessionProposalRegister161 as verify,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_161 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-161.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const key=()=>generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'});
const roster=()=>[{namespace:'neo161',custodianId:'witness-a',publicKeyPem:key(),status:'ACTIVE'},
 {namespace:'neo161',custodianId:'witness-b',publicKeyPem:key(),status:'ACTIVE'}];
const reviewers=()=>[{role:'OWNER',reviewerId:'owner-001',publicKeyPem:key(),status:'ACTIVE'},
 {role:'SECURITY',reviewerId:'security-001',publicKeyPem:key(),status:'ACTIVE'}];
const context=()=>({register:[],upstream:{},registerFloor:genesis,
 checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace:'neo161',witnessDigest:a},
 checkpointFloor:genesis,trustedReviewers:reviewers()});
const proposal=()=>({schema:'NEO-160-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo161',transitionId:'transition-161',checkpointPosition:{count:1,head:z},
 registerPosition:{count:1,head:z},previousWitnessDigest:a,
 proposedWitnessDigest:b,action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const entry=()=>({sequence:1,previousHash:z,proposal:proposal(),newRoster:roster(),
 attestations:[],reviewers:reviewers(),hash:a});
const denied=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-161 immutable independently anchored genesis',()=>{
 assert.deepEqual(genesis,{count:0,head:z});assert.equal(Object.isFrozen(genesis),true);
});
test('NEO-161 empty historical register stays HOLD without authority',()=>{
 const r=verify([],context(),genesis);assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-161 rejects absent independent register floor',()=>denied(verify([],context(),null)));
test('NEO-161 rejects noncanonical floor head',()=>denied(verify([],context(),{count:0,head:'X'.repeat(64)})));
test('NEO-161 rejects external genesis fork',()=>denied(verify([],context(),{count:0,head:a})));
test('NEO-161 rejects rollback below external floor',()=>denied(verify([],context(),{count:1,head:a})));
test('NEO-161 rejects unexpected external floor fields',()=>denied(verify([],context(),{count:0,head:z,activate:true})));
test('NEO-161 refuses missing context',()=>denied(verify([],null,genesis)));
test('NEO-161 refuses injected trusted context keys',()=>denied(verify([],{...context(),activate:true},genesis)));
test('NEO-161 refuses missing explicit trusted reviewer roster for evidence',()=>{
 const c=context();delete c.trustedReviewers;denied(verify([entry()],c,genesis));
});
test('NEO-161 refuses unpinned reviewer roster for evidence',()=>{
 const c=context();c.trustedReviewers=null;denied(verify([entry()],c,genesis));
});
test('NEO-161 refuses partial reviewer trust for evidence',()=>{
 const c=context();c.trustedReviewers=c.trustedReviewers.slice(0,1);
 denied(verify([entry()],c,genesis));
});
test('NEO-161 refuses invalid predecessor',()=>{
 const e=entry();e.previousHash=a;denied(verify([e],context(),genesis));
});
test('NEO-161 refuses nonmonotone sequence',()=>{
 const e=entry();e.sequence=2;denied(verify([e],context(),genesis));
});
test('NEO-161 refuses additional activation field',()=>{
 const e=entry();e.authorized=true;denied(verify([e],context(),genesis));
});
test('NEO-161 refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;denied(verify([e],context(),genesis));
});
test('NEO-161 does not accept unsigned NEO-160 proposal',()=>denied(verify([entry()],context(),genesis)));
test('NEO-161 refuses oversized evidence ledger',()=>{
 denied(verify(Array.from({length:65},entry),context(),genesis));
});
test('NEO-161 proposal entry hash is order-invariant for attestation and reviewer order',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,e.attestations,e.reviewers);
 assert.equal(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});
test('NEO-161 proposal entry hash binds predecessor and sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 assert.notEqual(h,entryHash(1,a,e.proposal,e.newRoster,[],e.reviewers));
 assert.notEqual(h,entryHash(2,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 proposal entry hash binds transition identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.transitionId='transition-other';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 proposal entry hash rejects shared witness key',()=>{
 const e=entry();e.newRoster[1].publicKeyPem=e.newRoster[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ROSTER/);
});
test('NEO-161 proposal entry hash rejects malformed reviewer key',()=>{
 const e=entry();e.reviewers[0].publicKeyPem='invalid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_REVIEWER_KEY/);
});

test('NEO-161 register commitment binds proposed witness public key',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[1].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 register commitment binds reviewer identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].reviewerId='owner-002';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 register commitment binds Ed25519 attestation bytes',()=>{
 const e=entry(),first=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,1).toString('base64')}],
 second=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,2).toString('base64')}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,first,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,second,e.reviewers));
});
test('NEO-161 register commitment rejects malformed attestation envelope',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[{role:'OWNER',signature:'x'}],e.reviewers),
 /INVALID_NEO_161_ATTESTATION/);
});

test('NEO-161 entry commitment refuses unrecognized proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-136-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 entry commitment refuses unauthorized activation action',()=>{
 const e=entry();e.proposal.action='ACTIVATE';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 entry commitment refuses additional proposal authority field',()=>{
 const e=entry();e.proposal.authorized=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 entry commitment refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 entry commitment rejects wrong namespace format',()=>{
 const e=entry();e.proposal.namespace='with spaces';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 register refuses duplicate entries with unverified historical signatures',()=>{
 const e=entry();const e2=entry();e2.sequence=2;e2.previousHash=e.hash;
 denied(verify([e,e2],context(),genesis));
});
test('NEO-161 cannot authorize empty register from a valid genesis anchor',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});

test('NEO-161 rejects historical NEO-140 schema in entry commitment',()=>{
 const e=entry();e.proposal.schema='NEO-140-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 proposal hash commits checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 proposal hash commits register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 proposed digest mismatch changes register commitment',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.proposedWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 register rejects invalid external pin count',()=>{
 denied(verify([],context(),{count:65,head:z}));
});
test('NEO-161 register rejects negative external pin count',()=>{
 denied(verify([],context(),{count:-1,head:z}));
});
test('NEO-161 register rejects an untrusted inherited reviewer list',()=>{
 const c=context();c.trustedReviewers=[{role:'OWNER',reviewerId:'owner-001'}];
 denied(verify([entry()],c,genesis));
});
test('NEO-161 canonical register hash is independent of reviewer order',()=>{
 const e=entry();
 assert.equal(entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});

test('NEO-161 rejects legacy NEO-144 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-144-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 rejects malformed attestation encoding at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'owner-001',signature:'invalid'}],e.reviewers),
  /INVALID_NEO_161_ATTESTATION/);
});
test('NEO-161 rejects unexpected attestation role at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'ADMIN',signerId:'owner-001',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_161_ATTESTATION/);
});
test('NEO-161 rejects incorrect attestation signer syntax',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'with spaces',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_161_ATTESTATION/);
});
test('NEO-161 rejects inactive reviewer in hash input',()=>{
 const e=entry();e.reviewers[0].status='REVOKED';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_161_REVIEWER/);
});
test('NEO-161 rejects nonreviewer identity role in hash input',()=>{
 const e=entry();e.reviewers[0].role='ADMIN';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_161_REVIEWER/);
});
test('NEO-161 rejects invalid reviewer identity syntax',()=>{
 const e=entry();e.reviewers[0].reviewerId='owner name';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_161_REVIEWER/);
});
test('NEO-161 rejects missing reviewer quorum for entry commitment',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice(0,1)),
  /INVALID_NEO_161_ENTRY/);
});
test('NEO-161 register commitment binds incumbent witness digest',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.previousWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 fails closed on truncated independently pinned history',()=>{
 denied(verify([],context(),{count:1,head:a}));
});

test('NEO-161 rejects duplicate reviewer roles at commitment boundary',()=>{
 const e=entry();e.reviewers[1].role='OWNER';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_161_REVIEWER/);
});
test('NEO-161 rejects duplicate reviewer identities at commitment boundary',()=>{
 const e=entry();e.reviewers[1].reviewerId=e.reviewers[0].reviewerId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_161_REVIEWER/);
});
test('NEO-161 rejects duplicate Ed25519 reviewer public keys',()=>{
 const e=entry();e.reviewers[1].publicKeyPem=e.reviewers[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_161_REVIEWER/);
});
test('NEO-161 rejects wrong previous proposal signing schema',()=>{
 const e=entry();e.proposal.schema='NEO-148-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_161_ENTRY/);
});
test('NEO-161 hash commits historical checkpoint sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 hash commits historical register sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 hash commits OWNER and SECURITY role association',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 const tmp=e.reviewers[0].role;e.reviewers[0].role=e.reviewers[1].role;
 e.reviewers[1].role=tmp;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 rejects malformed proposal namespace before hashing',()=>{
 const e=entry();e.proposal.namespace='not valid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_161_ENTRY/);
});
test('NEO-161 rejects extra privileged flags on signed register entries',()=>{
 const e=entry();e.merge=true;denied(verify([e],context(),genesis));
});
test('NEO-161 binds attestation signer roles to signature commitments',()=>{
 const e=entry(),signature=Buffer.alloc(64,6).toString('base64');
 const x=[{role:'OWNER',signerId:'owner-001',signature}];
 const y=[{role:'SECURITY',signerId:'owner-001',signature}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,x,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,y,e.reviewers));
});

test('NEO-161 refuses duplicate signer role and identity at commitment boundary',()=>{
 const e=entry(),signature=Buffer.alloc(64,3).toString('base64');
 const slot={role:'OWNER',signerId:'owner-001',signature};
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[slot,slot],e.reviewers),
 /DUPLICATE_NEO_161_SIGNER_SLOT/);
});
test('NEO-161 refuses duplicated signer slot with different signature bytes',()=>{
 const e=entry(),a1=Buffer.alloc(64,1).toString('base64'),
 a2=Buffer.alloc(64,2).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'OWNER',signerId:'owner-001',signature:a1},
 {role:'OWNER',signerId:'owner-001',signature:a2}],e.reviewers),
 /DUPLICATE_NEO_161_SIGNER_SLOT/);
});
test('NEO-161 distinguishes same signer in old and new witness roles',()=>{
 const e=entry(),signature=Buffer.alloc(64,4).toString('base64');
 const a=[{role:'OLD_CHECKPOINT_WITNESS',signerId:'witness-a',signature},
 {role:'NEW_CHECKPOINT_WITNESS',signerId:'witness-a',signature}];
 assert.match(entryHash(1,z,e.proposal,e.newRoster,a,e.reviewers),/^[0-9a-f]{64}$/);
});
test('NEO-161 rejects malformed signing bytes even for valid role',()=>{
 const e=entry();assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
 [{role:'OWNER',signerId:'owner-001',signature:'###'}],e.reviewers),
 /INVALID_NEO_161_ATTESTATION/);
});
test('NEO-161 binds successor witnesses to NEO-158 root domain',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[0].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 does not accept a missing independent reviewer in upstream proof',()=>{
 const c=context();c.trustedReviewers=[];
 denied(verify([entry()],c,genesis));
});
test('NEO-161 rejects a downgraded legacy NEO-152 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-152-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_161_ENTRY/);
});
test('NEO-161 never authorizes empty trusted register',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.candidate.position.head,z);
});

test('NEO-161 refuses unauthorized top-level historical register metadata',()=>{
 const e=entry();e.issuedAuthority='OWNER';
 denied(verify([e],context(),genesis));
});
test('NEO-161 binding changes when signed transition action changes',()=>{
 const e=entry();e.proposal.action='ACTIVATE_WITNESS';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 rejects a register floor with unsafe numeric count',()=>{
 denied(verify([],context(),{count:Number.MAX_SAFE_INTEGER+1,head:z}));
});
test('NEO-161 rejects a register floor with noninteger count',()=>{
 denied(verify([],context(),{count:0.5,head:z}));
});
test('NEO-161 refuses reviewer key reused across OWNER and SECURITY',()=>{
 const e=entry();e.reviewers[1].publicKeyPem=e.reviewers[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/DUPLICATE_NEO_161_REVIEWER/);
});
test('NEO-161 canonical commitment binds exact identity and role of reviewer',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].reviewerId='owner-999';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-161 rejects a signature with a duplicate role-specific signer slot',()=>{
 const e=entry(),a1=Buffer.alloc(64,3).toString('base64'),
 a2=Buffer.alloc(64,4).toString('base64');
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[
 {role:'SECURITY',signerId:'security-001',signature:a1},
 {role:'SECURITY',signerId:'security-001',signature:a2}],e.reviewers),
 /DUPLICATE_NEO_161_SIGNER_SLOT/);
});
test('NEO-161 refuses unsigned candidate despite matching synthetic hash',()=>{
 const e=entry();e.hash=entryHash(e.sequence,e.previousHash,
 e.proposal,e.newRoster,e.attestations,e.reviewers);
 denied(verify([e],context(),genesis));
});
test('NEO-161 refuses cross-version NEO-156 signed evidence',()=>{
 const e=entry();e.proposal.schema='NEO-156-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_161_ENTRY/);
});
test('NEO-161 zero-entry register never grants signing authority',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});
