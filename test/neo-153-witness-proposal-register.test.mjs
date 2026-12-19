import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {checkpointWitnessSuccessionProposalEntryHash153 as entryHash,
 verifyCheckpointWitnessSuccessionProposalRegister153 as verify,
 INITIAL_CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_POSITION_153 as genesis}
 from '../src/cas-receipt-signer-succession-checkpoint-witness-register-153.mjs';

const z='0'.repeat(64),a='a'.repeat(64),b='b'.repeat(64);
const key=()=>generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'});
const roster=()=>[{namespace:'neo153',custodianId:'witness-a',publicKeyPem:key(),status:'ACTIVE'},
 {namespace:'neo153',custodianId:'witness-b',publicKeyPem:key(),status:'ACTIVE'}];
const reviewers=()=>[{role:'OWNER',reviewerId:'owner-001',publicKeyPem:key(),status:'ACTIVE'},
 {role:'SECURITY',reviewerId:'security-001',publicKeyPem:key(),status:'ACTIVE'}];
const context=()=>({register:[],upstream:{},registerFloor:genesis,
 checkpoints:[],witnessSnapshots:[],externalWitnessPin:{namespace:'neo153',witnessDigest:a},
 checkpointFloor:genesis,trustedReviewers:reviewers()});
const proposal=()=>({schema:'NEO-152-CHECKPOINT-WITNESS-SUCCESSION-v1',
 namespace:'neo153',transitionId:'transition-153',checkpointPosition:{count:1,head:z},
 registerPosition:{count:1,head:z},previousWitnessDigest:a,
 proposedWitnessDigest:b,action:'PROPOSE_CHECKPOINT_WITNESS_SUCCESSION_HOLD'});
const entry=()=>({sequence:1,previousHash:z,proposal:proposal(),newRoster:roster(),
 attestations:[],reviewers:reviewers(),hash:a});
const denied=r=>{assert.equal(r.ok,false);assert.equal(r.phase,'HOLD');
 assert.equal(r.authorized,false);assert.equal(r.candidate,null);};

test('NEO-153 immutable independently anchored genesis',()=>{
 assert.deepEqual(genesis,{count:0,head:z});assert.equal(Object.isFrozen(genesis),true);
});
test('NEO-153 empty historical register stays HOLD without authority',()=>{
 const r=verify([],context(),genesis);assert.equal(r.ok,true);
 assert.equal(r.authorized,false);assert.deepEqual(r.candidate.position,genesis);
});
test('NEO-153 rejects absent independent register floor',()=>denied(verify([],context(),null)));
test('NEO-153 rejects noncanonical floor head',()=>denied(verify([],context(),{count:0,head:'X'.repeat(64)})));
test('NEO-153 rejects external genesis fork',()=>denied(verify([],context(),{count:0,head:a})));
test('NEO-153 rejects rollback below external floor',()=>denied(verify([],context(),{count:1,head:a})));
test('NEO-153 rejects unexpected external floor fields',()=>denied(verify([],context(),{count:0,head:z,activate:true})));
test('NEO-153 refuses missing context',()=>denied(verify([],null,genesis)));
test('NEO-153 refuses injected trusted context keys',()=>denied(verify([],{...context(),activate:true},genesis)));
test('NEO-153 refuses missing explicit trusted reviewer roster for evidence',()=>{
 const c=context();delete c.trustedReviewers;denied(verify([entry()],c,genesis));
});
test('NEO-153 refuses unpinned reviewer roster for evidence',()=>{
 const c=context();c.trustedReviewers=null;denied(verify([entry()],c,genesis));
});
test('NEO-153 refuses partial reviewer trust for evidence',()=>{
 const c=context();c.trustedReviewers=c.trustedReviewers.slice(0,1);
 denied(verify([entry()],c,genesis));
});
test('NEO-153 refuses invalid predecessor',()=>{
 const e=entry();e.previousHash=a;denied(verify([e],context(),genesis));
});
test('NEO-153 refuses nonmonotone sequence',()=>{
 const e=entry();e.sequence=2;denied(verify([e],context(),genesis));
});
test('NEO-153 refuses additional activation field',()=>{
 const e=entry();e.authorized=true;denied(verify([e],context(),genesis));
});
test('NEO-153 refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;denied(verify([e],context(),genesis));
});
test('NEO-153 does not accept unsigned NEO-152 proposal',()=>denied(verify([entry()],context(),genesis)));
test('NEO-153 refuses oversized evidence ledger',()=>{
 denied(verify(Array.from({length:65},entry),context(),genesis));
});
test('NEO-153 proposal entry hash is order-invariant for attestation and reviewer order',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,e.attestations,e.reviewers);
 assert.equal(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});
test('NEO-153 proposal entry hash binds predecessor and sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 assert.notEqual(h,entryHash(1,a,e.proposal,e.newRoster,[],e.reviewers));
 assert.notEqual(h,entryHash(2,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 proposal entry hash binds transition identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.transitionId='transition-other';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 proposal entry hash rejects shared witness key',()=>{
 const e=entry();e.newRoster[1].publicKeyPem=e.newRoster[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ROSTER/);
});
test('NEO-153 proposal entry hash rejects malformed reviewer key',()=>{
 const e=entry();e.reviewers[0].publicKeyPem='invalid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_REVIEWER_KEY/);
});

test('NEO-153 register commitment binds proposed witness public key',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.newRoster[1].publicKeyPem=key();
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 register commitment binds reviewer identity',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.reviewers[0].reviewerId='owner-002';
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 register commitment binds Ed25519 attestation bytes',()=>{
 const e=entry(),first=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,1).toString('base64')}],
 second=[{role:'OWNER',signerId:'owner-001',signature:Buffer.alloc(64,2).toString('base64')}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,first,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,second,e.reviewers));
});
test('NEO-153 register commitment rejects malformed attestation envelope',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[{role:'OWNER',signature:'x'}],e.reviewers),
 /INVALID_NEO_153_ATTESTATION/);
});

test('NEO-153 entry commitment refuses unrecognized proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-136-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 entry commitment refuses unauthorized activation action',()=>{
 const e=entry();e.proposal.action='ACTIVATE';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 entry commitment refuses additional proposal authority field',()=>{
 const e=entry();e.proposal.authorized=true;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 entry commitment refuses missing proposal transition ID',()=>{
 const e=entry();delete e.proposal.transitionId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 entry commitment rejects wrong namespace format',()=>{
 const e=entry();e.proposal.namespace='with spaces';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 register refuses duplicate entries with unverified historical signatures',()=>{
 const e=entry();const e2=entry();e2.sequence=2;e2.previousHash=e.hash;
 denied(verify([e,e2],context(),genesis));
});
test('NEO-153 cannot authorize empty register from a valid genesis anchor',()=>{
 const r=verify([],context(),genesis);
 assert.equal(r.ok,true);assert.equal(r.authorized,false);
 assert.equal(r.phase,'CHECKPOINT_WITNESS_SUCCESSION_PROPOSAL_REGISTER_VERIFIED_HOLD');
});

test('NEO-153 rejects historical NEO-140 schema in entry commitment',()=>{
 const e=entry();e.proposal.schema='NEO-140-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 proposal hash commits checkpoint head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 proposal hash commits register head',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.head='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 proposed digest mismatch changes register commitment',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.proposedWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 register rejects invalid external pin count',()=>{
 denied(verify([],context(),{count:65,head:z}));
});
test('NEO-153 register rejects negative external pin count',()=>{
 denied(verify([],context(),{count:-1,head:z}));
});
test('NEO-153 register rejects an untrusted inherited reviewer list',()=>{
 const c=context();c.trustedReviewers=[{role:'OWNER',reviewerId:'owner-001'}];
 denied(verify([entry()],c,genesis));
});
test('NEO-153 canonical register hash is independent of reviewer order',()=>{
 const e=entry();
 assert.equal(entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice().reverse()));
});

test('NEO-153 rejects legacy NEO-144 proposal schema',()=>{
 const e=entry();e.proposal.schema='NEO-144-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),/INVALID_NEO_153_ENTRY/);
});
test('NEO-153 rejects malformed attestation encoding at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'owner-001',signature:'invalid'}],e.reviewers),
  /INVALID_NEO_153_ATTESTATION/);
});
test('NEO-153 rejects unexpected attestation role at hash boundary',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'ADMIN',signerId:'owner-001',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_153_ATTESTATION/);
});
test('NEO-153 rejects incorrect attestation signer syntax',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,
  [{role:'OWNER',signerId:'with spaces',signature:Buffer.alloc(64).toString('base64')}],e.reviewers),
  /INVALID_NEO_153_ATTESTATION/);
});
test('NEO-153 rejects inactive reviewer in hash input',()=>{
 const e=entry();e.reviewers[0].status='REVOKED';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_153_REVIEWER/);
});
test('NEO-153 rejects nonreviewer identity role in hash input',()=>{
 const e=entry();e.reviewers[0].role='ADMIN';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_153_REVIEWER/);
});
test('NEO-153 rejects invalid reviewer identity syntax',()=>{
 const e=entry();e.reviewers[0].reviewerId='owner name';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
  /INVALID_NEO_153_REVIEWER/);
});
test('NEO-153 rejects missing reviewer quorum for entry commitment',()=>{
 const e=entry();
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers.slice(0,1)),
  /INVALID_NEO_153_ENTRY/);
});
test('NEO-153 register commitment binds incumbent witness digest',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.previousWitnessDigest='c'.repeat(64);
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 fails closed on truncated independently pinned history',()=>{
 denied(verify([],context(),{count:1,head:a}));
});

test('NEO-153 rejects duplicate reviewer roles at commitment boundary',()=>{
 const e=entry();e.reviewers[1].role='OWNER';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_153_REVIEWER/);
});
test('NEO-153 rejects duplicate reviewer identities at commitment boundary',()=>{
 const e=entry();e.reviewers[1].reviewerId=e.reviewers[0].reviewerId;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_153_REVIEWER/);
});
test('NEO-153 rejects duplicate Ed25519 reviewer public keys',()=>{
 const e=entry();e.reviewers[1].publicKeyPem=e.reviewers[0].publicKeyPem;
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /DUPLICATE_NEO_153_REVIEWER/);
});
test('NEO-153 rejects wrong previous proposal signing schema',()=>{
 const e=entry();e.proposal.schema='NEO-148-CHECKPOINT-WITNESS-SUCCESSION-v1';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_153_ENTRY/);
});
test('NEO-153 hash commits historical checkpoint sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.checkpointPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 hash commits historical register sequence',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 e.proposal.registerPosition.count=2;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 hash commits OWNER and SECURITY role association',()=>{
 const e=entry(),h=entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers);
 const tmp=e.reviewers[0].role;e.reviewers[0].role=e.reviewers[1].role;
 e.reviewers[1].role=tmp;
 assert.notEqual(h,entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers));
});
test('NEO-153 rejects malformed proposal namespace before hashing',()=>{
 const e=entry();e.proposal.namespace='not valid';
 assert.throws(()=>entryHash(1,z,e.proposal,e.newRoster,[],e.reviewers),
 /INVALID_NEO_153_ENTRY/);
});
test('NEO-153 rejects extra privileged flags on signed register entries',()=>{
 const e=entry();e.merge=true;denied(verify([e],context(),genesis));
});
test('NEO-153 binds attestation signer roles to signature commitments',()=>{
 const e=entry(),signature=Buffer.alloc(64,6).toString('base64');
 const x=[{role:'OWNER',signerId:'owner-001',signature}];
 const y=[{role:'SECURITY',signerId:'owner-001',signature}];
 assert.notEqual(entryHash(1,z,e.proposal,e.newRoster,x,e.reviewers),
 entryHash(1,z,e.proposal,e.newRoster,y,e.reviewers));
});
