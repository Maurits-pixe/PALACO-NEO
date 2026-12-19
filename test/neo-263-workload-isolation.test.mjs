import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {Worker} from 'node:worker_threads';
import {performance} from 'node:perf_hooks';
import {withHistoricalScanBudget as scope,scanHistoricalWitnessKeys as scan,
 verifyIndependentHistoricalKeySeparation263 as independent} from '../src/historical-witness-key-separation.mjs';

// Public material from ephemeral test keys; never production identities.
const publicPem=()=>generateKeyPairSync('ed25519').publicKey.export({format:'pem',type:'spki'});
const roster=[{publicKeyPem:publicPem()},{publicKeyPem:publicPem()}],independentPem=publicPem();
function hold(r){assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.ok(Object.isFrozen(r));}
function deny(r,reason){assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);assert.ok(Object.isFrozen(r));}
const root=context=>independent(210,roster,context,[]);
test('NEO-263 independent root returns only a frozen separation diagnostic',()=>{
 hold(root({history:[{publicKeyPem:independentPem}]}));
 deny(root({history:[{publicKeyPem:roster[0].publicKeyPem}]}),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
 hold(root({}));
});
test('NEO-263 active root cannot mint a fresh budget and can continue its own verification',()=>{
 hold(scope(()=>{
  deny(root({}),'NEO_263_INDEPENDENT_ROOT_REQUIRED');
  return scan(210,roster,{},[]);
 }));
 hold(root({}));
});
test('NEO-263 exhausted root retains exact denial and cannot mint a fresh independent budget',()=>{
 const r=scope(()=>{
  for(let i=0;i<128;i++)hold(scan(210,roster,{},[]));
  deny(scan(210,roster,{},[]),'NEO_219_TOTAL_SCANS_LIMIT');
  deny(root({}),'NEO_219_TOTAL_SCANS_LIMIT');
  return {ok:true};
 });
 deny(r,'NEO_219_TOTAL_SCANS_LIMIT');hold(root({}));
});
test('NEO-263 closed asynchronous descendant cannot open a new independent root',async()=>{
 let resolve;const escaped=new Promise(r=>{resolve=r;});
 hold(scope(()=>{
  queueMicrotask(()=>resolve(root({})));
  return scan(210,roster,{},[]);
 }));
 deny(await escaped,'NEO_227_CLOSED_SCOPE');hold(root({}));
});
test('NEO-263 public entry snapshots evidence without evaluating getters or proxy traps',()=>{
 let touches=0;
 const accessor={get publicKeyPem(){touches++;return roster[0].publicKeyPem;}};
 deny(root({history:[accessor]}),'NEO_230_INVALID_EVIDENCE_GRAPH');
 const proxy=new Proxy({}, {ownKeys(){touches++;return [];}});
 deny(root({history:[proxy]}),'NEO_230_INVALID_EVIDENCE_GRAPH');
 assert.equal(touches,0);hold(root({}));
});
test('NEO-263 root snapshot keeps hidden own key fields and rejects later input mutations',()=>{
 const evidence={history:[{publicKeyPem:independentPem}]};
 hold(root(evidence));
 const hidden={};Object.defineProperty(hidden,'publicKeyPem',{value:roster[0].publicKeyPem,enumerable:false});
 evidence.history.push(hidden);
 deny(root(evidence),'NEO_210_NONINDEPENDENT_WITNESS_KEY');
 evidence.history.pop();hold(root(evidence));
});
test('NEO-263 malformed root shapes and cyclic evidence fail closed without contaminating next root',()=>{
 deny(root(null),'NEO_263_INVALID_WORKLOAD_SHAPE');
 deny(root([]),'NEO_263_INVALID_WORKLOAD_SHAPE');
 deny(independent(210,roster,{},{}),'NEO_263_INVALID_WORKLOAD_SHAPE');
 const cyclic={};cyclic.self=cyclic;
 deny(root(cyclic),'NEO_230_CYCLIC_EVIDENCE');hold(root({}));
});
test('NEO-263 four isolated workers verify 26664 synthetic world and citadel workload slots', {timeout:120000},async t=>{
 const worlds=4444,citadels=5*worlds,total=worlds+citadels,lanes=4;
 const workers=[],begin=performance.now();let ready=0;
 const range=lane=>[Math.floor(lane*total/lanes),Math.floor((lane+1)*total/lanes)];
 t.after(async()=>{await Promise.all(workers.map(w=>w.terminate()));});
 const tasks=Array.from({length:lanes},(_,lane)=>new Promise((resolve,reject)=>{
  const [start,end]=range(lane);
  const worker=new Worker(new URL('../test-support/neo-263-workload-worker.mjs',import.meta.url),{workerData:{roster,independentPem,start,end,lane}});
  workers.push(worker);let result=null,seenReady=false;
  worker.on('message',m=>{
   try{
    assert.equal(m.lane,lane);
    if(m.type==='ready'){
     assert.equal(seenReady,false);seenReady=true;ready++;
     if(ready===lanes)for(const w of workers)w.postMessage('start');
    }else{
     assert.equal(m.type,'results');assert.equal(seenReady,true);
     assert.equal(m.start,start);assert.equal(m.end,end);
     assert.equal(m.accepted+m.denied,end-start);
     const expected=Array.from({length:end-start},(_,i)=>start+i).filter(i=>i%257===0).length;
     assert.equal(m.denied,expected);assert.ok(m.elapsedMs>=0);
     assert.equal(result,null);result=m;
    }
   }catch(error){reject(error);}
  });
  worker.once('error',reject);
  worker.once('exit',code=>{if(code!==0||result===null)reject(new Error('worker exited before successful result: '+code));else resolve(result);});
 }));
 const results=await Promise.all(tasks);
 assert.equal(ready,lanes);
 assert.equal(results.reduce((n,r)=>n+r.accepted,0),26560);
 assert.equal(results.reduce((n,r)=>n+r.denied,0),104);
 assert.equal(results.at(-1).end,total);
 t.diagnostic('NEO263_FEDERATION_WORKLOAD '+JSON.stringify({node:process.version,worlds,citadels,total,lanes,accepted:26560,denied:104,elapsedMs:performance.now()-begin,results,synthetic:true,authorized:false}));
});
