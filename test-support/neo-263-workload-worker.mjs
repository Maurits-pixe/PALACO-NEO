import {parentPort,workerData} from 'node:worker_threads';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import {withHistoricalScanBudget as scope,scanHistoricalWitnessKeys as scan,
 verifyIndependentHistoricalKeySeparation263 as independent} from '../src/historical-witness-key-separation.mjs';

// Test-only workload driver. It transports synthetic public keys and slot
// indices, never private keys, live federation evidence or authority receipts.
const {roster,independentPem,start,end,lane}=workerData;
function hold(r){assert.equal(r.ok,true);assert.equal(r.authorized,false);assert.equal(r.candidate,null);}
function deny(r,reason){assert.equal(r.ok,false);assert.equal(r.authorized,false);assert.equal(r.candidate,null);assert.equal(r.reason,reason);}
parentPort.once('message',msg=>{
 assert.equal(msg,'start');
 const begin=performance.now();
 // One lane reaches sticky exhaustion; others must remain independent.
 if(lane===0){
  const exhausted=scope(()=>{
   for(let i=0;i<128;i++)hold(scan(210,roster,{},[]));
   deny(scan(210,roster,{},[]),'NEO_219_TOTAL_SCANS_LIMIT');
   deny(independent(210,roster,{},[]),'NEO_219_TOTAL_SCANS_LIMIT');
   return {ok:true};
  });
  deny(exhausted,'NEO_219_TOTAL_SCANS_LIMIT');
 }
 if(lane===1){
  hold(scope(()=>{
   deny(independent(210,roster,{},[]),'NEO_263_INDEPENDENT_ROOT_REQUIRED');
   return scan(210,roster,{},[]);
  }));
 }
 let accepted=0,denied=0;
 for(let slot=start;slot<end;slot++){
  const conflict=slot%257===0;
  const context={syntheticSlot:slot,history:[{publicKeyPem:conflict?roster[0].publicKeyPem:independentPem}]};
  const r=independent(210,roster,context,[]);
  if(conflict){deny(r,'NEO_210_NONINDEPENDENT_WITNESS_KEY');denied++;}
  else{hold(r);accepted++;}
 }
 parentPort.postMessage({type:'results',lane,start,end,accepted,denied,elapsedMs:performance.now()-begin});
 parentPort.close();
});
parentPort.postMessage({type:'ready',lane});
