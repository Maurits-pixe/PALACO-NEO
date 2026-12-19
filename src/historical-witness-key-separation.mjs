import {runtimeIntegrity236,runtimeDenial236} from './runtime-intrinsic-integrity-236.mjs';
import {AsyncLocalStorage} from 'node:async_hooks';
import {types} from 'node:util';
import {createHash,createPublicKey,verify as nativeVerify} from 'node:crypto';

// NEO-214: shared bounded scanner, independent of all checkpoint verifiers.
// This is a key-separation diagnostic, not authentication of the evidence.
const MAX_FIELDS=100000;
const MAX_KEY_PARSES=2048;
const MAX_KEY_BYTES=8*1024*1024;
const fail=reason=>capturedFreeze({ok:false,phase:'HOLD',reason,authorized:false,candidate:null});
// NEO-219: one synchronous verification scope; nested verifiers share counters.
// The scope tracks scanner work only, never evidence validity or authority.
// NEO-260: a bounded scope-local cache stores only successful exact-PEM fingerprints.
// Logical parse charges stay identical; the cache never stores decisions or KeyObjects.
const MAX_SCOPE_FINGERPRINTS=256;
const TOTAL_LIMITS=Object.freeze({scans:128,fields:1000000,parses:16384,bytes:64*1024*1024,signatures:8192,preflightFields:200000,preflightBytes:32*1024*1024,expandedWork:8000000,serializationBytes:512*1024*1024,runtimeBytes:128*1024*1024,runtimeCalls:65536});
// NEO-232: conservative logical expansion per snapshot, independent of allocation.
const MAX_EXPANDED_WORK=1000000,MAX_SERIALIZATION_BYTES=128*1024*1024;
// NEO-227: retain a closed scope marker in descendant async contexts.
// An escaped continuation cannot silently obtain a fresh crypto budget.
const scopeStorage=new AsyncLocalStorage();
const ASYNC_BOUNDARY='NEO_227_ASYNC_SCOPE_BOUNDARY';
const CLOSED_SCOPE='NEO_227_CLOSED_SCOPE';
const RUNTIME_CHANGED='NEO_236_RUNTIME_INTRINSIC_CHANGED';
const capturedGetStore=AsyncLocalStorage.prototype.getStore.bind(scopeStorage);
const capturedFreeze=Object.freeze;
// NEO-237: security-critical references are captured before processing evidence.
const capturedDesc=Object.getOwnPropertyDescriptor,capturedProto=Object.getPrototypeOf;
const capturedOwn=Object.hasOwn,capturedCreate=Object.create,capturedDefine=Object.defineProperty;
const capturedOwnKeys=Reflect.ownKeys,capturedIsArray=Array.isArray;
const capturedByteLength=Buffer.byteLength,capturedVerify=nativeVerify;
const capturedHash=createHash,capturedPublicKey=createPublicKey;
const capturedRun=AsyncLocalStorage.prototype.run.bind(scopeStorage);
function runtimeGate236(){
 if(runtimeIntegrity236())return true;
 // A damaged async-context implementation must not turn a denial into success.
 try{
  const scope=capturedGetStore();
  if(scope&&!scope.closed&&!scope.exhausted)scope.exhausted=RUNTIME_CHANGED;
 }catch{/* the caller still receives a denial */}
 return false;
}
class SerializationBudgetError extends RangeError{}
const charge=(kind,amount)=>{
 const activeScope=capturedGetStore();
 if(!activeScope)return null;
 if(activeScope.closed)return CLOSED_SCOPE;
 if(activeScope.exhausted)return activeScope.exhausted;
 if(amount>TOTAL_LIMITS[kind]-activeScope[kind]){
  activeScope.exhausted=kind==='runtimeBytes'?'NEO_233_TOTAL_RUNTIME_BYTES_LIMIT':kind==='runtimeCalls'?'NEO_233_TOTAL_RUNTIME_CALLS_LIMIT':kind==='expandedWork'?'NEO_232_TOTAL_EXPANDED_WORK_LIMIT':kind==='serializationBytes'?'NEO_232_TOTAL_SERIALIZATION_BYTES_LIMIT':kind==='signatures'?'NEO_220_SIGNATURE_LIMIT':kind==='preflightFields'?'NEO_230_TOTAL_PREFLIGHT_FIELDS_LIMIT':kind==='preflightBytes'?'NEO_230_TOTAL_PREFLIGHT_BYTES_LIMIT':'NEO_219_TOTAL_'+kind.toUpperCase()+'_LIMIT';
  return activeScope.exhausted;
 }
 activeScope[kind]+=amount;
 return null;
};
function unsafeResult(value){
 if(value===null||(typeof value!=='object'&&typeof value!=='function'))return false;
 // Do not invoke user-provided then getters or proxy traps.
 if(types.isPromise(value)||typeof value==='function')return true;
 let node=value;
 for(let depth=0;node!==null;depth++){
  if(depth>=16||types.isProxy(node))return true;
  const d=capturedDesc(node,'then');
  if(d)return !capturedOwn(d,'value')||typeof d.value==='function';
  node=capturedProto(node);
 }
 return false;
}
function executeSync(scope,work,onExhaustion){
 if(scope.closed)return onExhaustion(CLOSED_SCOPE);
 if(scope.exhausted)return onExhaustion(scope.exhausted);
 if(typeof work!=='function'||types.isProxy(work)||types.isAsyncFunction(work)||types.isGeneratorFunction(work)){
  scope.exhausted=ASYNC_BOUNDARY;
  return onExhaustion(scope.exhausted);
 }
 let result;
 try{result=work();}catch(error){
  if(!runtimeGate236()){
   if(!scope.exhausted)scope.exhausted=RUNTIME_CHANGED;
   return onExhaustion(scope.exhausted);
  }
  if(error instanceof SerializationBudgetError&&scope.exhausted)return onExhaustion(scope.exhausted);
  throw error;
 }
 if(!runtimeGate236()){
  if(!scope.exhausted)scope.exhausted=RUNTIME_CHANGED;
  return onExhaustion(scope.exhausted);
 }
 if(!scope.exhausted&&unsafeResult(result))scope.exhausted=ASYNC_BOUNDARY;
 // Exhaustion is sticky across nested and root calls.
 return scope.exhausted?onExhaustion(scope.exhausted):result;
}
export function withHistoricalScanBudget(work,onExhaustion=fail){
 if(!runtimeGate236())return onExhaustion(RUNTIME_CHANGED);
 const activeScope=capturedGetStore();
 if(activeScope)return executeSync(activeScope,work,onExhaustion);
 const scope={scans:0,fields:0,parses:0,bytes:0,signatures:0,preflightFields:0,preflightBytes:0,expandedWork:0,serializationBytes:0,runtimeBytes:0,runtimeCalls:0,snapshotNodes:new WeakMap(),keyFingerprints:new Map(),exhausted:null,closed:false};
 return capturedRun(scope,()=>{
  try{return executeSync(scope,work,onExhaustion);}
  finally{scope.closed=true;scope.keyFingerprints=null;}
 });
}
function fingerprint(pem){
 if(typeof pem!=='string'||pem.length<1||pem.length>8192)return null;
 try{
  const k=capturedPublicKey(pem);
  if(k.asymmetricKeyType!=='ed25519')return null;
  return capturedHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 }catch{return null;}
}
// NEO-229: own-data records and arrays only. Internal-slot containers
// cannot be made transparent merely by replacing their prototype.
function supportedNode(node,allowArray=true){
 if(node===null||typeof node!=='object'||types.isProxy(node))return false;
 const proto=capturedProto(node);
 if(capturedIsArray(node))return allowArray&&proto===Array.prototype;
 if(proto!==Object.prototype&&proto!==null)return false;
 return !(
  types.isMap(node)||types.isSet(node)||types.isWeakMap(node)||types.isWeakSet(node)||
  types.isDate(node)||types.isRegExp(node)||types.isPromise(node)||types.isNativeError(node)||
  types.isAnyArrayBuffer(node)||types.isArrayBufferView(node)||types.isBoxedPrimitive(node)||
  types.isArgumentsObject(node)||types.isModuleNamespaceObject(node)||types.isExternal(node)||
  types.isKeyObject(node)||types.isCryptoKey(node)||types.isGeneratorObject(node)||
  types.isMapIterator(node)||types.isSetIterator(node)
 );
}
export function scanHistoricalWitnessKeys(version,witnessRoster,context,register){
 if(!runtimeGate236())return runtimeDenial236();
 if(!Number.isSafeInteger(version)||(version!==72&&version!==78&&(version<82||version>210||(version-82)%4!==0)))return fail('NEO_214_UNSUPPORTED_SCAN_VERSION');
 const scanLimit=charge('scans',1);
 if(scanLimit)return fail(scanLimit);
 const reason=suffix=>'NEO_'+String(version).padStart(3,'0')+'_'+suffix;
 const rosterError=version===78?'INVALID_SIGNER_ROOT':(version===72||version===86)?'INVALID_SIGNER_ROSTER':'INVALID_WITNESS_ROSTER';
 const reuseError=version===72?'NONINDEPENDENT_ATTESTER':version===78?'NONINDEPENDENT_CHECKPOINT_SIGNER':version===86?'NONINDEPENDENT_SIGNER_KEY':'NONINDEPENDENT_WITNESS_KEY';
 const invalidKeyError=version===72?'BAD_UPSTREAM_TRUST_KEY':'INVALID_UPSTREAM_KEY';
 const witnessFps=new Set(),seen=new WeakSet(),checkedKeys=new Map();
 const pending=[context,register];
 let visited=0,keyParses=0,keyBytes=0;
 // Charge every encountered key field, including cache hits. Charge the logical
 // parse on each invocation's first encounter; reuse only a pure fingerprint
 // within the same active scope. No authorization or key-separation result is cached.
 const scopeFingerprints=capturedGetStore()?.keyFingerprints;
 function readKey(pem,invalidReason){
  if(typeof pem!=='string'||pem.length<1||pem.length>8192)
   return {error:invalidReason};
  const bytes=capturedByteLength(pem,'utf8');
  if(bytes>MAX_KEY_BYTES-keyBytes)return {error:'NEO_218_KEY_BYTES_LIMIT'};
  const bytesLimit=charge('bytes',bytes);
  if(bytesLimit)return {error:bytesLimit};
  keyBytes+=bytes;
  let fp=checkedKeys.get(pem);
  if(!fp){
   if(keyParses>=MAX_KEY_PARSES)return {error:'NEO_218_KEY_PARSE_LIMIT'};
   const parseLimit=charge('parses',1);
   if(parseLimit)return {error:parseLimit};
   keyParses++;
   fp=scopeFingerprints?.get(pem);
   if(!fp){
    fp=fingerprint(pem);
    if(!fp)return {error:invalidReason};
    if(scopeFingerprints&&scopeFingerprints.size<MAX_SCOPE_FINGERPRINTS)
     scopeFingerprints.set(pem,fp);
   }
   checkedKeys.set(pem,fp);
  }
  return {fp};
 }
 try{
  // Accepted base prototypes must not supply inherited key identities.
  if(capturedProto(Array.prototype)!==Object.prototype||
     capturedDesc(Object.prototype,'publicKeyPem')||
     capturedDesc(Array.prototype,'publicKeyPem'))
   return fail(reason('INVALID_UPSTREAM_CONTEXT'));
  if(!supportedNode(witnessRoster)||!capturedIsArray(witnessRoster)||witnessRoster.length<2||witnessRoster.length>16)
   return fail(reason(rosterError));
  for(let i=0;i<witnessRoster.length;i++){
   const row=capturedDesc(witnessRoster,String(i));
   const d=row&&capturedOwn(row,'value')&&row.value!==null&&
    supportedNode(row.value,false)&&capturedDesc(row.value,'publicKeyPem');
   if(!d||!capturedOwn(d,'value'))return fail(reason(rosterError));
   const parsed=readKey(d.value,reason(rosterError));
   if(parsed.error)return fail(parsed.error);
   if(witnessFps.has(parsed.fp))return fail(reason(rosterError));
   witnessFps.add(parsed.fp);
  }
  while(pending.length){
   const node=pending.pop();
   if(typeof node==='function'||types.isProxy(node))return fail(reason('INVALID_UPSTREAM_CONTEXT'));
   if(node===null||typeof node!=='object'||seen.has(node))continue;
   if(!supportedNode(node))return fail(reason('INVALID_UPSTREAM_CONTEXT'));
   seen.add(node);
   const fields=capturedOwnKeys(node);
   if(fields.length>MAX_FIELDS-visited)
    return fail(version===210?'NEO_213_HISTORY_SCAN_LIMIT':reason('HISTORY_SCAN_LIMIT'));
   const fieldLimit=charge('fields',fields.length);
   if(fieldLimit)return fail(fieldLimit);
   visited+=fields.length;
   for(const name of fields){
    const d=capturedDesc(node,name);
    if(!d||!capturedOwn(d,'value'))return fail(reason('INVALID_UPSTREAM_CONTEXT'));
    const value=d.value;
    if(name==='publicKeyPem'){
     const parsed=readKey(value,reason(invalidKeyError));
     if(parsed.error)return fail(parsed.error);
     if(witnessFps.has(parsed.fp))return fail(reason(reuseError));
    }else if(value!==null&&(typeof value==='object'||typeof value==='function'))pending.push(value);
   }
  }
 }catch{return fail(reason('INVALID_UPSTREAM_CONTEXT'));}
 return Object.freeze({ok:true,phase:'HISTORICAL_KEY_SEPARATION_ONLY_HOLD',
  reason:'SUPPLIED_KEY_FIELDS_DISTINCT_NO_AUTHORITY',authorized:false,candidate:null});
}

// Count attempts, not successes. No native verification after exhaustion.
// This wrapper is for synchronous verification calls only.
export function verifyBudgetedHistoricalSignature(algorithm,data,key,signature){
 if(!runtimeGate236())return false;
 if(charge('signatures',1))return false;
 return capturedVerify(algorithm,data,key,signature);
}

// NEO-230: snapshot the selected public verification arguments before any
// schema reads or upstream calls. No authority is inferred from this copy.
export function snapshotEvidence230(inputs){
 if(!runtimeGate236())return runtimeDenial236();
 const invalid='NEO_230_INVALID_EVIDENCE_GRAPH';
 const limit=charge('preflightFields',0);
 if(limit)return fail(limit);
 const copies=new WeakMap(),active=new WeakSet(),metadata=new WeakMap(),completed=[];
 const reusable=capturedGetStore()?.snapshotNodes;
 let fields=0,bytes=0,error=invalid;
 const reject=reason=>{error=reason;throw new Error(reason);};
 function countBytes(value){
  const n=capturedByteLength(value,'utf8');
  if(n>16*1024*1024-bytes)reject('NEO_230_PREFLIGHT_BYTES_LIMIT');
  const exhausted=charge('preflightBytes',n);
  if(exhausted)reject(exhausted);
  bytes+=n;
 }
 // Bound a JSON-like expansion conservatively without materializing it.
 // Every UTF-16 unit can occupy six escaped ASCII bytes. Include hidden
 // own fields, array holes and punctuation even if a serializer omits them.
 const stringBound=value=>2+6*value.length;
 function cost(value){
  if(value!==null&&typeof value==='object')return metadata.get(value);
  return {height:0,work:1,bytes:typeof value==='string'?stringBound(value):
   typeof value==='number'?32:5};
 }
 function addCost(total,work,bytes){
  if(work>MAX_EXPANDED_WORK-total.work)reject('NEO_232_EXPANDED_WORK_LIMIT');
  if(bytes>MAX_SERIALIZATION_BYTES-total.bytes)reject('NEO_232_SERIALIZATION_BYTES_LIMIT');
  total.work+=work;total.bytes+=bytes;
 }
 function copy(value,depth){
  if(depth>512)reject('NEO_230_PREFLIGHT_DEPTH_LIMIT');
  if(typeof value==='string'){countBytes(value);return value;}
  if(value===null||typeof value==='undefined'||typeof value==='boolean'||typeof value==='number')return value;
  if(!supportedNode(value))reject(invalid);
  if(active.has(value))reject('NEO_230_CYCLIC_EVIDENCE');
  const prior=reusable?.get(value);
  if(prior!==undefined){
   if(depth+prior.height>512)reject('NEO_230_PREFLIGHT_DEPTH_LIMIT');
   metadata.set(value,prior);
   return value;
  }
  if(copies.has(value)){
   const existing=copies.get(value),priorCost=metadata.get(existing);
   if(depth+priorCost.height>512)reject('NEO_230_PREFLIGHT_DEPTH_LIMIT');
   return existing;
  }
  const array=capturedIsArray(value);
  if(array&&value.length>100000)reject('NEO_230_PREFLIGHT_ARRAY_LIMIT');
  const keys=capturedOwnKeys(value);
  if(keys.length>100000-fields)reject('NEO_230_PREFLIGHT_FIELDS_LIMIT');
  const exhausted=charge('preflightFields',keys.length);
  if(exhausted)reject(exhausted);
  fields+=keys.length;
  const target=array?new Array(value.length):capturedCreate(capturedProto(value));
  copies.set(value,target);active.add(value);
  const total={height:0,work:1,bytes:2};
  if(array)addCost(total,value.length,5*value.length);
  for(const name of keys){
   if(typeof name!=='string')reject(invalid);
   const d=capturedDesc(value,name);
   if(!d||!capturedOwn(d,'value'))reject(invalid);
   countBytes(name);
   if(array&&name==='length')continue;
   const child=copy(d.value,depth+1);
   const childCost=cost(child);
   addCost(total,1+childCost.work,stringBound(name)+2+childCost.bytes);
   total.height=Math.max(total.height,1+childCost.height);
   capturedDefine(target,name,{value:child,
    enumerable:d.enumerable,configurable:true,writable:true});
  }
  active.delete(value);
  Object.freeze(total);metadata.set(target,total);
  Object.freeze(target);completed.push([target,total]);
  return target;
 }
 try{
  if(!supportedNode(inputs)||!capturedIsArray(inputs))return fail(invalid);
  if(capturedProto(Array.prototype)!==Object.prototype||
     capturedDesc(Object.prototype,'publicKeyPem')||
     capturedDesc(Array.prototype,'publicKeyPem'))
   return fail(invalid);
  const values=copy(inputs,0);
  // Charge the expanded root on every invocation, even for minted aliases.
  // A cache hit saves allocation, never the logical serialization allowance.
  const expanded=metadata.get(values);
  const workLimit=charge('expandedWork',expanded.work);
  if(workLimit)return fail(workLimit);
  const serializationLimit=charge('serializationBytes',expanded.bytes);
  if(serializationLimit)return fail(serializationLimit);
  // Publish only after the entire argument graph succeeds; never cache caller originals.
  if(reusable)for(const [node,nodeCost] of completed)reusable.set(node,nodeCost);
  return Object.freeze({ok:true,phase:'EVIDENCE_SNAPSHOT_ONLY_HOLD',
   reason:'OWN_DATA_SNAPSHOT_NO_AUTHORITY',authorized:false,candidate:null,values});
 }catch{return fail(error);}
}

// NEO-233: exact UTF-8 output accounting for internally projected canonical
// tuples, with no object hooks, replacers or implicit property reads.
// Never memoize emitted bytes: repeated calls consume repeated budget.
const RUNTIME_LIMIT=2*1024*1024;
const scalarJSONStringify=JSON.stringify;
export function serializeHistoricalTuple233(tuple){
 return serializeHistoricalValue(tuple,false);
}
// NEO-234: preserve ECMAScript own-string property order, not alphabetical
// order. This retains the historical JSON wire format for admitted records.
export function serializeHistoricalRecord234(value){
 return serializeHistoricalValue(value,true);
}
function serializeHistoricalValue(tuple,allowRecords){
 if(!runtimeGate236())throw new SerializationBudgetError(RUNTIME_CHANGED);
 const scope=capturedGetStore();
 function stop(reason){
  if(scope&&!scope.closed&&!scope.exhausted)scope.exhausted=reason;
  throw new SerializationBudgetError(scope?.exhausted||reason);
 }
 const callLimit=charge('runtimeCalls',1);
 if(callLimit)stop(callLimit);
 let bytes=0,work=0;
 const parts=[],active=new WeakSet();
 const invalid=()=>new TypeError(allowRecords?'NEO_234_INVALID_CANONICAL_RECORD':'NEO_233_INVALID_CANONICAL_TUPLE');
 function emit(part){
  const n=capturedByteLength(part,'utf8');
  if(n>RUNTIME_LIMIT-bytes)stop('NEO_233_RUNTIME_BYTES_LIMIT');
  const limit=charge('runtimeBytes',n);
  if(limit)stop(limit);
  bytes+=n;parts.push(part);
 }
 function visit(value,depth){
  if(++work>100000||depth>64)stop('NEO_233_RUNTIME_WORK_LIMIT');
  if(value===null||typeof value==='boolean'||(typeof value==='number'&&Number.isFinite(value))){
   emit(scalarJSONStringify(value));return;
  }
  if(typeof value==='string'){
   // Every UTF-16 code unit requires at least one output byte; reject
   // large scalars before constructing their bounded escaped representation.
   if(value.length+2>RUNTIME_LIMIT-bytes)stop('NEO_233_RUNTIME_BYTES_LIMIT');
   emit(scalarJSONStringify(value));return;
  }
  if(!supportedNode(value)||active.has(value))throw invalid();
  if(!capturedIsArray(value)){
   if(!allowRecords)throw invalid();
   const keys=capturedOwnKeys(value);
   if(keys.length>100000-work)stop('NEO_233_RUNTIME_WORK_LIMIT');
   active.add(value);emit('{');
   for(let i=0;i<keys.length;i++){
    const name=keys[i];
    if(typeof name!=='string'||name==='toJSON')throw invalid();
    const d=capturedDesc(value,name);
    if(!d||!d.enumerable||!capturedOwn(d,'value'))throw invalid();
    if(++work>100000)stop('NEO_233_RUNTIME_WORK_LIMIT');
    if(i)emit(',');
    if(name.length+2>RUNTIME_LIMIT-bytes)stop('NEO_233_RUNTIME_BYTES_LIMIT');
    emit(scalarJSONStringify(name));emit(':');visit(d.value,depth+1);
   }
   emit('}');active.delete(value);return;
  }
  const length=value.length;
  if(length>100000-work)stop('NEO_233_RUNTIME_WORK_LIMIT');
  if(allowRecords){
   // Strict record mode rejects extra array properties, including hidden hooks.
   const own=capturedOwnKeys(value);
   if(own.length!==length+1)throw invalid();
  }
  active.add(value);emit('[');
  for(let i=0;i<length;i++){
   const d=capturedDesc(value,String(i));
   if(!d||!capturedOwn(d,'value')||(allowRecords&&!d.enumerable))throw invalid();
   if(i)emit(',');
   visit(d.value,depth+1);
  }
  emit(']');active.delete(value);
 }
 if(!supportedNode(tuple)||(!allowRecords&&!capturedIsArray(tuple)))throw invalid();
 visit(tuple,0);
 return parts.join('');
}

// NEO-235: public hash/payload helpers retain their throwing API, while
// acquiring a scope and copying inputs before any schema read or array method.
// The callback is trusted module code, not part of the evidence.
export function withHistoricalHelperPreflight235(inputs,work){
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230(inputs);
  if(!snapshot.ok)throw new TypeError(snapshot.reason);
  // Arrays consumed by schema methods must be dense, with no custom fields.
  // Records retain descriptor semantics for the historical commitment mode.
  const seen=new WeakSet(),pending=[snapshot.values];
  while(pending.length){
   const node=pending.pop();
   if(node===null||typeof node!=='object'||seen.has(node))continue;
   seen.add(node);
   const names=capturedOwnKeys(node);
   if(capturedIsArray(node)){
    if(names.length!==node.length+1)throw new TypeError('NEO_235_INVALID_HELPER_ARRAY');
    for(let i=0;i<node.length;i++){
     const d=capturedDesc(node,String(i));
     if(!d||!d.enumerable||!capturedOwn(d,'value'))
      throw new TypeError('NEO_235_INVALID_HELPER_ARRAY');
     pending.push(d.value);
    }
   }else for(const name of names)pending.push(capturedDesc(node,name).value);
  }
  return work(...snapshot.values);
 },reason=>{throw new SerializationBudgetError(reason);});
}

// NEO-263: a standalone read-only key-separation workload must begin at a
// genuine root. Nested work must keep using its existing shared scope; even
// an escaped closed descendant may not silently mint a replacement budget.
// This entry point is not full lineage verification or federation authority.
export function verifyIndependentHistoricalKeySeparation263(version,witnessRoster,context,register){
 if(!runtimeGate236())return runtimeDenial236();
 const activeScope=capturedGetStore();
 if(activeScope){
  if(activeScope.closed)return fail(CLOSED_SCOPE);
  if(activeScope.exhausted)return fail(activeScope.exhausted);
  return fail('NEO_263_INDEPENDENT_ROOT_REQUIRED');
 }
 return withHistoricalScanBudget(()=>{
  const snapshot=snapshotEvidence230([version,witnessRoster,context,register]);
  if(!snapshot.ok)return snapshot;
  const values=snapshot.values;
  if(!supportedNode(values[2],false)||!capturedIsArray(values[3]))
   return fail('NEO_263_INVALID_WORKLOAD_SHAPE');
  return scanHistoricalWitnessKeys(values[0],values[1],values[2],values[3]);
 });
}
