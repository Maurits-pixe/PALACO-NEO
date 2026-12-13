// NEO-236: detection of post-import mutation of selected runtime intrinsics.
// Trust starts at module initialization; this is not a sandbox or attestation.
import {types} from 'node:util';
import {AsyncLocalStorage} from 'node:async_hooks';
const desc=Object.getOwnPropertyDescriptor,proto=Object.getPrototypeOf;
const own=Object.hasOwn,freeze=Object.freeze;
const root=globalThis;
const tracked=[
 [root,['Object','Array','Reflect','JSON','Map','Set','WeakMap','WeakSet','Number','String','Math','Buffer','TypeError','RangeError','Error']],
 [Object,['getOwnPropertyDescriptor','getPrototypeOf','hasOwn','freeze','create','defineProperty','keys']],
 [Reflect,['ownKeys']],
 [JSON,['stringify']],
 [Array,['isArray']],
 [Array.prototype,['push','pop','join','map','some','sort','slice','every','includes','constructor',Symbol.iterator,Symbol.species,'toJSON']],
 [Object.prototype,['constructor','toJSON']],
 [Map.prototype,['get','set','has','delete']],
 [Set.prototype,['add','has','delete']],
 [WeakMap.prototype,['get','set','has','delete']],
 [WeakSet.prototype,['add','has','delete']],
 [Number,['isFinite','isSafeInteger']],
 [String.prototype,['padStart','repeat']],
 [Math,['max']],
 [Buffer,['byteLength','from']],
 [Buffer.prototype,['toString']],
 [RegExp.prototype,['test','exec']],
 [AsyncLocalStorage.prototype,['getStore','run']],
 [types,['isProxy','isPromise','isAsyncFunction','isGeneratorFunction','isMap','isSet','isWeakMap','isWeakSet','isDate','isRegExp','isNativeError','isAnyArrayBuffer','isArrayBufferView','isBoxedPrimitive','isArgumentsObject','isModuleNamespaceObject','isExternal','isKeyObject','isCryptoKey','isGeneratorObject','isMapIterator','isSetIterator']]
];
const baseline=[];
for(let i=0;i<tracked.length;i++){
 const [target,names]=tracked[i],entries=[];
 for(let j=0;j<names.length;j++)entries.push([names[j],desc(target,names[j])]);
 baseline.push([target,proto(target),entries]);
}
function same(a,b){
 if(a===undefined||b===undefined)return a===b;
 if(a.enumerable!==b.enumerable||a.configurable!==b.configurable)return false;
 const data=own(a,'value');
 if(data!==own(b,'value'))return false;
 return data?a.value===b.value&&a.writable===b.writable:a.get===b.get&&a.set===b.set;
}
export function runtimeIntegrity236(){
 try{
  for(let i=0;i<baseline.length;i++){
   const row=baseline[i],target=row[0],entries=row[2];
   if(proto(target)!==row[1])return false;
   for(let j=0;j<entries.length;j++){
    const entry=entries[j];
    if(!same(desc(target,entry[0]),entry[1]))return false;
   }
  }
  return true;
 }catch{return false;}
}
export function runtimeDenial236(){
 return freeze({ok:false,phase:'HOLD',reason:'NEO_236_RUNTIME_INTRINSIC_CHANGED',authorized:false,candidate:null});
}
