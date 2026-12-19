// NEO-236: detection of post-import mutation of selected runtime intrinsics.
// Trust starts at module initialization; this is not a sandbox or attestation.
import {types} from 'node:util';
import {AsyncLocalStorage} from 'node:async_hooks';
import crypto,{Hash,KeyObject} from 'node:crypto';
const desc=Object.getOwnPropertyDescriptor,proto=Object.getPrototypeOf;
const own=Object.hasOwn,freeze=Object.freeze;
const root=globalThis;
const arrayIteratorPrototype=proto([][Symbol.iterator]());
const mapIteratorPrototype=proto(new Map().entries());
const setIteratorPrototype=proto(new Set().values());
// NEO-238: fixed public-only RFC 8032 test-vector key discovers Node's
// concrete public-key prototype chain without generating private keys.
const publicKeyProbe=crypto.createPublicKey({
 key:Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex'),
 format:'der',type:'spki'});
const publicKeyPrototype=proto(publicKeyProbe);
const asymmetricKeyPrototype=proto(publicKeyPrototype);
const iteratorBasePrototype=proto(arrayIteratorPrototype);
const tracked=[
 [root,['Object','Array','Reflect','JSON','Map','Set','WeakMap','WeakSet','Number','String','Math','Buffer','TypeError','RangeError','Error','Function','RegExp','Symbol']],
 [Object,['getOwnPropertyDescriptor','getPrototypeOf','hasOwn','freeze','create','defineProperty','keys']],
 [Reflect,['ownKeys']],
 [JSON,['stringify']],
 [Array,['isArray','prototype',Symbol.species]],
 [Function.prototype,['call','apply','bind',Symbol.hasInstance]],
 [Object,['prototype']],
 [RegExp,['prototype']],
 [Map,['prototype']], [Set,['prototype']],
 [WeakMap,['prototype']], [WeakSet,['prototype']],
 [Array.prototype,['filter','find','reduce','entries','keys','values','indexOf','concat','flatMap','at']],
 [arrayIteratorPrototype,['next']],
 [mapIteratorPrototype,['next']],
 [setIteratorPrototype,['next']],
 [Array.prototype,['push','pop','join','map','some','sort','slice','every','includes','constructor',Symbol.iterator,Symbol.species,'toJSON']],
 [Object.prototype,['constructor','toJSON']],
 [Map.prototype,['get','set','has','delete','entries','keys','values',Symbol.iterator,'size']],
 [Set.prototype,['add','has','delete','entries','keys','values',Symbol.iterator,'size']],
 [WeakMap.prototype,['get','set','has','delete']],
 [WeakSet.prototype,['add','has','delete']],
 [Number,['isFinite','isSafeInteger']],
 [String.prototype,['padStart','repeat','startsWith','endsWith','includes','slice','split','trim','charCodeAt',Symbol.iterator]],
 [Math,['max']],
 [Buffer,['byteLength','from','isBuffer','prototype']],
 [crypto,['createHash','createPublicKey','verify']],
 [Hash.prototype,['update','digest','copy']],
 [KeyObject,['prototype']],
 [KeyObject.prototype,['type','equals']],
 [publicKeyPrototype,['export']],
 [asymmetricKeyPrototype,['asymmetricKeyType','asymmetricKeyDetails']],
 [iteratorBasePrototype,[Symbol.iterator]],
 [Buffer.prototype,['subarray','slice','equals']],
 [Object.prototype,['hasOwnProperty','isPrototypeOf','propertyIsEnumerable']],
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
