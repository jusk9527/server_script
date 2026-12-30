import test from 'node:test';
import assert from 'node:assert/strict';
import {handle} from '../edge-functions/api/subscription.js';
const env={SUB_READ_TOKEN:'r'.repeat(48),SUB_WRITE_TOKEN:'w'.repeat(48)};
const base='https://example.invalid/api/subscription';
const bundle={generated_at:new Date().toISOString(),count:1,clash:'proxies:\n- name: fixture\n  type: http\n  server: example.invalid\n  port: 80\n',provider:'proxies:\n- name: fixture\n  type: http\n  server: example.invalid\n  port: 80\n',digest:'a'.repeat(64)};
function kv() { const data=new Map();return {get:async k=>data.get(k),put:async(k,v)=>data.set(k,v)}; }
const read=(store,token=env.SUB_READ_TOKEN,format='clash')=>handle(new Request(base+'?token='+token+'&format='+format),env,store);
const write=(store,doc=bundle,token=env.SUB_WRITE_TOKEN)=>handle(new Request(base,{method:'POST',headers:{authorization:'Bearer '+token},body:JSON.stringify(doc)}),env,store);
test('read denied, uninitialized fails closed, validated upload and both YAML downloads',async()=>{
  const store=kv();assert.equal((await read(store,'bad')).status,401); assert.equal((await read(store)).status,503);
  assert.equal((await write(store,bundle,'wrong')).status,401);assert.equal((await write(store)).status,200);
  for(const f of ['clash','provider']) {const response=await read(store,env.SUB_READ_TOKEN,f);assert.equal(response.status,200);assert.equal(await response.text(),bundle[f]);assert.equal(response.headers.get('cache-control'),'private, no-store');}
});
test('reject bad, old and empty reports; prior data unchanged',async()=>{const store=kv();await write(store);assert.equal((await write(store,{...bundle,count:0})).status,400);assert.equal((await write(store,{...bundle,generated_at:new Date(Date.now()-14400000).toISOString()})).status,400);assert.equal((await write(store,{...bundle,generated_at:new Date(Date.parse(bundle.generated_at)-1000).toISOString()})).status,409);assert.equal(await (await read(store)).text(),bundle.clash);});
test('expired config cannot be downloaded',async()=>{const store=kv();await store.put('latest',JSON.stringify({...bundle,generated_at:new Date(Date.now()-14400000).toISOString()}));assert.equal((await read(store)).status,503);});
test('unauthorized read does not allow write-token reuse',async()=>{const store=kv();await write(store);assert.equal((await read(store,env.SUB_WRITE_TOKEN)).status,401);assert.equal((await write(store,bundle,env.SUB_READ_TOKEN)).status,401);});
