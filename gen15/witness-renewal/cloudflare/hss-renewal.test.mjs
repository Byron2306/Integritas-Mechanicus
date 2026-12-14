import test from 'node:test';import assert from 'node:assert/strict';
import {CloudflareEnrollmentService} from './hss-enrollment.mjs';
import {canonical,sha} from './hss-guard.mjs';
const image='sha256:'+'ab'.repeat(32),wasm='cd'.repeat(32),KEYLEAF=7;
const ids={github:'Byron2306/arda-pq-witnesses',hf:'Byron230686/arda-pq-policy-witness',cloudflare:'arda-pq-release-witness'};
const oldCeremony={schema:'arda.pq.enrollment_ceremony.v1',nonce:'01'.repeat(32),image_digest:image,identities:ids,issued_at:100,expires_at:900,production_authorized:false};
const ceremony={schema:'arda.pq.enrollment_ceremony.v1',nonce:'ef'.repeat(32),image_digest:image,identities:ids,issued_at:5000,expires_at:6000,production_authorized:false};
const anchor={schema:'arda.hss.anchor.v1',repository:'Byron2306/arda-hss-leaf-anchor',genesis_commit:'12'.repeat(20),ruleset_id:7,rules_sha256:'34'.repeat(32)};
const cfg=async c=>({schema:'arda.cf.hss.enrollment_config.v1',worker_identity:'arda-pq-release-witness',ceremony:c,ceremony_sha256:await sha(canonical(c)),anchor,wasm_sha256:wasm,production_authorized:false});
const config=await cfg(ceremony),oldConfig=await cfg(oldCeremony);
const b64=b=>{let t='';for(const x of b)t+=String.fromCharCode(x);return btoa(t);};
async function setup({now=5500,enable=true,leaf=KEYLEAF,burnFails=false}={}){
 const values=new Map();let burns=0,clock=now;
 const storage={async get(k){return structuredClone(values.get(k));},async put(k,v){if(typeof k==='string')values.set(k,structuredClone(v));else for(const [n,x] of Object.entries(k))values.set(n,structuredClone(x));},async sync(){}};
 const engine={leaf:s=>s[7],async generate(){throw Error('NO_KEYGEN_IN_RENEWAL');},async sign(s,p,m){const next=s.slice();const l=s[7];next[7]++;const sig=new Uint8Array(1456);new DataView(sig.buffer).setUint32(4,l);return {privateState:next,signature:sig,leaf:l};}};
 const publicKey=new Uint8Array(60);publicKey.set([0,0,0,1,0,0,0,6,0,0,0,4]);const privateState=new Uint8Array(64);privateState[7]=leaf;
 const key_sha256=await sha(publicKey);
 const state={schema:'arda.hss.key_state.v1',publicKey,privateState,key_sha256,anchor_sha256:await sha(canonical(anchor)),state:'ACTIVE',clock_watermark:800,ceremony_sha256:oldConfig.ceremony_sha256,registration_issued_at:150,review_epoch:1,review_policy_sha256:'77'.repeat(32)};
 const oldReg={payload:{schema:'arda.pq.key_registration.v1',ceremony_sha256:oldConfig.ceremony_sha256,provider:'cloudflare',provider_identity:'arda-pq-release-witness',witness_id:'cloudflare:arda-pq-release-witness',role:'release_witness',algorithm:'HSS-LMS-SHA256-N32-H10-W8',key_sha256,public_key_b64:b64(publicKey),secret_name:null,issued_at:150,expires_at:900},signature_b64:'AA=='};
 values.set('key',state);values.set('registration',oldReg);values.set('vote/'+'aa'.repeat(32),{kept:true});
 const env={ARDA_CF_CONFIG_JSON:new TextDecoder().decode(canonical(config)),ARDA_CF_CONFIG_SHA256:await sha(canonical(config)),ARDA_CF_SETUP_CLIENT_TOKEN:'aa'.repeat(32),ARDA_CF_ANCHOR_TOKEN:'fixture-token'};
 if(enable)env.ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=config.ceremony_sha256;
 const anchorFactory=c=>({configuration:c,async burn(r){burns++;if(burnFails)throw Error('ANCHOR_DOWN');return {...r,ref:'refs/tags/arda-hss-leaf-'+r.key_sha256+'-'+String(r.leaf).padStart(4,'0'),tag_sha:'56'.repeat(20)};}});
 const service=new CloudflareEnrollmentService({storage,env,engine,wasmSha:wasm,clock:()=>clock,anchorFactory});
 return {service,values,env,key_sha256,oldRegSha:await sha(canonical(oldReg)),get burns(){return burns;},setClock(t){clock=t;}};
}
function body(s,over={}){return {action:'renew_existing_cloudflare_key',ceremony_sha256:config.ceremony_sha256,config_sha256:s.env.ARDA_CF_CONFIG_SHA256,expected_key_sha256:s.key_sha256,expected_next_leaf:KEYLEAF,old_ceremony:oldCeremony,old_registration_sha256:s.oldRegSha,...over};}
const req=(b,path='/v1/renew-existing-cf',token='aa'.repeat(32))=>new Request('https://w.example'+path,{method:'POST',headers:{'X-ARDA-Setup-Token':token,'Content-Type':'application/json'},body:new TextDecoder().decode(canonical(b))});

test('renewal spends exactly the expected next leaf and re-registers the same key under the new ceremony',async()=>{
 const s=await setup();const r=await s.service.fetch(req(body(s)));assert.equal(r.status,200,await r.clone().text());const out=await r.json();
 assert.equal(s.burns,1);assert.equal(s.values.get('key').privateState[7],KEYLEAF+1);
 assert.equal(out.registration.payload.ceremony_sha256,config.ceremony_sha256);assert.equal(out.registration.payload.key_sha256,s.key_sha256);
 assert.equal(out.registration.payload.expires_at,ceremony.expires_at);assert.equal(out.receipt.leaf,KEYLEAF);assert.equal(out.receipt.next_leaf,KEYLEAF+1);
 assert.equal(out.production_authorized,false);assert.equal(out.interlock,'KEEP_CLOSED');
 assert.equal(s.values.get('registration-history/'+oldConfig.ceremony_sha256).payload.ceremony_sha256,oldConfig.ceremony_sha256);
 const k=s.values.get('key');assert.equal(k.state,'ACTIVE');assert.equal(k.key_sha256,s.key_sha256);assert.equal(k.review_epoch,1);assert.equal(k.ceremony_sha256,config.ceremony_sha256);
 assert.ok(s.values.get('vote/'+'aa'.repeat(32)).kept,'vote archive untouched');
});
test('replaying the same reviewed request returns the committed result without another leaf',async()=>{
 const s=await setup();const a=await (await s.service.fetch(req(body(s)))).json();const r=await s.service.fetch(req(body(s)));assert.equal(r.status,200);const b=await r.json();
 assert.equal(s.burns,1);assert.deepEqual(b.registration,a.registration);assert.equal(s.values.get('key').privateState[7],KEYLEAF+1);
});
test('renewal is refused unless explicitly enabled for this exact ceremony',async()=>{
 const s=await setup({enable:false});assert.equal((await s.service.fetch(req(body(s)))).status,400);assert.equal(s.burns,0);
 s.env.ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL=oldConfig.ceremony_sha256;assert.equal((await s.service.fetch(req(body(s)))).status,400);assert.equal(s.burns,0);
});
test('wrong counter, key, previous registration or ceremony pins refuse before any burn',async()=>{
 for(const over of [{expected_next_leaf:KEYLEAF+1},{expected_next_leaf:0},{expected_key_sha256:'ee'.repeat(32)},{old_registration_sha256:'ee'.repeat(32)},{old_ceremony:{...oldCeremony,nonce:'02'.repeat(32)}},{old_ceremony:ceremony}]){
  const s=await setup();const r=await s.service.fetch(req(body(s,over)));assert.ok([400,409].includes(r.status),JSON.stringify(over));assert.equal(s.burns,0,JSON.stringify(over));assert.equal(s.values.get('key').privateState[7],KEYLEAF);
  assert.equal(s.values.get('registration').payload.ceremony_sha256,oldConfig.ceremony_sha256);
 }
});
test('authentication, extra fields and the outside-window clock refuse without a burn',async()=>{
 let s=await setup();assert.equal((await s.service.fetch(req(body(s),undefined,'bb'.repeat(32)))).status,401);
 assert.equal((await s.service.fetch(req({...body(s),extra:1}))).status,400);assert.equal(s.burns,0);
 s=await setup({now:6000});assert.notEqual((await s.service.fetch(req(body(s)))).status,200);assert.equal(s.burns,0);
});
test('a quarantined or fresh leaf-zero key is never renewed',async()=>{
 let s=await setup();const k=s.values.get('key');k.state='QUARANTINED';s.values.set('key',k);assert.equal((await s.service.fetch(req(body(s)))).status,409);assert.equal(s.burns,0);
 s=await setup({leaf:0});assert.notEqual((await s.service.fetch(req(body(s,{expected_next_leaf:0})))).status,200);assert.equal(s.burns,0);
});
test('enroll-cf under the new ceremony still refuses (cached old registration) and never signs',async()=>{
 const s=await setup();const r=await s.service.fetch(new Request('https://w.example/v1/enroll-cf',{method:'POST',headers:{'X-ARDA-Setup-Token':'aa'.repeat(32),'Content-Type':'application/json'},body:new TextDecoder().decode(canonical({action:'provision_cloudflare_key',ceremony_sha256:config.ceremony_sha256}))}));
 assert.equal(r.status,409);assert.equal(s.burns,0);
});
test('an anchor failure quarantines the key, keeps the old public registration and burns nothing more',async()=>{
 const s=await setup({burnFails:true});const r=await s.service.fetch(req(body(s)));assert.equal(r.status,409);
 assert.equal(s.values.get('key').state,'QUARANTINED');assert.equal(s.values.get('registration').payload.ceremony_sha256,oldConfig.ceremony_sha256);
 assert.equal(s.values.get('key').privateState[7],KEYLEAF);
});
test('a refusal before the burn leaves a retryable re-bound key (same request then succeeds once)',async()=>{
 const s=await setup();s.setClock(5500);
 // simulate interruption after the re-bind commit: run the re-bind by hand
 const k=s.values.get('key');s.values.set('key',{...k,ceremony_sha256:config.ceremony_sha256,registration_issued_at:5400,clock_watermark:5400,renews_ceremony_sha256:oldConfig.ceremony_sha256});
 const r=await s.service.fetch(req(body(s)));assert.equal(r.status,200,await r.clone().text());assert.equal(s.burns,1);assert.equal(s.values.get('key').privateState[7],KEYLEAF+1);
});
