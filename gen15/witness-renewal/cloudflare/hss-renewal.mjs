// Existing-key renewal for the enrolled Cloudflare HSS release witness (gen15 draft, not deployed).
// Re-registers the ACTIVE key under a fresh enrollment ceremony so a new (epoch 2) enrollment policy can
// be finalized from three registrations bound to one live ceremony, like GitHub/HF tools/renew_existing.py.
// Unlike the stateless providers this SPENDS EXACTLY ONE HSS LEAF (the key's next leaf) through the
// existing GuardedHssSigner: external burn marker first, then sign, then one atomic commit of the advanced
// key with the new public registration. No key generation, no reset, no rotation, no vote.
import {need,canonical,sha,hex64,GuardedHssSigner} from './hss-guard.mjs';
import {registrationPayload} from './hss-rotation.mjs';
export const RENEWAL_FIELDS='action,ceremony_sha256,config_sha256,expected_key_sha256,expected_next_leaf,old_ceremony,old_registration_sha256';
export function checkRenewalRequest(input,c,env){
 need(input&&Object.keys(input).sort().join(',')===RENEWAL_FIELDS&&input.action==='renew_existing_cloudflare_key'&&input.ceremony_sha256===c.ceremony_sha256&&input.config_sha256===env.ARDA_CF_CONFIG_SHA256,'RENEWAL_REQUEST');
 need(hex64(input.expected_key_sha256)&&hex64(input.old_registration_sha256)&&Number.isSafeInteger(input.expected_next_leaf)&&input.expected_next_leaf>=1&&input.expected_next_leaf<1023,'RENEWAL_REQUEST_PINS');
 // Explicit per-ceremony enable (operator variable), mirroring HF ARDA_ALLOW_EXISTING_KEY_RENEWAL.
 need(env.ARDA_CF_ALLOW_EXISTING_KEY_RENEWAL===c.ceremony_sha256,'RENEWAL_NOT_ENABLED');
}
export async function renewExisting({storage,engine,anchor,c,input,clock,validateCurrent}){
 const requestSha=await sha(canonical(input)),receiptName='renewal/'+requestSha,oldSha=await sha(canonical(input.old_ceremony));
 const [state,cached,done]=await Promise.all([storage.get('key'),storage.get('registration'),storage.get(receiptName)]);
 if(done){
  // Idempotent replay of the same reviewed request: return the committed public result, never sign again.
  need(done.schema==='arda.cf.hss.renewal_receipt.v1'&&done.renewal_request_sha256===requestSha&&state?.key_sha256===input.expected_key_sha256&&cached?.payload?.ceremony_sha256===c.ceremony_sha256&&cached.payload.key_sha256===state.key_sha256&&done.registration_sha256===await sha(canonical(cached)),'RENEWAL_REPLAY_BINDING');
  await validateCurrent();return {registration:cached,receipt:done};
 }
 need(oldSha!==c.ceremony_sha256,'RENEWAL_SAME_CEREMONY');
 need(state?.schema==='arda.hss.key_state.v1'&&state.state==='ACTIVE'&&state.key_sha256===input.expected_key_sha256,'RENEWAL_KEY');
 need(state.publicKey instanceof Uint8Array&&state.publicKey.length===60&&await sha(state.publicKey)===state.key_sha256&&state.privateState instanceof Uint8Array&&state.privateState.length===64,'RENEWAL_KEY_BYTES');
 const leaf=engine.leaf(state.privateState);
 need(Number.isSafeInteger(leaf)&&leaf>=1&&leaf<1023&&leaf===input.expected_next_leaf,'RENEWAL_COUNTER');
 need(state.anchor_sha256===await sha(canonical(c.anchor)),'RENEWAL_ANCHOR');
 need(Number.isSafeInteger(state.clock_watermark)&&clock()>=state.clock_watermark,'RENEWAL_CLOCK');
 // The cached public registration must be the reviewed previous one, for this key and the old ceremony.
 // A retry after a refusal BEFORE the burn finds the key already re-bound to this ceremony; that is allowed.
 const rebinding=state.ceremony_sha256===c.ceremony_sha256&&state.renews_ceremony_sha256===oldSha;
 need(cached?.payload?.key_sha256===state.key_sha256&&cached.payload.ceremony_sha256===oldSha&&(state.ceremony_sha256===oldSha||rebinding)&&await sha(canonical(cached))===input.old_registration_sha256,'RENEWAL_PREVIOUS_REGISTRATION');
 await validateCurrent();
 const now=clock();need(Number.isSafeInteger(now)&&now>=state.clock_watermark&&c.ceremony.issued_at<=now&&now<c.ceremony.expires_at,'RENEWAL_WINDOW');
 // Bind the key to the fresh ceremony and archive the previous public registration in one commit, BEFORE the
 // guarded signature (GuardedHssSigner requires payload.issued_at === state.registration_issued_at).
 const rebound={...state,ceremony_sha256:c.ceremony_sha256,registration_issued_at:now,clock_watermark:now,renews_ceremony_sha256:oldSha};
 await storage.put({key:rebound,['registration-history/'+oldSha]:cached});await storage.sync();
 const payload=registrationPayload(c,rebound);
 const body=canonical(payload),domain=new TextEncoder().encode('ARDA/PQ-QUORUM/ENROLLMENT/v1\0'),message=new Uint8Array(domain.length+body.length);message.set(domain);message.set(body,domain.length);
 const signer=new GuardedHssSigner({storage,engine,anchor,clock,registrationPayload:payload});
 const result=await signer.sign({kind:'registration',context_sha256:c.ceremony_sha256,message,expires_at:c.ceremony.expires_at});
 need(result.signature_created===true&&result.leaf===leaf,'RENEWAL_SIGNING_REFUSED');
 const registration=await storage.get('registration');
 need(registration?.payload?.ceremony_sha256===c.ceremony_sha256&&registration.payload.key_sha256===state.key_sha256&&registration.payload.issued_at===now,'RENEWAL_COMMIT');
 const receipt={schema:'arda.cf.hss.renewal_receipt.v1',renewal_request_sha256:requestSha,key_sha256:state.key_sha256,old_ceremony_sha256:oldSha,ceremony_sha256:c.ceremony_sha256,leaf,next_leaf:leaf+1,anchor_ref:result.anchor_ref,anchor_tag_sha:result.anchor_tag_sha,registration_sha256:await sha(canonical(registration)),issued_at:now,production_authorized:false,interlock:'KEEP_CLOSED'};
 await storage.put(receiptName,receipt);await storage.sync();await validateCurrent();
 return {registration,receipt};
}
