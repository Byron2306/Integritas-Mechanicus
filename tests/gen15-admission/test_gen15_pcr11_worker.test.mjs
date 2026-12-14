// Offline proof that the deployed arda-r13-verifier code (r13-source/verifier.mjs, unchanged) computes the new
// policy from the new R13_ENROLLMENT and accepts/refuses quotes as designed. Disposable signer and token; no network.
// R13_SOURCE=<witness>/r13-source G15_REBASELINE_OUT=<out dir> node --test test_gen15_pcr11_worker.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { homedir } from 'node:os';
const SRC = process.env.R13_SOURCE || homedir() + '/arda-gen15-work/arda-pq-witnesses/r13-source';
const OUTROOT = homedir() + '/arda-gen15-prep/out';
const OUT = process.env.G15_REBASELINE_OUT || OUTROOT + '/' + readdirSync(OUTROOT).filter(n => n.startsWith('pcr11-rebaseline-')).sort().at(-1);
const { handle, Ledger } = await import(SRC + '/verifier.mjs');
const NEW_POLICY = 'a032e84c59dc06079531240121fd72a77ebf6fdbdffea3c86837b40dfb6cb82a';
const OLD_POLICY = 'b3e9b811e00eea0e27e20ae30ba555aee78fc1d3fae64fbad3a25ea129825f5e';
const PCR = [0,1,4,7,8,9,11], node_id = 'lenovo-valinor', boot_id = 'd0f52269-9db0-480e-b0ea-d093f8865262';
const newEnroll = readFileSync(OUT + '/r13-enrollment.json', 'ascii'), oldEnroll = readFileSync(OUT + '/r13-enrollment.OLD.json', 'ascii');
const current = JSON.parse(newEnroll).pcrs;
const hash = d => createHash('sha256').update(d).digest();
const canonical = o => typeof o === 'object' && o !== null ?
  '{' + Object.keys(o).sort().map(k => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}' : JSON.stringify(o);
const b64 = a => a.toString('base64');
const ed = generateKeyPairSync('ed25519'), ak = generateKeyPairSync('rsa', { modulusLength: 2048 });
const token = 'cd'.repeat(32);
const env = enrollment => ({ R13_TOKEN: token, R13_SIGNER_PKCS8_B64: b64(ed.privateKey.export({type:'pkcs8',format:'der'})), R13_ENROLLMENT: enrollment });
const disposableEnroll = pcrs => { const spki = ak.publicKey.export({type:'spki',format:'der'});
  return canonical({verifier_id:'cloudflare-r13-v2', node_id, ak_spki_b64:b64(spki), ak_spki_sha256:hash(spki).toString('hex'), pcrs}); };
function server(e) {
  const db = new DatabaseSync(':memory:'); const now = 1800000000;
  const l = new Ledger({ sql: { exec(sql, ...a) { const st = db.prepare(sql); return /^\s*(SELECT|UPDATE.+RETURNING)/is.test(sql) ? st.all(...a) : st.run(...a); } },
    async sync() {}, transactionSync(fn) { db.exec('BEGIN IMMEDIATE'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (x) { db.exec('ROLLBACK'); throw x; } } });
  return (path, body) => handle(new Request('https://arda-r13-verifier.invalid' + path, { method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, body: canonical(body) }), e, () => l, () => now);
}
function quote(c, pcrs) {
  const nonce = hash(Buffer.from('ARDA/R13/TPM-QUOTE/v2\0' + canonical(c)));
  const sel = Buffer.from('00000001000b030000000020', 'hex'); for (const n of PCR) sel[7 + (n >> 3)] |= 1 << (n % 8);
  const msg = Buffer.concat([Buffer.from('ff544347801800000020', 'hex'), nonce, Buffer.alloc(25), sel, hash(Buffer.concat(PCR.map(n => Buffer.from(pcrs[n], 'hex'))))]);
  return { challenge_id: c.challenge_id, boot_id: c.boot_id, pcrs, quote_b64: b64(msg), signature_b64: b64(Buffer.concat([Buffer.from('0014000b0100', 'hex'), sign('sha256', msg, ak.privateKey)])) };
}
const challenge = async post => { const r = await post('/verify/phase4/v2/challenge', { node_id, boot_id }); assert.equal(r.status, 201); return (await r.json()).challenge; };
test('worker computes the new policy from the new real-AK enrollment', async () => {
  assert.equal((await challenge(server(env(newEnroll)))).policy_sha256, NEW_POLICY);
  assert.equal((await challenge(server(env(oldEnroll)))).policy_sha256, OLD_POLICY);
});
test('current boot quote passes the new PCR set', async () => {
  const post = server(env(disposableEnroll(current))); const c = await challenge(post);
  const r = await post('/verify/phase4/v2', quote(c, current)); assert.equal(r.status, 200); assert.equal((await r.json()).payload.status, 'PASS');
});
test('current boot quote is refused by the old PCR set, and an old-PCR11 quote by the new set', async () => {
  const oldSet = { ...current, '11': 'b51e5ade4986f5d9e6a982a586ca01c08500b4695950e08dcded02a37e4ace7b' };
  for (const [enrolled, quoted] of [[oldSet, current], [current, oldSet]]) {
    const post = server(env(disposableEnroll(enrolled))); const c = await challenge(post);
    const r = await post('/verify/phase4/v2', quote(c, quoted)); assert.notEqual(r.status, 200);
    assert.match(await r.text(), /PCR_POLICY_MISMATCH/);
  }
});
