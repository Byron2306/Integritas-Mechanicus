// node --test gen16/quorum/witnesses/cloudflare/quorum-vote.test.mjs   (offline; fake signer, no leaf, no network)
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import * as qv from "./quorum-vote.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const quorumDir = path.resolve(here, "..", "..");
const enc = new TextEncoder();
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const NOW = new Date("2026-12-15T15:00:10Z");
const PCRS = [0, 1, 4, 7, 8, 9, 11];

async function fixture() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  const pem = "-----BEGIN PUBLIC KEY-----\n" + b64(spki).match(/.{1,64}/g).join("\n") + "\n-----END PUBLIC KEY-----\n";
  const vals = {};
  for (const p of PCRS) vals[String(p)] = await qv.sha256Hex(enc.encode("pcr" + p));
  const nonce = "ab".repeat(32);
  const qd = unhex(await qv.quoteQualifyingData(nonce));
  const digest = unhex(await qv.sha256Hex(new Uint8Array(PCRS.flatMap((p) => [...unhex(vals[String(p)])]))));
  const parts = [];
  const u16 = (n) => [n >> 8, n & 255], u32 = (n) => [n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255];
  parts.push(...u32(0xff544347), ...u16(0x8018), ...u16(2), 0, 11, ...u16(qd.length), ...qd);
  parts.push(...new Array(17 + 8).fill(0), ...u32(1), ...u16(11), 3);
  const bits = [0, 0, 0]; for (const p of PCRS) bits[p >> 3] |= 1 << (p & 7);
  parts.push(...bits, ...u16(32), ...digest);
  const attest = new Uint8Array(parts);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, attest));
  const pins = { ak_pub_pem: pem, baseline: { ...vals }, baseline_sha256: "aa".repeat(32), release_id: "gen16-boot-r1",
    boot_deployment_fields_sha256: "88".repeat(32), enrollment_sha256: "bb".repeat(32), quorum_policy_sha256: "cc".repeat(32), ek_pub_sha256: "11".repeat(32) };
  const req = { schema: "arda.verdict_request.v16", generation: 16,
    host: { ek_pub_sha256: "11".repeat(32), ak_pub_sha256: await qv.sha256Hex(enc.encode(pem)), ak_pub_pem: pem },
    round: { round_id: "r16-test-round-01", nonce, issued_at: "2026-12-15T15:00:00Z", expires_at: "2026-12-15T15:15:00Z" },
    manifest: { manifest_id: "m", manifest_digest: "33".repeat(32) }, attestation_timestamp: "2026-12-15T15:00:00Z",
    quote: { attest_b64: b64(attest), signature_b64: b64(sig), sig_alg: "ecdsa-p256-sha256", qualifying_data: hex(qd) },
    pcrs: { bank: "sha256", values: vals, pcr_digest: hex(digest) },
    event_log_sha256: "55".repeat(32), chain_hash: "66".repeat(32), boot_measurement: "77".repeat(32),
    software_binding: { release_id: "gen16-boot-r1", boot_deployment_fields_sha256: "88".repeat(32) },
    ek_chain: { result: "verified", ek_cert_sha256: "99".repeat(32) },
    local_verdict: { ok: true, production_ready: true, failures: [] },
    policy: { baseline_sha256: "aa".repeat(32), enrollment_sha256: "bb".repeat(32), quorum_policy_sha256: "cc".repeat(32), tier: "admission" } };
  return { req, pins };
}

const state = (o = {}) => ({ nextLeaf: 9, quorumLeavesThisEpoch: 0, epochNotAfter: "2027-01-13T12:00:00Z", ...o });

test("digest and vote bytes match the Python grader byte-for-byte", async () => {
  const { req } = await fixture();
  req.manifest.manifest_id = "m-\u00e9\u2028\ud83d\ude00"; req.zz = { "\u00e9": 1, "z": 2, "\ud83d\ude00": 3, "\uffff": 4 };
  const py = execFileSync("python3", ["-c", "import sys,json;sys.path.insert(0,sys.argv[1]);import verdict_quorum as v;print(v.request_digest(json.loads(sys.stdin.read())))", quorumDir], { input: JSON.stringify(req) }).toString().trim();
  assert.equal(await qv.requestDigest(req), py);
});

test("all checks pass on a well-formed request", async () => {
  const { req, pins } = await fixture();
  const failed = (await qv.checkRequest(req, pins, NOW)).filter((c) => c.result !== "pass");
  assert.deepEqual(failed, []);
});

test("tampered PCR fails digest and baseline", async () => {
  const { req, pins } = await fixture();
  req.pcrs.values["7"] = "00".repeat(32);
  const failed = (await qv.checkRequest(req, pins, NOW)).filter((c) => c.result !== "pass").map((c) => c.name).sort();
  assert.deepEqual(failed, ["pcr_baseline", "quote_pcr_digest"]);
});

test("leaf budget: never leaves <= 8, routine refused, reserve, quota, expiry, quarantine", () => {
  assert.equal(qv.leafBudget(state({ nextLeaf: 8 }), "admission", NOW).reason, "reserved_leaf");
  assert.equal(qv.leafBudget(state({ nextLeaf: 7 }), "admission", NOW).reason, "reserved_leaf");
  assert.equal(qv.leafBudget(state(), "routine", NOW).reason, "tier_not_allowed_for_hss");
  assert.equal(qv.leafBudget(state({ nextLeaf: 1024 - 128 }), "admission", NOW).reason, "emergency_reserve");
  assert.equal(qv.leafBudget(state({ quorumLeavesThisEpoch: 6 }), "admission", NOW).reason, "epoch_quota");
  assert.equal(qv.leafBudget(state(), "admission", new Date("2027-01-14T00:00:00Z")).reason, "epoch_expired");
  assert.equal(qv.leafBudget(state({ quarantined: true }), "admission", NOW).reason, "key_quarantined");
  assert.deepEqual(qv.leafBudget(state(), "admission", NOW), { ok: true, leaf: 9, leftAfter: 1014 });
});

test("handler: disabled without matching policy gate, no signer call", async () => {
  const { req, pins } = await fixture();
  let calls = 0;
  const res = await qv.handleQuorumVote(new Request("https://w/v1/quorum-vote", { method: "POST", body: JSON.stringify(req) }), {},
    { pins, witness: { witness_id: "cf", key_id: "dd".repeat(32) }, keyState: async () => state(), guardedSign: async () => { calls++; }, now: () => NOW });
  assert.equal(res.status, 503); assert.equal(calls, 0);
});

test("handler: failed check returns unsigned refusal, no leaf", async () => {
  const { req, pins } = await fixture();
  req.software_binding.release_id = "evil";
  let calls = 0;
  const res = await qv.handleQuorumVote(new Request("https://w/v1/quorum-vote", { method: "POST", body: JSON.stringify(req) }),
    { ARDA_CF_QUORUM_POLICY_SHA256: pins.quorum_policy_sha256 },
    { pins, witness: { witness_id: "cf", key_id: "dd".repeat(32) }, keyState: async () => state(), guardedSign: async () => { calls++; }, now: () => NOW });
  assert.equal(res.status, 422); assert.equal(calls, 0); assert.equal((await res.json()).leaf_spent, false);
});

test("handler: reserved leaf 8 refused before signing", async () => {
  const { req, pins } = await fixture();
  let calls = 0;
  const res = await qv.handleQuorumVote(new Request("https://w/v1/quorum-vote", { method: "POST", body: JSON.stringify(req) }),
    { ARDA_CF_QUORUM_POLICY_SHA256: pins.quorum_policy_sha256 },
    { pins, witness: { witness_id: "cf", key_id: "dd".repeat(32) }, keyState: async () => state({ nextLeaf: 8 }), guardedSign: async () => { calls++; }, now: () => NOW });
  assert.equal(res.status, 429); assert.equal(calls, 0);
});

test("handler: approve path signs exactly once with fake signer; vote bytes exclude signature", async () => {
  const { req, pins } = await fixture();
  const signed = [];
  const res = await qv.handleQuorumVote(new Request("https://w/v1/quorum-vote", { method: "POST", body: JSON.stringify(req) }),
    { ARDA_CF_QUORUM_POLICY_SHA256: pins.quorum_policy_sha256 },
    { pins, witness: { witness_id: "cf", key_id: "dd".repeat(32) }, keyState: async () => state(),
      guardedSign: async (bytes) => { signed.push(bytes); return { signatureB64: "RkFLRQ==", leaf: 9 }; }, now: () => NOW });
  assert.equal(res.status, 200);
  const vote = await res.json();
  assert.equal(signed.length, 1); assert.equal(vote.seq, 9); assert.equal(vote.decision, "approve");
  assert.deepEqual(signed[0], qv.voteSigningBytes(vote));
  assert.equal(vote.request_digest, await qv.requestDigest(req));
});
