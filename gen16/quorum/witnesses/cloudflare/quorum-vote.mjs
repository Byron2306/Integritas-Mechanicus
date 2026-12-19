// REFERENCE ONLY - NOT DEPLOYED (no wrangler). Quorum-vote route for the ARDA CF HSS Worker.
//
// POST /v1/quorum-vote  body = arda.verdict_request.v16  ->  arda.quorum.vote.v1 signed with the enrolled HSS key.
// Every signature spends ONE HSS leaf (H10, 1024 leaves), through the worker's existing GuardedHssSigner
// (external GitHub burn marker first, then sign, then one atomic commit). This module never touches key state
// itself: signing is the injected deps.guardedSign(messageBytes) -> { signatureB64, leaf }.
//
// Leaf policy (see COST.md): admission tier only; never a leaf <= 8 (7 = epoch-2 renewal, 8 = gen15 admission);
// keep an emergency reserve; cap quorum leaves per enrollment epoch; refuse after the epoch's not_after.
// A request that fails a check gets an UNSIGNED refusal (no leaf): the cf witness never spends a leaf to say no;
// the grader sees "no cf vote", which for the admission tier (acer required, 3-of-4) blocks green anyway.
//
// Enable gate: env.ARDA_CF_QUORUM_POLICY_SHA256 must equal pins.quorum_policy_sha256.

const enc = new TextEncoder();
export const DOMAINS = {
  request: "ARDA-GEN16-VERDICT-REQUEST\u0000",
  vote: "ARDA-GEN16-QUORUM-VOTE\u0000",
  quote: "ARDA-GEN16-QUOTE\u0000",
};
export const REQUIRED_PCRS = ["0", "1", "4", "7", "8", "9", "11"];
export const DEFAULT_LEAF_BUDGET = Object.freeze({
  totalLeaves: 1024,
  firstQuorumLeaf: 9,
  emergencyReserve: 128,
  maxQuorumLeavesPerEpoch: 6,
  tiers: ["admission"],
});

export function canonicalJson(v) {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("non-integer number in canonical JSON");
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (typeof v === "object") {
    return "{" + Object.keys(v).sort(cmpCodepoint).map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
  }
  throw new Error("unsupported type in canonical JSON");
}
// Python sorts str keys by code point; JS default sort is UTF-16 order. Match Python.
function cmpCodepoint(a, b) {
  const A = Array.from(a), B = Array.from(b);
  for (let i = 0; i < Math.min(A.length, B.length); i++) {
    const d = A[i].codePointAt(0) - B[i].codePointAt(0);
    if (d) return d;
  }
  return A.length - B.length;
}

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export async function sha256Hex(u8) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", u8))); }
export const requestDigest = (req) => sha256Hex(cat(enc.encode(DOMAINS.request), enc.encode(canonicalJson(req))));
export const quoteQualifyingData = (nonceHex) => sha256Hex(cat(enc.encode(DOMAINS.quote), unhex(nonceHex)));
export function voteSigningBytes(vote) {
  const { signature, ...body } = vote;
  return cat(enc.encode(DOMAINS.vote), enc.encode(canonicalJson(body)));
}

export function leafBudget(state, tier, now, budget = DEFAULT_LEAF_BUDGET) {
  const { nextLeaf, quorumLeavesThisEpoch = 0, epochNotAfter, quarantined = false } = state;
  if (quarantined) return { ok: false, reason: "key_quarantined" };
  if (!budget.tiers.includes(tier)) return { ok: false, reason: "tier_not_allowed_for_hss" };
  if (!Number.isInteger(nextLeaf) || nextLeaf < budget.firstQuorumLeaf) return { ok: false, reason: "reserved_leaf" };
  if (budget.totalLeaves - nextLeaf - 1 < budget.emergencyReserve) return { ok: false, reason: "emergency_reserve" };
  if (quorumLeavesThisEpoch >= budget.maxQuorumLeavesPerEpoch) return { ok: false, reason: "epoch_quota" };
  if (!(now < new Date(epochNotAfter))) return { ok: false, reason: "epoch_expired" };
  return { ok: true, leaf: nextLeaf, leftAfter: budget.totalLeaves - nextLeaf - 1 };
}

function parseQuote(a) {
  const dv = new DataView(a.buffer, a.byteOffset, a.byteLength);
  let o = 0;
  if (dv.getUint32(o) !== 0xff544347 || dv.getUint16(o + 4) !== 0x8018) throw new Error("not a TPM quote");
  o += 6;
  const t2b = () => { const n = dv.getUint16(o); o += 2; const b = a.subarray(o, o + n); if (b.length !== n) throw new Error("truncated"); o += n; return b; };
  t2b(); const extra = t2b();
  o += 17 + 8;
  const count = dv.getUint32(o); o += 4;
  const sel = {};
  for (let i = 0; i < count; i++) {
    const alg = dv.getUint16(o), size = dv.getUint8(o + 2); o += 3;
    const pcrs = [];
    for (let j = 0; j < size; j++) for (let b = 0; b < 8; b++) if ((a[o + j] >> b) & 1) pcrs.push(j * 8 + b);
    o += size; sel[alg] = pcrs;
  }
  const digest = t2b();
  if (o !== a.length) throw new Error("trailing bytes");
  return { extra: hex(extra), sel, pcrDigest: hex(digest) };
}

function derToRaw(sig) {
  if (sig.length === 64) return sig;
  if (sig[0] !== 0x30) throw new Error("bad ECDSA signature");
  let o = 2; const out = new Uint8Array(64);
  for (const at of [0, 32]) {
    if (sig[o] !== 0x02) throw new Error("bad DER");
    let n = sig[o + 1], v = sig.subarray(o + 2, o + 2 + n); o += 2 + n;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    out.set(v, at + 32 - v.length);
  }
  return out;
}

async function verifyAk(pem, attest, sig, alg) {
  if (alg !== "ecdsa-p256-sha256") return false;  // reference covers the P-256 AK; add RSASSA if the AK is RSA
  const der = b64d(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  const key = await crypto.subtle.importKey("spki", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(sig), attest);
}

export async function checkRequest(req, pins, now, skewS = 120) {
  const checks = [];
  const add = (name, ok, detail) => checks.push(ok ? { name, result: "pass" } : { name, result: "fail", ...(detail ? { detail: String(detail).slice(0, 512) } : {}) });
  const shapeOk = req && req.schema === "arda.verdict_request.v16" && req.generation === 16 && req.round && req.quote && req.pcrs && req.policy;
  add("request_shape_v16", !!shapeOk);
  if (!shapeOk) return checks;
  const r = req.round, iss = new Date(r.issued_at), exp = new Date(r.expires_at), sk = skewS * 1000;
  add("round_fresh", /^[0-9a-f]{64}$/.test(r.nonce) && now >= iss - sk && now <= +exp + sk && exp - iss <= 900000);
  add("ak_pinned", req.host?.ak_pub_pem === pins.ak_pub_pem && req.host?.ak_pub_sha256 === (await sha256Hex(enc.encode(pins.ak_pub_pem))));
  add("ek_pinned", req.host?.ek_pub_sha256 === pins.ek_pub_sha256);
  const vals = req.pcrs.values || {};
  try {
    const attest = b64d(req.quote.attest_b64);
    add("quote_signature", await verifyAk(pins.ak_pub_pem, attest, b64d(req.quote.signature_b64), req.quote.sig_alg));
    const q = parseQuote(attest);
    const qd = await quoteQualifyingData(r.nonce);
    add("quote_nonce_bound", q.extra === qd && req.quote.qualifying_data === qd);
    const sel = q.sel[0x000b] || [];
    add("quote_pcr_selection", REQUIRED_PCRS.every((p) => sel.includes(Number(p))));
    const d = await sha256Hex(cat(...[...sel].sort((x, y) => x - y).map((p) => unhex(vals[String(p)] || ""))));
    add("quote_pcr_digest", d === q.pcrDigest && d === req.pcrs.pcr_digest);
  } catch (e) {
    add("quote_parse", false, e.message);
  }
  const diff = Object.keys(pins.baseline).filter((p) => vals[p] !== pins.baseline[p]);
  add("pcr_baseline", diff.length === 0 && req.policy.baseline_sha256 === pins.baseline_sha256, diff.length ? "mismatch pcr " + diff.join(",") : "baseline sha");
  add("software_binding", req.software_binding?.release_id === pins.release_id && req.software_binding?.boot_deployment_fields_sha256 === pins.boot_deployment_fields_sha256);
  add("enrollment_pinned", req.policy.enrollment_sha256 === pins.enrollment_sha256);
  add("quorum_policy_pinned", req.policy.quorum_policy_sha256 === pins.quorum_policy_sha256);
  add("ek_chain_verified", req.ek_chain?.result === "verified");
  return checks;
}

const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

// deps: { pins, witness: {witness_id, key_id}, keyState: async () => state, guardedSign: async (bytes) => ({signatureB64, leaf}), now?: () => Date }
export async function handleQuorumVote(request, env, deps) {
  const json = (code, obj) => new Response(JSON.stringify(obj), { status: code, headers: { "content-type": "application/json" } });
  if (request.method !== "POST") return json(405, { error: "method" });
  if (!deps?.pins || env.ARDA_CF_QUORUM_POLICY_SHA256 !== deps.pins.quorum_policy_sha256) return json(503, { error: "quorum_route_not_enabled_for_this_policy" });
  const text = await request.text();
  if (text.length > 262144) return json(413, { error: "body_size" });
  let req; try { req = JSON.parse(text); } catch { return json(400, { error: "bad_json" }); }
  const now = deps.now ? deps.now() : new Date();
  const checks = await checkRequest(req, deps.pins, now);
  const failed = checks.filter((c) => c.result !== "pass");
  if (failed.length) return json(422, { error: "checks_failed", unsigned: true, leaf_spent: false, checks });
  const state = await deps.keyState();
  const budget = leafBudget(state, req.policy.tier, now);
  if (!budget.ok) return json(429, { error: "leaf_budget", reason: budget.reason, leaf_spent: false });
  const vote = {
    schema: "arda.quorum.vote.v1", witness_id: deps.witness.witness_id, witness_class: "edge-worker", key_id: deps.witness.key_id,
    sig_scheme: "hss-lms-sha256-h10", round_id: req.round.round_id, nonce: req.round.nonce, request_digest: await requestDigest(req),
    quorum_policy_sha256: req.policy.quorum_policy_sha256, tier: req.policy.tier, decision: "approve", checks,
    issued_at: iso(now), expires_at: iso(new Date(+now + 600000)), seq: budget.leaf, signature: "",
  };
  const { signatureB64, leaf } = await deps.guardedSign(voteSigningBytes(vote));
  if (leaf !== budget.leaf) return json(500, { error: "leaf_mismatch_quarantine_review", leaf_spent: true });
  vote.signature = signatureB64;
  return json(200, vote);
}
