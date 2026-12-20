// Probe for the reference (NOT DEPLOYED) Cloudflare quorum-vote route: exercises refusal paths with a
// signer stub that records calls. No network, no leaf, no deployment.
import { webcrypto, createPublicKey } from "node:crypto";
import * as qv from "../witnesses/cloudflare/quorum-vote.mjs";

const mode = process.argv[2];
const NOW = new Date("2026-12-20T06:01:00Z");
const nonce = "00".repeat(32);
const kp = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const spki = Buffer.from(await webcrypto.subtle.exportKey("spki", kp.publicKey));
const pem = createPublicKey({ key: spki, format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
const vals = {};
for (const p of ["0", "1", "4", "7", "8", "9", "11"]) vals[p] = "00".repeat(32);
const hex = (b) => Buffer.from(b).toString("hex");
const attest = async () => {
  // minimal TPMS_ATTEST quote is not needed: quote checks fail for "AA==" which is what unsigned refusal needs
  return "AA==";
};
const req = {
  schema: "arda.verdict_request.v16", generation: 16,
  host: { ek_pub_sha256: "11".repeat(32), ak_pub_sha256: await qv.sha256Hex(new TextEncoder().encode(pem)), ak_pub_pem: pem },
  round: { round_id: "r16-20261220T060000Z-000102030405", nonce, issued_at: "2026-12-20T06:00:00Z", expires_at: "2026-12-20T06:15:00Z" },
  manifest: { manifest_id: "gen16-test", manifest_digest: "33".repeat(32) },
  attestation_timestamp: "2026-12-20T05:59:00Z",
  quote: { attest_b64: await attest(), signature_b64: "AA==", sig_alg: "ecdsa-p256-sha256",
           qualifying_data: await qv.quoteQualifyingData(nonce) },
  pcrs: { bank: "sha256", values: vals, pcr_digest: "44".repeat(32) },
  policy: { baseline_sha256: "aa".repeat(32), enrollment_sha256: "bb".repeat(32), quorum_policy_sha256: "cc".repeat(32), tier: "admission" },
};
const pins = { ak_pub_pem: pem, baseline: { ...vals }, baseline_sha256: "aa".repeat(32), release_id: "gen16-boot-r1",
  boot_deployment_fields_sha256: "88".repeat(32), enrollment_sha256: "bb".repeat(32), quorum_policy_sha256: "cc".repeat(32),
  ek_pub_sha256: "11".repeat(32) };
let state = { nextLeaf: 9, quorumLeavesThisEpoch: 0, epochNotAfter: "2027-01-13T00:00:00Z" };
if (mode === "reserved_leaf") state.nextLeaf = 8;
if (mode === "epoch_quota") state.quorumLeavesThisEpoch = 6;
if (mode === "emergency_reserve") state.nextLeaf = 1024 - 128;
if (mode !== "unsigned_refusal") {
  // budget refusals need every request check to pass, otherwise the route returns the unsigned refusal first.
  // Build a real P-256 quote signed by the generated key.
  const u16 = (n) => [(n >> 8) & 255, n & 255];
  const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  const qd = (await qv.quoteQualifyingData(nonce)).match(/../g).map((x) => parseInt(x, 16));
  const sel = [0xff, 0x0a, 0x00]; // PCRs 0,1,4,7,9,11? computed below
  const pcrs = [0, 1, 4, 7, 8, 9, 11];
  const selb = [0, 0, 0];
  for (const p of pcrs) selb[p >> 3] |= 1 << (p & 7);
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", new Uint8Array(pcrs.flatMap((p) => vals[String(p)].match(/../g).map((x) => parseInt(x, 16))))));
  const bytes = [0xff, 0x54, 0x43, 0x47, 0x80, 0x18, ...u16(0), ...u16(qd.length), ...qd,
    ...new Array(17).fill(0), ...new Array(8).fill(0), ...u32(1), ...u16(0x000b), 3, ...selb, ...u16(32), ...digest];
  const attestBytes = new Uint8Array(bytes);
  const sig = new Uint8Array(await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, attestBytes));
  req.quote.attest_b64 = Buffer.from(attestBytes).toString("base64");
  req.quote.signature_b64 = Buffer.from(sig).toString("base64");
  req.pcrs.pcr_digest = hex(digest);
  req.software_binding = { release_id: "gen16-boot-r1", boot_deployment_fields_sha256: "88".repeat(32) };
  req.ek_chain = { result: "verified", ek_cert_sha256: "99".repeat(32) };
}
let signer_calls = 0;
const deps = { pins, witness: { witness_id: "cloudflare:arda-pq-release-witness", key_id: "dd".repeat(32) },
  keyState: async () => state, guardedSign: async () => { signer_calls++; throw new Error("signer must not be called"); },
  now: () => NOW };
const request = new Request("https://cf.invalid/v1/quorum-vote", { method: "POST", body: JSON.stringify(req) });
const resp = await qv.handleQuorumVote(request, { ARDA_CF_QUORUM_POLICY_SHA256: pins.quorum_policy_sha256 }, deps);
const body = await resp.json();
console.log(JSON.stringify({ mode, status: resp.status, body, signer_calls }));
