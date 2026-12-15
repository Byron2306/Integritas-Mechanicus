"""REFERENCE ONLY - NOT DEPLOYED. Route for HF Space byron230686/arda-pq-policy-witness.

POST /v1/quorum-vote  body = arda.verdict_request.v16  ->  arda.quorum.vote.v1 signed with the Space's SLH-DSA-SHA2-192s key.
Stdlib http.server so it adds no dependency to the Space image. Votes are stateless (SLH-DSA), so the only state is
a small replay set of (round_id, nonce) kept in memory + /data/quorum-seen.json if persistent storage is enabled.

Enable gate: the route answers 503 unless env ARDA_HF_QUORUM_POLICY_SHA256 equals the pinned policy sha in
pins/quorum-pins.json (explicit per-policy enable, like the CF renewal gate). The signing key is read from the
path in ARDA_HF_SLHDSA_KEY_PATH (a Space secret file); this file never logs or returns it.
Signing uses pyspx (SPHINCS+-SHA2-192s-simple == SLH-DSA-SHA2-192s parameter set); swap for the Space's existing signer
module if it already has one - the vote bytes to sign are verdict_quorum.vote_signing_bytes(vote).
"""
from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import witness_core as wc  # noqa: E402

MAX_BODY = 256 * 1024
_seen: set = set()
_lock = threading.Lock()
_seq = [0]


def load_pins(path: str) -> "wc.Pins":
    with open(path, "r", encoding="utf-8") as f:
        d = json.load(f)
    return wc.Pins(**d["pins"]), d["witness"]


def _signer():
    key_path = os.environ.get("ARDA_HF_SLHDSA_KEY_PATH")
    if not key_path:
        raise RuntimeError("signing key path not configured")
    import pyspx.sha2_192s as spx  # type: ignore
    with open(key_path, "rb") as f:
        sk = f.read()
    return lambda msg: spx.sign(msg, sk)


class Handler(BaseHTTPRequestHandler):
    pins_path = os.environ.get("ARDA_HF_QUORUM_PINS", os.path.join(HERE, "pins", "quorum-pins.json"))

    def _send(self, code: int, obj) -> None:
        b = json.dumps(obj, sort_keys=True).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):  # noqa: N802
        if self.path != "/v1/quorum-vote":
            return self._send(404, {"error": "not_found"})
        try:
            pins, witness = load_pins(self.pins_path)
        except Exception:
            return self._send(503, {"error": "pins_unavailable"})
        if os.environ.get("ARDA_HF_QUORUM_POLICY_SHA256") != pins.quorum_policy_sha256:
            return self._send(503, {"error": "quorum_route_not_enabled_for_this_policy"})
        n = int(self.headers.get("content-length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"error": "body_size"})
        try:
            req = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, {"error": "bad_json"})
        now = datetime.now(timezone.utc)
        with _lock:
            checks = wc.check_request(req, pins, now, seen_rounds=_seen)
            if all(c["result"] == "pass" for c in checks if c["name"] != "round_not_replayed") and "round" in req:
                _seen.add((req["round"]["round_id"], req["round"]["nonce"]))
            _seq[0] += 1
            seq = int(now.timestamp()) * 1000 + _seq[0] % 1000
        try:
            vote = wc.build_vote(req, checks, witness_id=witness["witness_id"], witness_class="cloud-space",
                                 key_id=witness["key_id"], sig_scheme="slh-dsa-sha2-192s", seq=seq, now=now,
                                 sign=_signer())
        except Exception:
            return self._send(503, {"error": "signer_unavailable"})
        return self._send(200, vote)

    def log_message(self, fmt, *args):  # no request bodies in logs
        sys.stderr.write("quorum-vote %s\n" % (args[1] if len(args) > 1 else ""))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "7860"))), Handler).serve_forever()
