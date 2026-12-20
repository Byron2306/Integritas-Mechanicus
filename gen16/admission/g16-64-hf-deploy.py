#!/usr/bin/env python3
"""GEN16 HF deploy of a rebind overlay (g15-64 equivalent). As byron.

  python3 g16-64-hf-deploy.py <g16-60 out dir> --check
      offline: validates hf.json / policy.json / hf-space (g16-61), verifies /v1/quorum-vote
      and quorum overlay files are preserved, and prints the exact actions; contacts nothing.
  ~/GitHub/EdgeK-BEAST/.venv/bin/python g16-64-hf-deploy.py <out dir> --provider-change-approved --expect-hf-config-sha256 HEX
      **PROVIDER-CHANGING (Byron only)**: backs up the live Space files, uploads <out>/hf-space,
      sets ONLY the 3 review Space variables (preserving all quorum variables/secrets),
      factory-restarts, waits for RUNNING and checks /healthz.
"""
import hashlib
import json
import sys
import time
from datetime import datetime
from pathlib import Path

SPACE = "byron230686/arda-pq-policy-witness"
URL = "https://byron230686-arda-pq-policy-witness.hf.space"
H = lambda b: hashlib.sha256(b).hexdigest()

REQUIRED_QUORUM_FILES = (
    "arda_quorum/quorum_route.py",
    "arda_quorum/gen16/witness_core.py",
    "arda_quorum/gen16/verdict_quorum.py",
    "providers/quorum/pins-routine.json",
    "providers/quorum/pins-admission.json",
)


def check(ro: Path):
    hf_raw = (ro / "hf.json").read_bytes()
    pol = (ro / "policy.json").read_bytes()
    hf = json.loads(hf_raw)
    assert hf["provider"] == "hf" and hf["runtime_identity"] == {"space_id": "Byron230686/arda-pq-policy-witness"}, "hf.json identity"
    assert H(pol) == hf["policy_file_sha256"], "policy.json != hf.json policy"
    sp = ro / "hf-space"
    ov = sp / "overlay"
    assert (sp / "Dockerfile").is_file() and (sp / "README.md").is_file(), "run g16-61 first"
    for line in (ov / "OVERLAY.SHA256SUMS").read_text().splitlines():
        h, f = line.split(None, 1)
        assert H((ov / f.strip()).read_bytes()) == h, f"overlay sum {f}"
    stage_raw = (ov / "inputs/generation16-staging-request.json").read_bytes()
    assert H(stage_raw) == hf["stage_request_sha256"], "stage pin"
    assert json.loads(stage_raw)["generation"] == 16, "stage request is not generation 16"
    # Verify gen16 quorum route & files are preserved
    for qf in REQUIRED_QUORUM_FILES:
        assert (ov / qf).is_file(), f"missing preserved quorum file: {qf}"
    http_src = (ov / "arda_quorum/provider_http.py").read_text()
    assert "/v1/quorum-vote" in http_src and "handle_quorum_vote" in http_src, "provider_http.py missing /v1/quorum-vote"
    assert json.loads(pol)["epoch"] >= 2 or "--allow-epoch1" in sys.argv, "policy is not the renewed epoch-2 policy"
    return hf_raw, pol


def main():
    ro = Path(sys.argv[1]).resolve()
    hf_raw, pol = check(ro)
    plan = [
        f"backup live Space {SPACE} -> ~/arda-gen16-prep/out/hf-space-backup-<stamp>",
        f"upload_folder {ro / 'hf-space'} -> {SPACE} (commit 'gen16 rebind overlay ({ro.name}, /v1/quorum-vote preserved)')",
        f"set variable ARDA_PROVIDER_CONFIG_JSON (hf.json, sha256 {H(hf_raw)})",
        f"set variable ARDA_PROVIDER_CONFIG_SHA256 = {H(hf_raw)}",
        f"set variable ARDA_ENROLLMENT_JSON (policy.json, sha256 {H(pol)}, epoch {json.loads(pol)['epoch']})",
        "preserve all existing quorum Space variables & secrets untouched",
        "factory restart, wait RUNNING, GET /healthz with tokens from files",
    ]
    if "--provider-change-approved" not in sys.argv:
        print("G16_HF_DEPLOY_CHECK=PASS (/v1/quorum-vote preserved; nothing contacted). Planned PROVIDER-CHANGING actions:")
        for p in plan:
            print("  [PROVIDER]", p)
        return 0
    exp = sys.argv[sys.argv.index("--expect-hf-config-sha256") + 1]
    assert H(hf_raw) == exp, "hf.json sha256 != --expect-hf-config-sha256"
    from huggingface_hub import HfApi, snapshot_download  # only on the approved path
    import urllib.request

    api = HfApi()
    bk = Path.home() / f"arda-gen16-prep/out/hf-space-backup-{datetime.now():%Y%m%dT%H%M%S}"
    snapshot_download(repo_id=SPACE, repo_type="space", local_dir=str(bk))
    print("BACKUP:", bk, flush=True)
    api.upload_folder(
        repo_id=SPACE,
        repo_type="space",
        folder_path=str(ro / "hf-space"),
        commit_message=f"gen16 rebind overlay ({ro.name}, /v1/quorum-vote preserved)",
    )
    api.add_space_variable(SPACE, "ARDA_PROVIDER_CONFIG_JSON", hf_raw.decode())
    api.add_space_variable(SPACE, "ARDA_PROVIDER_CONFIG_SHA256", H(hf_raw))
    api.add_space_variable(SPACE, "ARDA_ENROLLMENT_JSON", pol.decode())
    print("variables set; config sha256", H(hf_raw), flush=True)
    api.restart_space(SPACE, factory_reboot=True)
    time.sleep(20)
    for i in range(60):
        st = api.get_space_runtime(SPACE).stage
        print(f"{20 + i * 15:4d}s stage={st}", flush=True)
        if st == "RUNNING":
            break
        if st in ("RUNTIME_ERROR", "BUILD_ERROR", "CONFIG_ERROR"):
            sys.exit(f"HF Space failed: {st}")
        time.sleep(15)
    hf_tok = (Path.home() / ".cache/huggingface/token").read_text().strip()
    req = urllib.request.Request(f"{URL}/healthz", headers={"Authorization": f"Bearer {hf_tok}"})
    with urllib.request.urlopen(req, timeout=20) as r:
        print("HEALTHZ:", r.status, r.read().decode("utf-8", errors="replace")[:300])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
