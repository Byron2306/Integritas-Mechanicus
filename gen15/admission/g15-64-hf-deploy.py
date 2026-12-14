#!/usr/bin/env python3
"""GEN15 HF deploy of a rebind overlay (g14-64 equivalent). As byron.

  python3 g15-64-hf-deploy.py <g15-60 out dir> --check
      offline: validates hf.json / policy.json / hf-space (g15-61) and prints the exact actions; imports nothing
      network-capable and contacts nothing.
  ~/GitHub/EdgeK-BEAST/.venv/bin/python g15-64-hf-deploy.py <out dir> --provider-change-approved --expect-hf-config-sha256 HEX
      **PROVIDER-CHANGING (Byron only)**: backs up the live Space files, uploads <out>/hf-space, sets the 3 public Space
      variables, factory-restarts, waits for RUNNING and checks /healthz with the HF token + review client token, both
      read from files and never printed. The epoch-2 policy comes from <out>/policy.json (no 'gh api')."""
import hashlib, json, sys, time
from datetime import datetime
from pathlib import Path

SPACE = "byron230686/arda-pq-policy-witness"
URL = "https://byron230686-arda-pq-policy-witness.hf.space"
H = lambda b: hashlib.sha256(b).hexdigest()


def check(ro):
    hf_raw = (ro / "hf.json").read_bytes(); pol = (ro / "policy.json").read_bytes(); hf = json.loads(hf_raw)
    assert hf["provider"] == "hf" and hf["runtime_identity"] == {"space_id": "Byron230686/arda-pq-policy-witness"}, "hf.json identity"
    assert H(pol) == hf["policy_file_sha256"], "policy.json != hf.json policy"
    sp = ro / "hf-space"; ov = sp / "overlay"
    assert (sp / "Dockerfile").is_file() and (sp / "README.md").is_file(), "run g15-61 first"
    for line in (ov / "OVERLAY.SHA256SUMS").read_text().splitlines():
        h, f = line.split(None, 1); assert H((ov / f.strip()).read_bytes()) == h, f"overlay sum {f}"
    assert H((ov / "inputs/generation15-staging-request.json").read_bytes()) == hf["stage_request_sha256"], "stage pin"
    assert json.loads(pol)["epoch"] >= 2 or "--allow-epoch1" in sys.argv, "policy is not the renewed epoch-2 policy"
    return hf_raw, pol


def main():
    ro = Path(sys.argv[1]).resolve()
    hf_raw, pol = check(ro)
    plan = [f"backup live Space {SPACE} -> ~/arda-gen15-prep/out/hf-space-backup-<stamp>",
            f"upload_folder {ro / 'hf-space'} -> {SPACE} (commit 'gen15 rebind overlay ({ro.name})')",
            f"set variable ARDA_PROVIDER_CONFIG_JSON (hf.json, sha256 {H(hf_raw)})",
            f"set variable ARDA_PROVIDER_CONFIG_SHA256 = {H(hf_raw)}",
            f"set variable ARDA_ENROLLMENT_JSON (policy.json, sha256 {H(pol)}, epoch {json.loads(pol)['epoch']})",
            "factory restart, wait RUNNING, GET /healthz with tokens from files"]
    if "--provider-change-approved" not in sys.argv:
        print("G15_HF_DEPLOY_CHECK=PASS (nothing contacted). Planned PROVIDER-CHANGING actions:")
        for p in plan: print("  [PROVIDER]", p)
        return 0
    exp = sys.argv[sys.argv.index("--expect-hf-config-sha256") + 1]
    assert H(hf_raw) == exp, "hf.json sha256 != --expect-hf-config-sha256"
    from huggingface_hub import HfApi, snapshot_download  # only on the approved path
    import urllib.request
    api = HfApi()
    bk = Path.home() / f"arda-gen15-prep/out/hf-space-backup-{datetime.now():%Y%m%dT%H%M%S}"
    snapshot_download(repo_id=SPACE, repo_type="space", local_dir=str(bk)); print("BACKUP:", bk, flush=True)
    api.upload_folder(repo_id=SPACE, repo_type="space", folder_path=str(ro / "hf-space"), commit_message=f"gen15 rebind overlay ({ro.name})")
    api.add_space_variable(SPACE, "ARDA_PROVIDER_CONFIG_JSON", hf_raw.decode())
    api.add_space_variable(SPACE, "ARDA_PROVIDER_CONFIG_SHA256", H(hf_raw))
    api.add_space_variable(SPACE, "ARDA_ENROLLMENT_JSON", pol.decode())
    print("variables set; config sha256", H(hf_raw), flush=True)
    api.restart_space(SPACE, factory_reboot=True); time.sleep(20)
    for i in range(60):
        st = api.get_space_runtime(SPACE).stage; print(f"{20 + i * 15:4d}s stage={st}", flush=True)
        if st in ("RUNNING", "RUNTIME_ERROR", "BUILD_ERROR", "CONFIG_ERROR"): break
        time.sleep(15)
    hft = (Path.home() / ".cache/huggingface/token").read_text().strip()
    ct = (Path.home() / ".config/arda/hf-client.token").read_text().strip()
    req = urllib.request.Request(URL + "/healthz", headers={"Authorization": "Bearer " + hft, "X-ARDA-Review-Token": ct})
    for i in range(10):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                print("healthz HTTP", r.status, r.read(500).decode()); break
        except Exception as e:
            print("healthz not yet:", getattr(e, "code", type(e).__name__)); time.sleep(15)
    return 0


if __name__ == "__main__":
    sys.exit(main())
