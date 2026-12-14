#!/usr/bin/python3
"""GEN15 PCR gate (B, read-only). Compares the 7 R13-policy PCRs (0,1,4,7,8,9,11) from /sys/class/tpm/tpm0/pcr-sha256 with
approved-pcrs.json and prints PCR_GATE_PASS or PCR_GATE_FAIL (exit 0 / 1). Spends nothing, writes nothing, needs no root.
  python3 g15-00-pcr-gate.py [--approved /etc/arda/gen15-admission/approved-pcrs.json] [--wait SECONDS]
PCR 11 is zero until the first postboot run extends it (about 2 min after boot); --wait polls for a non-zero PCR 11.
On a PCR 11 mismatch it explains the value from the PCR 11 binding state (manifest digest of the measured generation table row
+ policy generation digest) so the cause is visible. Lesson of 14 Dec 2026: PCR 8/9 depend on the GRUB entry ("Valinor TPM log-budget
test"), PCR 11 depends on the generation table row at the first postboot run, NOT on the boot path."""
import argparse, hashlib, json, sys, time
from pathlib import Path
ap = argparse.ArgumentParser()
ap.add_argument('--approved', default='/etc/arda/gen15-admission/approved-pcrs.json')
ap.add_argument('--pcr-dir', default='/sys/class/tpm/tpm0/pcr-sha256')
ap.add_argument('--binding-state', default='/var/lib/arda/attestation/state/pcr11_binding_state.json')
ap.add_argument('--wait', type=int, default=0)
a = ap.parse_args()
want = json.loads(Path(a.approved).read_text())
IDX = ['0', '1', '4', '7', '8', '9', '11']
assert sorted(want, key=int) == IDX, 'approved-pcrs.json must carry exactly PCRs ' + ','.join(IDX)
def rd(i): return (Path(a.pcr_dir) / i).read_text().strip().lower()
deadline = time.time() + a.wait
while rd('11') == '0' * 64 and time.time() < deadline: time.sleep(5)
ok = True
for i in IDX:
    got = rd(i); good = got == want[i].lower(); ok &= good
    print(f'PCR{i:>2} {"OK  " if good else "DIFF"} now {got[:12]} approved {want[i][:12]}')
if rd('11') != want['11'].lower():
    try:
        st = json.loads(Path(a.binding_state).read_text())
        chain = bytes(32)
        for c in st['components']: chain = hashlib.sha256(chain + bytes.fromhex(c['digest'])).digest()
        print('PCR11 cause: first postboot run extended manifest', st.get('manifest_id'), st['manifest_digest'][:19],
              'policy', st.get('policy_generation'), '-> chain', chain.hex()[:12], '(pcr_after', str(st.get('pcr_after'))[:12] + ')')
    except Exception as exc:
        print('PCR11 cause unavailable:', type(exc).__name__, '(zero = postboot has not run yet; use --wait 150)')
print('PCR_GATE_PASS' if ok else 'PCR_GATE_FAIL')
sys.exit(0 if ok else 1)
