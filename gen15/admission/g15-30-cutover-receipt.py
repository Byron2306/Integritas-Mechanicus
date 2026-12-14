#!/usr/bin/python3
"""GEN15 cutover receipt (ROOT, PREPARED, NOT RUN). Turns the foedus_gen15_loader 'cutover' stdout into the
root-owned receipt the gen15 host preflight reads (/run/arda/foedus-gen15-cutover.json):
  sudo /usr/bin/python3 -I g15-30-cutover-receipt.py <cutover-stdout.txt> <object-path>
Requires both lines: GEN15_LINKS_ATTACHED bprm_link=N prog=N file_open_link=N prog=N
                     FOEDUS_GEN15_CUTOVER=STACKED_OVER_GEN14 ...
Writes nothing else. /run is tmpfs: the receipt dies with the boot, as the links do."""
import hashlib, json, os, re, sys
from pathlib import Path
OBJ_PIN = 'ca9aac7a64092d7555a4ca40d09df798b2c1824d463af14c8290fe4490e035fe'
DEST = Path('/run/arda/foedus-gen15-cutover.json')
assert os.geteuid() == 0, 'root only'
text = Path(sys.argv[1]).read_text()
obj = Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(obj).hexdigest() == OBJ_PIN, 'object is not the pinned gen15 object'
assert re.search(r'^FOEDUS_GEN15_CUTOVER=STACKED_OVER_GEN14 ', text, re.M), 'cutover did not report STACKED_OVER_GEN14'
m = re.search(r'^GEN15_LINKS_ATTACHED bprm_link=(\d+) prog=(\d+) file_open_link=(\d+) prog=(\d+)$', text, re.M)
assert m, 'no GEN15_LINKS_ATTACHED line'
for pin in ('foedus_gen15_bprm_link', 'foedus_gen15_file_open_link'):
    assert Path('/sys/fs/bpf/arda', pin).exists(), pin + ' not pinned'
r = dict(schema='arda.foedus.gen15_cutover.v1', boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
         object_sha256=OBJ_PIN, bprm_link_id=int(m[1]), bprm_prog_id=int(m[2]),
         file_open_link_id=int(m[3]), file_open_prog_id=int(m[4]))
assert not DEST.exists(), f'{DEST} exists (one cutover per boot)'
fd = os.open(DEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(json.dumps(r, sort_keys=True, separators=(',', ':')).encode())
print('GEN15_CUTOVER_RECEIPT', json.dumps(r, sort_keys=True))
