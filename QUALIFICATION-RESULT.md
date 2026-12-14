# FOEDUS P3.1E3 exec-enforce: gen14 Valinor qualification result

- Date: 2026-12-14 ~12:13 SAST, kernel 6.12.111-valinor, live gen14 (prog 32, tag cdbb44aae863a8f0) attached throughout.
- Run by Byron as root per ROOT-RUNBOOK.md; loader commit 31581a8 (sha256 6106675f...), object c7e527e7...
- Test cgroup /sys/fs/cgroup/foedus-qual id=12950896, generation=14, qual/true fsverity sha256:1131a321...

Result: FOEDUS_P31E3B_PHYSICAL_ENFORCEMENT=PASS
- c1 non-target exec rc=0
- c2 no projection rc=101 (EPERM), arda_veto=no -> denied by FOEDUS
- c3 projection without EXEC_TOOL rc=101, arda_veto=no -> denied by FOEDUS
- c4 projection with EXEC_TOOL rc=0 -> admitted through CONCORDIA measured+fsverity and FOEDUS
- ARDA deny_count stayed 0: the measured-exec and fsverity admission succeeded in every selected control.
- After exit only prog 32 remained.

The first attempt (loader 510b133c) failed c4 (rc=101); fixed in 31581a8 by zeroing measured_exec key padding.
