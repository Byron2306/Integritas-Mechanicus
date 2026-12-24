# GEN18 quorum BPF map publisher (Catch #1 fix)

Closes the gap between `gen18_quorum_state_hook.py` (writes `/var/lib/arda/gen18/quorum_state_v1.{bin,json}`
every routine quorum round, `ExecStartPost` of `arda-quorum-routine.service`) and the pinned
`/sys/fs/bpf/arda/arda_quorum_state_map` (BPF_MAP_TYPE_ARRAY, key `__u32` 0, value 56-byte
`struct arda_quorum_state_v1` `<5Q4I`) that the Wave 1 loader pins and BEAST X6/X7 read.

- `arda_quorum_state_writer.py publish (--bin FILE | --hex HEX) [--apply | --dry-run] [--map-pin PATH] [--bpftool PATH] [--require-pin] [--no-readback] [--timeout-s N] [--out-dir DIR]`
  - validates length == 56 and abi_version == 1
  - `--apply`: if the pin exists, checks map ABI (array, key 4, value 56, max_entries 1), runs
    `bpftool map update pinned <pin> key hex 00 00 00 00 value hex <56 bytes>` (list args, timeout), then reads back
  - pin missing: `reason=map_pin_missing`, exit 0 (exit 4 only with `--require-pin`)
  - exit codes: 0 ok / non-fatal missing pin, 3 publish or readback failure, 4 pin required but missing, 5 invalid payload
- `gen18_quorum_state_hook.py` publishes the exact bytes it wrote to `quorum_state_v1.bin` with `publish --apply`
  (never `--require-pin`) and records the result under `map_publish` in `quorum_state_v1.json`. Hook exit stays 0.

Install after the Wave 1 cutover:

    cd /data/byron/PROBATIO-GEN18-ROLLOUT-PREP/quorum-map-publisher && sha256sum -c SHA256SUMS
    bash apply_quorum_map_publisher.sh --dry-run
    sudo bash apply_quorum_map_publisher.sh --apply
    sudo bash verify_quorum_map_publisher.sh

Rollback (STAMP from the install output or /var/backups/arda-gen18-quorum-publisher-LATEST.stamp):

    sudo bash /var/backups/arda-gen18-quorum-publisher-<STAMP>/ROLLBACK.sh --dry-run <STAMP>
    sudo bash /var/backups/arda-gen18-quorum-publisher-<STAMP>/ROLLBACK.sh --apply <STAMP>
