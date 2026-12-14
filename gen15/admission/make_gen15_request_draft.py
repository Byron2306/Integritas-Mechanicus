#!/usr/bin/python3
"""Draft (UNSEALED) gen15 staging request in the gen14 format (arda.campaign_d.staging_request.v1).
As byron, read-only inputs:  ~/arda-gen13-prep/out/g14-request.json (the request gen14 activated with),
/etc/arda/gen14-admission/reviewed-request.json (sha only), build-art/SHA256SUMS.gen15.
Writes gen15/admission/gen15-request.DRAFT.json. Signs nothing, stages nothing, spends nothing.
Every value that only the activation boot / root staging can produce is the literal string "PENDING_*"."""
import hashlib, json, os, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; REPO = HERE.parent.parent
G14 = Path(os.path.expanduser('~/arda-gen13-prep/out/g14-request.json'))
INSTALLED = Path('/etc/arda/gen14-admission/reviewed-request.json')
RESTORE = Path('/run/arda/ring0-restore.json')     # world-readable ring0 restore receipt of THIS boot
REL = '/usr/lib/arda/releases/gen15-foedus-r1'          # proposed; created by root at G4-equivalent staging
sha = lambda b: hashlib.sha256(b).hexdigest()
sys.path.insert(0, str(HERE))
from gen15_common import G12_DEPLOYMENT_SHA256, R13_POLICY_SHA256, R13_POLICY_SHA256_PREVIOUS
canonical = lambda o: json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
sums = dict(reversed(l.split()) for l in (REPO / 'build-art/SHA256SUMS.gen15').read_text().split('\n') if l.strip())
src = lambda rel: sha((REPO / rel).read_bytes())
req = json.loads(G14.read_bytes())
assert req['generation'] == 14 and req['activation_plan']['scope_id'] == 3303
# The live prior is what ring0 restored on THIS boot (gen12 deployment 8af1964a on 09a9bf12), not the gen14
# activation of the 7 Dec boot (scope 3303), which did not survive the 10 Dec reboot.
live = json.loads(RESTORE.read_bytes()) if os.access(RESTORE, os.R_OK) else None
live_prior = (dict(generation=live['generation'], boot_id=live['boot_id'], scope_id=live['current_cgroup_kernel_id'],
                   deployment_sha256=live['deployment_sha256'], manifest_id=live['manifest_id'],
                   source_scope_id=live['source_cgroup_kernel_id'], note='derived read-only; re-derive on the activation boot')
              if live else 'PENDING_RING0_RESTORE_RECEIPT')
assert live is None or live['generation'] == 12, 'live ring0 prior is not gen12; re-plan'
# D1(a): ring0 must have restored the RE-SIGNED gen12 deployment (R1 + reboot R3), else the preflight BASELINE_FIELDS r13_policy check fails.
assert live is None or live['deployment_sha256'] == G12_DEPLOYMENT_SHA256, 'ring0 restored deployment %s, expected the re-signed %s (R1/R3 not done?)' % (live['deployment_sha256'][:8], G12_DEPLOYMENT_SHA256[:8])
g14_manifest = {k: req['manifest'][k] for k in ('manifest_id', 'generation', 'node_id', 'cgroup_kernel_id', 'policy_generation')}
gen15_artifacts = {
    f'{REL}/arda_os/backend/services/bpf/arda_physical_lsm.foedus-gen15.o': sums['arda_physical_lsm.foedus-gen15.o'],
    f'{REL}/arda_os/backend/services/bpf/arda_physical_lsm.foedus-gen15.c': src('bpf/arda_physical_lsm.foedus-gen15.c'),
    f'{REL}/arda_os/backend/services/bpf/foedus_gen15_loader': sums['foedus_gen15_loader'],
    f'{REL}/arda_os/backend/services/bpf/foedus_gen15_loader.c': src('loader/foedus_gen15_loader.c'),
    f'{REL}/arda_os/backend/services/arda_bpf_authority.py': src('gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py'),
}
d = dict(req['deployment'])
assert d['r13_policy_sha256'] == R13_POLICY_SHA256_PREVIOUS, 'gen14 request r13 policy changed; re-plan'
d['r13_policy_sha256'] = R13_POLICY_SHA256     # D1(a) PCR 11 re-baseline: must equal the signed boot deployment's
d['artifacts'] = dict(d['artifacts'], **gen15_artifacts)
d.update(generation=15, bpf_object_path=f'{REL}/arda_os/backend/services/bpf/arda_physical_lsm.foedus-gen15.o',
         loader_path=f'{REL}/arda_os/backend/services/bpf/foedus_gen15_loader',
         deployment_id='PENDING_NEW_DEPLOYMENT_ID', issued_at='PENDING_SIGNING', expires_at='PENDING_SIGNING',
         manifest_id='PENDING_G4_GEN15_MANIFEST', manifest_digest='PENDING_G4_GEN15_MANIFEST', production_admission_authorized=False)
out = dict(req)
out.update(
    schema=req['schema'], status='DRAFT_UNSEALED_NOT_FOR_WITNESSES', interlock='KEEP_CLOSED', production_authorized=False,
    generation=15, candidate_object_sha256=sums['arda_physical_lsm.foedus-gen15.o'],
    release_directory=REL, work_directory='/var/lib/arda/campaign-d/gen15-foedus-r1',
    deployment=d, boot_id='PENDING_ACTIVATION_BOOT_ID',
    manifest='PENDING_G4_GEN15_MANIFEST (root: released builder, --generation 15, ring0 cgroup inode of the activation boot)',
    manifest_id='PENDING_G4_GEN15_MANIFEST', manifest_digest='PENDING_G4_GEN15_MANIFEST',
    measured_entry_count='PENDING_G4 (gen14 had %d; gen15 adds no exec path to the ring0 scope)' % req['measured_entry_count'],
    activation_plan=dict(action='activate', generation=15, prior_generation=12, node_id='debian',
                         manifest_digest='PENDING_G4_GEN15_MANIFEST', manifest_id='PENDING_G4_GEN15_MANIFEST',
                         scope_id='PENDING_LIVE_RING0_SCOPE (%s on boot %s; re-derive: gen15_admission.py derive)' % (
                             live['current_cgroup_kernel_id'] if live else '?', live['boot_id'][:8] if live else '?'), scope_path=req['activation_plan']['scope_path']),
    predecessor_checkpoint=dict(generation=14, manifest_id=req['manifest_id'], manifest_digest=req['manifest_digest'],
                                release_directory=req['release_directory'], work_directory=req['work_directory']),
    predecessor_request_sha256=sha(INSTALLED.read_bytes()) if os.access(INSTALLED, os.R_OK) else 'PENDING_INSTALLED_GEN14_REQUEST_SHA256',
    added_measured_paths=[], redirected_measured_paths=[],
    staged_artifact_count=len(d['artifacts']),
    live_prior=live_prior,
    blockers=['BYRON_EXPLICIT_GO_REQUIRED', 'ACTIVE_GENERATION_MAP_STALE_ROWS_CLEANUP_REQUIRED (postboot leak, map full since 13 Dec 20:38 SAST)',
              'GEN15_RELEASE_DIRECTORY_INSTALL_AND_JOURNALED_STAGE_PENDING', 'GEN15_CUTOVER_RECEIPT_PENDING',
              'GEN15_MANIFEST_G4_PENDING', 'GEN15_WITNESS_CODE_DEPLOY_PENDING (witness-gen15 on GitHub/HF, cf-gen15.patch on CF)',
              'WITNESS_ENROLLMENT_EPOCH2_RENEWAL_REQUIRED (epoch 1 expires 2026-12-16T14:52+02:00; CF renewal spends leaf 7)',
              'OPERATOR_AND_WITNESS_REQUEST_REVIEW_PENDING',
              'CF_HSS_LEAF_8_AND_ONE_REKOR_ENTRY_SPEND_REQUIRED (admission vote)', 'LIVE_GEN15_EVIDENCE_AND_PERMIT_REQUIRED'],
    gen15=dict(
        program='FOEDUS P3.1E3 exec-enforce (Sophia article covenant), production candidate',
        source_branch='feature/foedus-gen15', object_sha256=sums['arda_physical_lsm.foedus-gen15.o'],
        loader_sha256=sums['foedus_gen15_loader'], skeleton_sha256=sums['foedus_gen15.skel.h'],
        bpf_source_sha256=src('bpf/arda_physical_lsm.foedus-gen15.c'), loader_source_sha256=src('loader/foedus_gen15_loader.c'),
        base_gen14_object_sha256=req['candidate_object_sha256'], base_gen14_source_sha256='61613c07a7ab2e1d5b5567c871e6dcca4337cca5b7a3985d2f75b1321a9450f9',
        qualified_p31e3_object_sha256='c7e527e7d730d55781dc5689a89cf2d9e1c74a1cc4b0e46c6dac0503e77925e0',
        topology=['lsm/bprm_check_security:arda_sovereign_ignition', 'lsm/file_open:foedus_file_open_audit (audit only)'],
        selector='foedus_enrolment_map[u64 cgroup_id] = {u32 abi_version=1, u32 flags=1}; absent => gen14 decision',
        pins_reused=['harmony_map', 'state_map', 'deny_count', 'verity_identity_map', 'active_generation_map', 'measured_exec_map',
                     'policy_state_map', 'lockdown_map', 'last_deny_event_map'],
        pins_new=['concordia_dig_work', 'foedus_projection_map', 'foedus_enrolment_map', 'foedus_task_identity_map', 'foedus_deny_stats'],
        authority_overlay_sha256=src('gen15/release-overlay/arda_os/backend/services/arda_bpf_authority.py'),
        cf_hss_leaves=dict(renewal=7, admission_vote=8, qualification_run='PASS 03113d3 (no spend)'), gen14_reference=dict(manifest=g14_manifest, txid='f3e1d97498f646eb8325593efdbae56e')))
raw = canonical(out) + b'\n'
(HERE / 'gen15-request.DRAFT.json').write_bytes(raw)
print(json.dumps(dict(draft=str(HERE / 'gen15-request.DRAFT.json'), draft_sha256=sha(raw), object=out['gen15']['object_sha256'],
                      loader=out['gen15']['loader_sha256'], artifacts=out['staged_artifact_count'],
                      predecessor_request_sha256=out['predecessor_request_sha256']), indent=1))
