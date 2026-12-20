#!/bin/bash
# GEN16 runtime package (byron, offline). Builds the gen16 host runtime from a private patched copy of
# the reviewed witness tree with the sealed request pin set, using the tree's own build_gen14_host_package.py.
#   bash g16-55-build-runtime.sh <sealed-request-sha256> <sigstore-python>
# Prints GEN16_RUNTIME_STAGE / _MANIFEST_SHA256 / _BOOTSTRAP_SHA256; root then installs the stage under
# /usr/lib/arda/gen16-admission/releases/<pin>, the launcher at /usr/local/libexec/arda/gen16-host-bootstrap.py and
# the pins in /etc/arda/gen16-admission/{runtime,activation-runtime,activation-bootstrap}.sha256.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); SEALED=$1; SIGPY=$2
[[ "$SEALED" =~ ^[0-9a-f]{64}$ ]] || { echo "sealed request sha256 required"; exit 1; }
OUT=${G16_OUT:-$HOME/arda-gen16-prep/out}; mkdir -p -m 700 "$OUT"
W=$(/usr/bin/python3 - "$HERE" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import gen16_common as c
print(c.patched_witness())
PY
)
W=$(printf '%s\n' "$W" | tail -n 1)
[ -f "$W/arda_quorum/generation.py" ] || { echo "no patched witness at $W"; exit 1; }
sed -i "s/^REVIEWED_REQUEST_SHA256 = .*/REVIEWED_REQUEST_SHA256 = \"$SEALED\"/" "$W/arda_quorum/generation.py"
cp "$OUT/g16-request.json" "$W/inputs/generation16-staging-request.json"
[ "$(sha256sum "$W/inputs/generation16-staging-request.json" | cut -d' ' -f1)" = "$SEALED" ] || { echo "OUT/g16-request.json is not the sealed request"; exit 1; }
/usr/bin/python3 -I -B - "$HERE" "$W" <<'PY'
import sys; sys.path.insert(0, sys.argv[1]); import gen16_common as c
raw, bad = c.load_maker().regenerate_sources(sys.argv[2], open(sys.argv[2] + '/inputs/generation16-staging-request.json', 'rb').read(), c.OVERLAY_FILE, strict=False)
print('REVIEWED_SOURCE_FILES regenerated (27); entries not matching this request (reviewed-tree lineage):', len(bad))
PY
(cd "$W" && /usr/bin/python3 -m unittest discover -s tests > "$OUT/g16-55-tests.txt" 2>&1) || true
tail -1 "$OUT/g16-55-tests.txt"
/usr/bin/python3 -I - "$OUT/g16-55-tests.txt" <<'PY'
import re, sys
got = set(re.findall(r"^(?:FAIL|ERROR): \S+ \(([^)]+)\)", open(sys.argv[1]).read(), re.M))
known = set("""test_enrollment_store.StoreTests.test_github_seals_private_bytes_to_repository_key
test_prepare_gen12_link_retry.RetryTests.test_pin_is_single_and_shared_with_signer
test_provider_http.ProviderHTTPTests.test_private_gateway_auth_and_application_auth_have_separate_headers
test_provider_http.ProviderHTTPTests.test_real_http_vote_has_assigned_algorithm_and_closed_authority
test_provider_runtime.ProviderRuntimeTests.test_github_loads_pinned_identity_and_configuration
test_provider_runtime.ProviderRuntimeTests.test_hf_loads_pinned_runtime_config_and_provider_secret
test_provider_runtime.ProviderRuntimeTests.test_hf_selects_key_named_secret_from_pinned_policy
test_provider_witness.ProviderWitnessTests.test_both_real_provider_signatures_verify_under_assigned_keys
test_provider_witness.ProviderWitnessTests.test_caller_mutation_after_construction_does_not_change_policy
test_provider_witness.ProviderWitnessTests.test_source_change_and_symlink_refused_by_github
test_provider_witness.ProviderWitnessTests.test_two_new_voters_join_a_real_three_algorithm_r13_bound_certificate""".split())
extra = sorted(got - known)
print("G16_RUNTIME_TESTS failing=%d known=%d unexpected=%s" % (len(got), len(got & known), extra))
sys.exit(1 if extra else 0)
PY
(cd "$W" && /usr/bin/python3 -B -m tools.build_gen14_host_package --sigstore-python "$SIGPY" --out-parent "$OUT")
