# ARDA gen16 independent clean-room cryptographic verification

- Generated: 2026-12-20T04:28:08Z (UTC)
- Boot: c936fe08-7699-44ab-958e-26989d7c0979
- Environment: Python 3.13.5, cryptography 43.0.0, OpenSSL 3.5.7 9 Jun 2026 (Library: OpenSSL 3.5.7 9 Jun 2026), tpm2_checkquote tool="tpm2_checkquote" version="5.7" tctis="libtss2-tctildr" tcti-default=tcti-device
- Spend: 0 Cloudflare leaves, 0 Rekor entries, 0 workflow dispatches; no network access.
- Overall: PASS

| Section | Result | Detail |
|---|---|---|
| signed_verdict | PASS | 17/17 checks passed |
| attestation | PASS | 28/28 checks passed |
| boot_transparency_rekor_v2 | PASS | 28/28 checks passed |
| sigstore_tuf_chain | PASS | 13/13 checks passed |
| primitives | PASS | 11/11 checks passed |
| negative_and_fuzz | PASS | 27/27 named negatives rejected; fuzz 40 rounds, 0 accepted |

## signed_verdict

- PASS pinned_key_file_sha256_matches_pin
- PASS signature_algorithm_ed25519
- PASS key_id_matches_pin
- PASS embedded_public_key_equals_pinned_key
- PASS ed25519_signature_valid_against_pinned_key
- PASS request_digest_version_2
- PASS request_digest_v2_recomputed_matches
- PASS unsigned_gate_copy_consistent_with_signed_verdict
- PASS chain_hash_matches_local_evidence
- PASS signed_verdict_ok_and_production_ready
- PASS signed_quote_attest_sha256_matches_bundle
- PASS signed_quote_signature_sha256_matches_bundle
- PASS signed_quote_pcr_blob_sha256_matches_bundle
- PASS signed_chain_hash_matches_bundle
- PASS signed_boot_id_matches_bundle
- PASS signed_nonce_matches_bundle
- PASS signed_ek_cert_sha256_matches_bundle

## attestation

- PASS embedded_quote_blob_sha256_matches_file_hashes
- PASS embedded_signature_blob_sha256_matches_file_hashes
- PASS embedded_pcr_blob_sha256_matches_file_hashes
- PASS nonce_consistent_across_bundle_nonce_file_metadata
- PASS attest_magic_and_quote_type
- PASS attest_extradata_equals_nonce
- PASS attest_pcr_selection_sha256_expected_set
- PASS ak_name_matches_bundle
- PASS ak_public_sha256_matches_identity
- PASS ak_is_restricted_signing_key
- PASS pcr_blob_selection_matches_attest
- PASS pcr_blob_digest_count_matches_selection
- PASS pcr_digest_recomputed_from_pcr_blob_matches_attest
- PASS pcr_digest_recomputed_from_pcr_values_matches_attest
- PASS pcr_blob_values_equal_pcr_values_json
- PASS 02_pcr_values_json_contains_quoted_pcrs
- PASS quote_signature_openssl_rsassa_sha256
- PASS quote_signature_cryptography_rsassa_sha256
- PASS tpm2_checkquote_with_nonce
- PASS tpm2_checkquote_rejects_wrong_nonce
- PASS pluton_root_pinned_sha256
- PASS ek_cert_sha256_matches_bundle
- PASS ek_chain_independent_signature_walk_to_pinned_root
- PASS ek_chain_all_certs_within_validity
- PASS ek_chain_intermediates_are_cas
- PASS ek_cert_spki_matches_bundle
- PASS ek_chain_openssl_verify_to_pinned_root
- PASS openssl_verify_ek_without_intermediates_fails

## boot_transparency_rekor_v2

- PASS commitment_canonical_sha256_matches_receipt
- PASS commitment_sha256_matches_expected_pin
- PASS commitment_boot_id_matches_receipt
- PASS artifact_public_commitment_bytes_equal_reconstruction
- PASS bundle_media_type_v0_3
- PASS bundle_message_digest_is_public_commitment_sha256
- PASS trusted_root_pinned_sha256
- PASS fulcio_leaf_issued_by_trusted_intermediate
- PASS fulcio_intermediate_issued_by_trusted_root
- PASS fulcio_chain_openssl_verify
- PASS fulcio_leaf_san_is_expected_workflow_identity
- PASS fulcio_leaf_issuer_is_github_actions
- PASS fulcio_leaf_short_lived_10min
- PASS fulcio_leaf_signature_over_public_commitment
- PASS exactly_one_tlog_entry
- PASS tlog_kind_hashedrekord_0_0_2
- PASS hashedrekord_data_digest_equals_public_commitment_sha256
- PASS hashedrekord_signature_equals_bundle_signature
- PASS hashedrekord_certificate_equals_bundle_certificate
- PASS hashedrekord_signature_verifies
- PASS tlog_logid_in_trusted_root
- PASS checkpoint_origin_matches_log
- PASS checkpoint_tree_size_and_root_match_inclusion_proof
- PASS tlog_entry_log_index_matches_proof_and_receipt
- PASS rfc6962_merkle_inclusion_proof_verifies
- PASS checkpoint_log_signature_ed25519_verifies
- PASS embedded_sct_verifies_against_trusted_ct_log
- PASS rfc3161_timestamp_verifies

## sigstore_tuf_chain

- PASS tuf_root15_self_signed_threshold
- PASS tuf_root16_signed_by_root15_threshold
- PASS tuf_root16_self_signed_threshold
- PASS tuf_root_versions_consecutive
- PASS tuf_timestamp_signature
- PASS tuf_snapshot_signature
- PASS tuf_targets_signature_threshold
- PASS tuf_timestamp_references_snapshot_version
- PASS tuf_snapshot_references_targets_version
- PASS tuf_targets_trusted_root_sha256_matches
- PASS sigstore_trusted_root_pinned_sha256
- PASS tuf_root16_not_expired
- PASS tuf_targets_not_expired

## primitives

- PASS ed25519_test1_valid
- PASS ed25519_test1_tampered_rejected
- PASS ed25519_test2_valid
- PASS ed25519_test2_tampered_rejected
- PASS ed25519_test3_valid
- PASS ed25519_test3_tampered_rejected
- PASS slh_dsa_sha2_192s_keygen
- PASS slh_dsa_sha2_192s_sign
- PASS slh_dsa_sha2_192s_verify
- PASS slh_dsa_sha2_192s_tampered_signature_rejected
- PASS slh_dsa_sha2_192s_tampered_message_rejected

### EK chain

- 9399b51e3fc78f071e1d1510297dbd0ad33288f6c8a409c796901e77b034c254  CN=PlutonId 04210BE837ACADE766EB3FEACF82620B00,OU=6.4.1.383,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US
- fd919258424f782c02e2e990a9ed4d4f1fb300210da6f6e926bbd4471719551e  CN=02210BE837ACADE766EB3FEACF82620B00,OU=DEVICE EKICA DFID0001,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US
- fb05677845426c8a2bc6350433693d3f60fdf23ee974b1c15fa267c36e9b00fc  CN=Pluton Factory DEVICE EK ICA DFID0001,O=Advanced Micro Devices Inc.,L=Santa Clara,ST=California,C=US
- ef3a5645e85c87823443194f5205ac590ea9d6b9b9ce06587491f95635f0ee59  CN=Microsoft Pluton Policy CA A,O=Microsoft Corporation,C=US
- 32ab5fe7cb4396659fcb621ca14c6fb8fc2420f64050637d77e45a86c5d3916e  CN=Microsoft Pluton Root CA 2021,O=Microsoft Corporation,C=US

### Rekor v2 details

- commitment SHA-256: 3643f6b0fcab7fbc8d36ce8ff711b8762b70db354d070f6728a23e8f55951a66
- signed object: public-commitment.json wrapper {certificate_sha256, schema} (SHA-256 00c7735059ff992ea47fda467d96abc564cb13a42cae4f7bec4c7e72043773fa)
- log: https://log2025-1.rekor.sigstore.dev index 319617239 tree size 319617587 proof hashes 20
- checkpoint root: kHrf+r5p3ZHZA7u042Rb7OuVcBETjcL4dBruSjMiudQ=
- Fulcio identity: https://github.com/Byron2306/arda-pq-witnesses/.github/workflows/arda-rekor-commitment.yml@refs/heads/main
- witness cosignatures present but not verified (no witness keys pinned): witness.navigli.sunlight.geomys.org, witness.stagemole.eu, krabbel.ct.ipng.ch, staging.witness.transparency.goog/ring-any-bells

## Negative / fuzz suite (every case must be rejected)

| Case | Target | Rejected | Failing checks |
|---|---|---|---|
| verdict_flipped_signature_byte | signed_verdict | YES | ed25519_signature_valid_against_pinned_key |
| verdict_production_ready_flipped_after_signing | signed_verdict | YES | ed25519_signature_valid_against_pinned_key, request_digest_v2_recomputed_matches, signed_verdict_ok_and_production_ready, unsigned_gate_copy_consistent_with_signed_verdict |
| verdict_evidence_summary_tampered | signed_verdict | YES | chain_hash_matches_local_evidence, ed25519_signature_valid_against_pinned_key, request_digest_v2_recomputed_matches |
| verdict_request_digest_tampered | signed_verdict | YES | ed25519_signature_valid_against_pinned_key, request_digest_v2_recomputed_matches |
| verdict_wrong_pinned_public_key | signed_verdict | YES | ed25519_signature_valid_against_pinned_key, embedded_public_key_equals_pinned_key, pinned_key_file_sha256_matches_pin |
| verdict_embedded_key_substituted | signed_verdict | YES | embedded_public_key_equals_pinned_key |
| quote_flipped_signature_byte | attestation | YES | embedded_signature_blob_sha256_matches_file_hashes, quote_signature_cryptography_rsassa_sha256, quote_signature_openssl_rsassa_sha256, tpm2_checkquote_with_nonce |
| quote_flipped_attest_byte | attestation | YES | embedded_quote_blob_sha256_matches_file_hashes, quote_signature_cryptography_rsassa_sha256, quote_signature_openssl_rsassa_sha256, tpm2_checkquote_with_nonce |
| quote_wrong_nonce | attestation | YES | attest_extradata_equals_nonce, tpm2_checkquote_with_nonce |
| quote_wrong_pcr_digest_in_pcr_blob | attestation | YES | embedded_pcr_blob_sha256_matches_file_hashes, pcr_blob_values_equal_pcr_values_json, pcr_digest_recomputed_from_pcr_blob_matches_attest, tpm2_checkquote_with_nonce |
| quote_wrong_pcr_value_in_json | attestation | YES | 02_pcr_values_json_contains_quoted_pcrs, pcr_blob_values_equal_pcr_values_json, pcr_digest_recomputed_from_pcr_values_matches_attest |
| ek_cert_tampered_signature_byte | attestation | YES | ek_cert_sha256_matches_bundle, ek_chain_independent_signature_walk_to_pinned_root, ek_chain_openssl_verify_to_pinned_root |
| ek_intermediate_tampered | attestation | YES | ek_chain_independent_signature_walk_to_pinned_root, ek_chain_openssl_verify_to_pinned_root |
| ak_public_tampered | attestation | YES | ak_name_matches_bundle, ak_public_sha256_matches_identity, quote_signature_cryptography_rsassa_sha256, quote_signature_openssl_rsassa_sha256, tpm2_checkquote_with_nonce |
| ek_chain_wrong_trust_anchor | attestation | YES | ek_chain_independent_signature_walk_to_pinned_root, ek_chain_openssl_verify_to_pinned_root, pluton_root_pinned_sha256 |
| rekor_tampered_merkle_proof_hash | boot_transparency | YES | rfc6962_merkle_inclusion_proof_verifies |
| rekor_tampered_checkpoint_root | boot_transparency | YES | checkpoint_log_signature_ed25519_verifies, rfc6962_merkle_inclusion_proof_verifies |
| rekor_tampered_checkpoint_signature | boot_transparency | YES | checkpoint_log_signature_ed25519_verifies |
| rekor_wrong_commitment_digest | boot_transparency | YES | bundle_message_digest_is_public_commitment_sha256, commitment_canonical_sha256_matches_receipt, commitment_sha256_matches_expected_pin, fulcio_leaf_signature_over_public_commitment, hashedrekord_data_digest_equals_public_commitment_sha256, hashedrekord_signature_verifies |
| rekor_commitment_changed_and_digest_recomputed | boot_transparency | YES | bundle_message_digest_is_public_commitment_sha256, commitment_sha256_matches_expected_pin, fulcio_leaf_signature_over_public_commitment, hashedrekord_data_digest_equals_public_commitment_sha256, hashedrekord_signature_verifies |
| rekor_flipped_fulcio_signature_byte | boot_transparency | YES | fulcio_leaf_signature_over_public_commitment, hashedrekord_signature_equals_bundle_signature, rfc3161_timestamp_verifies |
| rekor_tampered_fulcio_leaf_cert | boot_transparency | YES | fulcio_chain_openssl_verify, fulcio_leaf_issued_by_trusted_intermediate, hashedrekord_certificate_equals_bundle_certificate |
| rekor_hashedrekord_body_digest_changed | boot_transparency | YES | hashedrekord_data_digest_equals_public_commitment_sha256, rfc6962_merkle_inclusion_proof_verifies |
| rekor_wrong_log_index | boot_transparency | YES | rfc6962_merkle_inclusion_proof_verifies, tlog_entry_log_index_matches_proof_and_receipt |
| rekor_tampered_trusted_root | boot_transparency | YES | exception |
| tuf_tampered_trusted_root | sigstore_tuf | YES | sigstore_trusted_root_pinned_sha256, tuf_targets_trusted_root_sha256_matches |
| tuf_tampered_targets_metadata | sigstore_tuf | YES | tuf_targets_signature_threshold, tuf_targets_trusted_root_sha256_matches |

Fuzz: seed 20261220, 40 random bit-flip rounds, 0 accepted (must be 0).
