From Coq Require Import List Bool NArith PeanoNat Lia.
Require Import Reach Propagate Binding Continuity Identity Fundamentum Admit.
Import ListNotations.
Open Scope nat_scope.

(* D4: Authenticated ARDA Gen18 Evidence bound directly to Crystal Compute HeadAuth.
   Covers all 5 evidence dimensions:
     - Wave 1: NT-03 loss-counted audit ringbuf + exact-once dedup
     - Wave 2: 56-byte struct arda_quorum_state_v1 (ABI, quorum, domains, freshness, boot_id, gen)
     - Wave 3: SERAPH non-expansion + Linux 6.12 IPE floor
     - Wave 4: RFC 9711 RATS/EAT signature & claims binding + C2SP Merkle tlog binding
     - CUSTODIA CREDENTIALIUM: 0700 root, 0600 file, no personal cache, 2-of-2 witness quorum
*)

Record Gen18Evidence := MkGen18Evidence {
  (* Wave 1: NT-03 audit ringbuf *)
  ge_nt03_loss_count : nat;
  ge_nt03_dedup_ok : bool;

  (* Wave 2: 56-byte arda_quorum_state_v1 *)
  ge_abi_version : nat;
  ge_quorum_ok : bool;
  ge_decision_allow : bool;
  ge_distinct_domains : nat;
  ge_vote_age_s : nat;
  ge_max_vote_age_s : nat;
  ge_now_ns : N;
  ge_expires_ns : N;
  ge_boot_id : N;
  ge_active_gen : nat;

  (* Wave 3: SERAPH non-expansion & IPE floor *)
  ge_seraph_non_expansion : bool;
  ge_ipe_floor_ok : bool;

  (* Wave 4: RATS/EAT & C2SP Merkle binding *)
  ge_eat_sig_valid : bool;
  ge_eat_claims_bound : bool;
  ge_c2sp_merkle_bound : bool;

  (* CUSTODIA CREDENTIALIUM *)
  ge_custodia_root_0700 : bool;
  ge_custodia_file_0600 : bool;
  ge_custodia_no_personal_cache : bool;
  ge_custodia_quorum_2of2 : bool
}.

Definition wave1_valid (e : Gen18Evidence) : bool :=
  Nat.eqb (ge_nt03_loss_count e) 0 &&
  ge_nt03_dedup_ok e.

Definition wave2_valid (e : Gen18Evidence) (host_boot : N) (host_gen : nat) : bool :=
  Nat.eqb (ge_abi_version e) 1 &&
  ge_quorum_ok e &&
  ge_decision_allow e &&
  Nat.leb 2 (ge_distinct_domains e) &&
  Nat.leb (ge_vote_age_s e) (ge_max_vote_age_s e) &&
  N.ltb (ge_now_ns e) (ge_expires_ns e) &&
  N.eqb (ge_boot_id e) host_boot &&
  Nat.eqb (ge_active_gen e) host_gen &&
  Nat.ltb 0 (ge_active_gen e).

Definition wave3_valid (e : Gen18Evidence) : bool :=
  ge_seraph_non_expansion e &&
  ge_ipe_floor_ok e.

Definition wave4_valid (e : Gen18Evidence) : bool :=
  ge_eat_sig_valid e &&
  ge_eat_claims_bound e &&
  ge_c2sp_merkle_bound e.

Definition custodia_valid (e : Gen18Evidence) : bool :=
  ge_custodia_root_0700 e &&
  ge_custodia_file_0600 e &&
  ge_custodia_no_personal_cache e &&
  ge_custodia_quorum_2of2 e.

Definition gen18_evidence_valid (e : Gen18Evidence) (host_boot : N) (host_gen : nat) : bool :=
  wave1_valid e &&
  wave2_valid e host_boot host_gen &&
  wave3_valid e &&
  wave4_valid e &&
  custodia_valid e.

Record gen18_ticket := Gen18Ticket {
  gt_boot_id : N;
  gt_generation : nat;
  gt_stage : stage
}.

Definition gen18_permit (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) : bool :=
  gen18_evidence_valid e host_boot host_gen &&
  N.eqb (gt_boot_id t) host_boot &&
  Nat.eqb (gt_generation t) host_gen &&
  Admit.permit z (gt_stage t).

Local Ltac crush_false :=
  repeat (rewrite andb_false_l || rewrite andb_false_r); reflexivity.

Theorem nt03_loss_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  (ge_nt03_loss_count e <> 0 \/ ge_nt03_dedup_ok e = false) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros H. unfold gen18_permit, gen18_evidence_valid, wave1_valid.
  destruct H as [Hloss | Hdedup].
  - destruct (Nat.eqb_spec (ge_nt03_loss_count e) 0); [contradiction | crush_false].
  - rewrite Hdedup. crush_false.
Qed.

Theorem custodia_violation_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  (ge_custodia_root_0700 e = false \/
   ge_custodia_file_0600 e = false \/
   ge_custodia_no_personal_cache e = false \/
   ge_custodia_quorum_2of2 e = false) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros H. unfold gen18_permit, gen18_evidence_valid, custodia_valid.
  destruct H as [H | [H | [H | H]]]; rewrite H; crush_false.
Qed.

Theorem seraph_expansion_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  (ge_seraph_non_expansion e = false \/ ge_ipe_floor_ok e = false) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros H. unfold gen18_permit, gen18_evidence_valid, wave3_valid.
  destruct H as [H | H]; rewrite H; crush_false.
Qed.

Theorem unauthenticated_eat_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  (ge_eat_sig_valid e = false \/
   ge_eat_claims_bound e = false \/
   ge_c2sp_merkle_bound e = false) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros H. unfold gen18_permit, gen18_evidence_valid, wave4_valid.
  destruct H as [H | [H | H]]; rewrite H; crush_false.
Qed.

Theorem degraded_or_stale_head_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  (ge_abi_version e <> 1 \/
   ge_quorum_ok e = false \/
   ge_decision_allow e = false \/
   ge_distinct_domains e < 2 \/
   ge_max_vote_age_s e < ge_vote_age_s e \/
   N.le (ge_expires_ns e) (ge_now_ns e) \/
   ge_boot_id e <> host_boot \/
   ge_active_gen e <> host_gen) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros H. unfold gen18_permit, gen18_evidence_valid, wave2_valid.
  destruct H as [H|[H|[H|[H|[H|[H|[H|H]]]]]]].
  - destruct (Nat.eqb_spec (ge_abi_version e) 1); [contradiction | crush_false].
  - rewrite H; crush_false.
  - rewrite H; crush_false.
  - destruct (Nat.leb_spec 2 (ge_distinct_domains e)); [lia | crush_false].
  - destruct (Nat.leb_spec (ge_vote_age_s e) (ge_max_vote_age_s e)); [lia | crush_false].
  - destruct (N.ltb_spec (ge_now_ns e) (ge_expires_ns e)); [lia | crush_false].
  - destruct (N.eqb_spec (ge_boot_id e) host_boot); [contradiction | crush_false].
  - destruct (Nat.eqb_spec (ge_active_gen e) host_gen); [contradiction | crush_false].
Qed.

Theorem cross_reboot_snapshot_refused
  (e : Gen18Evidence) (boot_old boot_new : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  gt_boot_id t = boot_old ->
  boot_old <> boot_new ->
  gen18_permit e boot_new host_gen t z = false.
Proof.
  intros Ht Hneq. unfold gen18_permit.
  rewrite Ht.
  destruct (N.eqb_spec boot_old boot_new); [contradiction | crush_false].
Qed.

Theorem cross_reboot_withdrawal_refused
  (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) :
  Admit.scoped z = true ->
  (gt_stage t = Withdraw \/ gt_stage t = Restore \/ gt_stage t = Stale \/ gt_stage t = Missing) ->
  gen18_permit e host_boot host_gen t z = false.
Proof.
  intros Hsc Hst. unfold gen18_permit.
  destruct Hst as [H|[H|[H|H]]]; rewrite H.
  - destruct (Admit.withdrawal z Hsc) as [Hw _]. rewrite Hw; crush_false.
  - destruct (Admit.withdrawal z Hsc) as [_ [Hr _]]. rewrite Hr; crush_false.
  - destruct (Admit.withdrawal z Hsc) as [_ [_ [Hs _]]]. rewrite Hs; crush_false.
  - rewrite (Admit.missing z); crush_false.
Qed.

Theorem gen18_authenticated_admit_implies_safe_byte
  (n : nat) (e : Gen18Evidence) (host_boot : N) (host_gen : nat)
  (t : gen18_ticket) (z : sample) (i : nat) :
  test n z = true ->
  gen18_permit e host_boot host_gen t z = true ->
  In i (Admit.selected n z) ->
  Admit.safe_byte n (Admit.Req z i (gt_stage t)).
Proof.
  intros Htest Hperm Hsel.
  unfold gen18_permit in Hperm.
  repeat rewrite andb_true_iff in Hperm.
  destruct Hperm as [[[_ _] _] HAp].
  apply (Admit.admitted n z Htest (gt_stage t) i).
  unfold Admit.allowed. rewrite HAp. exact Hsel.
Qed.

Print Assumptions nt03_loss_refused.
Print Assumptions custodia_violation_refused.
Print Assumptions seraph_expansion_refused.
Print Assumptions unauthenticated_eat_refused.
Print Assumptions degraded_or_stale_head_refused.
Print Assumptions cross_reboot_snapshot_refused.
Print Assumptions cross_reboot_withdrawal_refused.
Print Assumptions gen18_authenticated_admit_implies_safe_byte.
