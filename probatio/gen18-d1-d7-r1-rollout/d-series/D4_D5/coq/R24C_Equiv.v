From Coq Require Import List Bool NArith PeanoNat Lia.
Import ListNotations.
Open Scope nat_scope.

(* D5: Formal Protocol Integrity Equivalence between R24B/R23J9 2-RTT and R24C 1-RTT Unified.
   Models:
     - 2-RTT: begin -> server challenge -> signed lease(challenge, boot_id, stage, epoch, payload)
     - 1-RTT: handshake session_salt -> signed lease_1rtt(session_salt, counter, nonce, boot_id, stage, epoch, payload)
       with single atomic SQLite WAL (PRAGMA synchronous=FULL) commit of both replay-ledger & FOEDUS archive.
*)

Inductive proto_stage :=
  | PSeed
  | PWithdraw
  | PRestore
  | PStale
  | PMissing
  | PReissue.

Definition stage_admissible (s : proto_stage) : bool :=
  match s with
  | PSeed | PReissue => true
  | PWithdraw | PRestore | PStale | PMissing => false
  end.

(* --- 1-RTT Unified State & Frame --- *)

Record frame_1rtt := MkFrame1RTT {
  f1_session_salt : N;
  f1_counter : nat;
  f1_nonce : N;
  f1_boot_id : N;
  f1_stage : proto_stage;
  f1_epoch : nat;
  f1_payload : N;
  f1_sig_valid : bool
}.

Record archive_entry := MkArchiveEntry {
  ae_seq : nat;
  ae_nonce : N;
  ae_payload : N
}.

Record state_1rtt := MkState1RTT {
  s1_session_salt : N;
  s1_boot_id : N;
  s1_last_counter : nat;
  s1_seen_nonces : list N;
  s1_withdrawn_epoch : option nat;
  s1_archive : list archive_entry
}.

Fixpoint mem_N (x : N) (l : list N) : bool :=
  match l with
  | [] => false
  | y :: tl => N.eqb x y || mem_N x tl
  end.

Lemma mem_N_head : forall x l, mem_N x (x :: l) = true.
Proof.
  intros x l. simpl. rewrite N.eqb_refl. reflexivity.
Qed.

Lemma mem_N_cons : forall x y l, mem_N x l = true -> mem_N x (y :: l) = true.
Proof.
  intros x y l H. simpl. rewrite H, orb_true_r. reflexivity.
Qed.

Definition epoch_not_withdrawn (w : option nat) (ep : nat) : bool :=
  match w with
  | None => true
  | Some ew => Nat.ltb ew ep
  end.

Definition accept_1rtt (st : state_1rtt) (f : frame_1rtt) : bool :=
  f1_sig_valid f &&
  N.eqb (f1_session_salt f) (s1_session_salt st) &&
  N.eqb (f1_boot_id f) (s1_boot_id st) &&
  Nat.ltb (s1_last_counter st) (f1_counter f) &&
  negb (mem_N (f1_nonce f) (s1_seen_nonces st)) &&
  stage_admissible (f1_stage f) &&
  epoch_not_withdrawn (s1_withdrawn_epoch st) (f1_epoch f).

(* Single atomic WAL synchronous=FULL commit: replay ledger (counter + seen_nonces)
   and FOEDUS unified_archive update together in one transaction. *)
Definition commit_1rtt (st : state_1rtt) (f : frame_1rtt) : state_1rtt :=
  MkState1RTT
    (s1_session_salt st)
    (s1_boot_id st)
    (f1_counter f)
    (f1_nonce f :: s1_seen_nonces st)
    (s1_withdrawn_epoch st)
    (MkArchiveEntry (S (length (s1_archive st))) (f1_nonce f) (f1_payload f) :: s1_archive st).

(* --- 2-RTT Reference State & Frame --- *)

Record frame_2rtt := MkFrame2RTT {
  f2_challenge : N;
  f2_boot_id : N;
  f2_stage : proto_stage;
  f2_epoch : nat;
  f2_payload : N;
  f2_sig_valid : bool
}.

Record state_2rtt := MkState2RTT {
  s2_pending_challenge : option N;
  s2_boot_id : N;
  s2_consumed_challenges : list N;
  s2_withdrawn_epoch : option nat;
  s2_archive : list archive_entry
}.

Definition accept_2rtt (st : state_2rtt) (f : frame_2rtt) : bool :=
  match s2_pending_challenge st with
  | None => false
  | Some ch =>
      f2_sig_valid f &&
      N.eqb (f2_challenge f) ch &&
      N.eqb (f2_boot_id f) (s2_boot_id st) &&
      negb (mem_N (f2_challenge f) (s2_consumed_challenges st)) &&
      stage_admissible (f2_stage f) &&
      epoch_not_withdrawn (s2_withdrawn_epoch st) (f2_epoch f)
  end.

Definition commit_2rtt (st : state_2rtt) (f : frame_2rtt) : state_2rtt :=
  MkState2RTT
    None
    (s2_boot_id st)
    (f2_challenge f :: s2_consumed_challenges st)
    (s2_withdrawn_epoch st)
    (MkArchiveEntry (S (length (s2_archive st))) (f2_challenge f) (f2_payload f) :: s2_archive st).

Local Ltac crush_false :=
  repeat (rewrite andb_false_l || rewrite andb_false_r); reflexivity.

(* Theorem 1: No-replay equivalence between 1-RTT and 2-RTT.
   Any frame accepted once is unconditionally rejected on replay (both by monotonic
   counter AND by nonce ledger in 1-RTT, matching challenge consumption in 2-RTT). *)
Theorem r24c_no_replay_equivalence :
  (forall st1 f1,
      accept_1rtt st1 f1 = true ->
      accept_1rtt (commit_1rtt st1 f1) f1 = false) /\
  (forall st2 f2,
      accept_2rtt st2 f2 = true ->
      accept_2rtt (commit_2rtt st2 f2) f2 = false).
Proof.
  split.
  - intros st1 f1 _. unfold accept_1rtt, commit_1rtt. simpl.
    rewrite N.eqb_refl. simpl. crush_false.
  - intros st2 f2 _. unfold accept_2rtt, commit_2rtt. simpl. reflexivity.
Qed.

(* Even after arbitrarily many further accepted 1-RTT frames, an already-seen nonce
   is never accepted again. *)
Inductive step_1rtt : state_1rtt -> state_1rtt -> Prop :=
  | StepAccept : forall st f,
      accept_1rtt st f = true ->
      step_1rtt st (commit_1rtt st f)
  | StepRollbackOrCrashBeforeCommit : forall st,
      step_1rtt st st
  | StepWithdraw : forall st ew,
      step_1rtt st (MkState1RTT
        (s1_session_salt st) (s1_boot_id st) (s1_last_counter st)
        (s1_seen_nonces st) (Some ew) (s1_archive st)).

Inductive steps_1rtt : state_1rtt -> state_1rtt -> Prop :=
  | StepsRefl : forall st, steps_1rtt st st
  | StepsTrans : forall s1 s2 s3, step_1rtt s1 s2 -> steps_1rtt s2 s3 -> steps_1rtt s1 s3.

Lemma seen_nonce_monotone : forall s1 s2 n,
  steps_1rtt s1 s2 ->
  mem_N n (s1_seen_nonces s1) = true ->
  mem_N n (s1_seen_nonces s2) = true.
Proof.
  intros s1 s2 n Hsteps. induction Hsteps; intros Hmem.
  - exact Hmem.
  - apply IHHsteps. destruct H; simpl; try exact Hmem.
    apply mem_N_cons. exact Hmem.
Qed.

Theorem r24c_no_delayed_replay : forall st0 f st_later,
  accept_1rtt st0 f = true ->
  steps_1rtt (commit_1rtt st0 f) st_later ->
  accept_1rtt st_later f = false.
Proof.
  intros st0 f st_later _ Hsteps.
  assert (Hmem : mem_N (f1_nonce f) (s1_seen_nonces st_later) = true).
  { apply (seen_nonce_monotone (commit_1rtt st0 f) st_later (f1_nonce f) Hsteps).
    simpl. apply mem_N_head. }
  unfold accept_1rtt. rewrite Hmem. simpl. crush_false.
Qed.

(* Theorem 2: Cross-session salt and cross-reboot boot_id replay refused. *)
Theorem r24c_cross_session_and_reboot_refused :
  forall st f,
    (f1_session_salt f <> s1_session_salt st \/ f1_boot_id f <> s1_boot_id st) ->
    accept_1rtt st f = false.
Proof.
  intros st f [Hsalt | Hboot]; unfold accept_1rtt.
  - destruct (N.eqb_spec (f1_session_salt f) (s1_session_salt st)); [contradiction | crush_false].
  - destruct (N.eqb_spec (f1_boot_id f) (s1_boot_id st)); [contradiction | crush_false].
Qed.

(* Theorem 3: Withdrawal monotonicity across both 1-RTT and 2-RTT.
   Once withdrawn at epoch ew, no pre-withdrawal frame (epoch <= ew) or non-admissible
   stage is accepted in either 1-RTT or 2-RTT. *)
Theorem r24c_withdrawal_monotonicity :
  (forall st1 f1 ew,
      s1_withdrawn_epoch st1 = Some ew ->
      (f1_epoch f1 <= ew \/ stage_admissible (f1_stage f1) = false) ->
      accept_1rtt st1 f1 = false) /\
  (forall st2 f2 ew,
      s2_withdrawn_epoch st2 = Some ew ->
      (f2_epoch f2 <= ew \/ stage_admissible (f2_stage f2) = false) ->
      accept_2rtt st2 f2 = false).
Proof.
  split.
  - intros st1 f1 ew Hw [Hep | Hst]; unfold accept_1rtt; rewrite Hw; simpl.
    + destruct (Nat.ltb_spec ew (f1_epoch f1)); [lia | crush_false].
    + rewrite Hst; crush_false.
  - intros st2 f2 ew Hw [Hep | Hst]; unfold accept_2rtt;
      destruct (s2_pending_challenge st2) as [ch|]; try reflexivity; rewrite Hw; simpl.
    + destruct (Nat.ltb_spec ew (f2_epoch f2)); [lia | crush_false].
    + rewrite Hst; crush_false.
Qed.

(* Theorem 4: Atomic single-transaction WAL commit eliminates split-brain.
   Both replay-ledger seen_nonces and FOEDUS unified_archive stay in exact 1-to-1
   cardinality across arbitrary accepts, rollbacks, crashes-before-commit, and withdrawals. *)
Definition no_split_brain (st : state_1rtt) : Prop :=
  length (s1_seen_nonces st) = length (s1_archive st).

Theorem r24c_atomic_commit_no_split_brain :
  forall st0 st_end,
    no_split_brain st0 ->
    steps_1rtt st0 st_end ->
    no_split_brain st_end.
Proof.
  intros st0 st_end Hinv Hsteps.
  induction Hsteps; [exact Hinv |].
  apply IHHsteps.
  destruct H; unfold no_split_brain in *; simpl in *; try exact Hinv.
  f_equal. exact Hinv.
Qed.

Print Assumptions r24c_no_replay_equivalence.
Print Assumptions r24c_no_delayed_replay.
Print Assumptions r24c_cross_session_and_reboot_refused.
Print Assumptions r24c_withdrawal_monotonicity.
Print Assumptions r24c_atomic_commit_no_split_brain.
