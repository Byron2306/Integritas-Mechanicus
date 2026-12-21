From Coq Require Import List Bool NArith ZArith PeanoNat Arith.Wf_nat Lia.
Require Import Reach Crystal Geometry Bound Propagate Binding Continuity World Identity Concrete Fundamentum Admit Transfer NativeRefine.
Import ListNotations.
Open Scope nat_scope.

(* ========================================================================= *)
(* D3: Native Dirty Scheduling Connected to Verified Reachability (Reach.v)  *)
(*                                                                           *)
(* Models graph.c's exact forward dirty-propagation sweep [graph.c:151-161]: *)
(*   for (int i = 0; i < g->n; i++) {                                        *)
(*       Node *q = g->nodes + i;                                             *)
(*       if (!g->select) q->dirty = 1;                                       *)
(*       if (q->dirty) {                                                     *)
(*           total++;                                                        *)
(*           for (int e = q->head; e >= 0; e = g->nodes[e/2].next[e%2])      *)
(*               g->nodes[e/2].dirty = 1;                                    *)
(*       }                                                                   *)
(*   }                                                                       *)
(*   for (int i = 0; i < g->n; i++) if (g->nodes[i].dirty) compute(g, i);    *)
(* ========================================================================= *)

(* Decidable child relation matching graph.c's reverse-edge adjacency list:
   node u (>= 3) has an edge from parent i iff p[0] = i or p[1] = i. *)
Definition child_of_c (cg : c_graph) (u i : nat) : bool :=
  let q := cnodes cg u in
  Nat.leb 3 u &&
  (((0 <=? cp0 q)%Z && Nat.eqb (Z.to_nat (cp0 q)) i) ||
   ((0 <=? cp1 q)%Z && Nat.eqb (Z.to_nat (cp1 q)) i)).

Lemma child_of_c_iff_uses (cg : c_graph) (u i : nat) :
  child_of_c cg u i = true <-> Propagate.uses (abs_node cg u) i.
Proof.
  unfold child_of_c, abs_node, c_opt_parent.
  destruct (Nat.ltb u 3) eqn:Eu3.
  - apply Nat.ltb_lt in Eu3.
    replace (Nat.leb 3 u) with false by (symmetry; apply Nat.leb_gt; lia).
    cbn [andb Propagate.uses]. split; [discriminate | contradiction].
  - apply Nat.ltb_ge in Eu3.
    replace (Nat.leb 3 u) with true by (symmetry; apply Nat.leb_le; lia).
    cbn [andb Propagate.uses].
    rewrite orb_true_iff, !andb_true_iff, !Z.leb_le, !Nat.eqb_eq.
    split.
    + intros [[H0 E0] | [H1 E1]].
      * left. replace (cp0 (cnodes cg u) <? 0)%Z with false by (symmetry; apply Z.ltb_ge; lia).
        congruence.
      * right. replace (cp1 (cnodes cg u) <? 0)%Z with false by (symmetry; apply Z.ltb_ge; lia).
        congruence.
    + intros [H0 | H1].
      * destruct (cp0 (cnodes cg u) <? 0)%Z eqn:E0; [discriminate|].
        apply Z.ltb_ge in E0. inversion H0. left. split; [exact E0 | reflexivity].
      * destruct (cp1 (cnodes cg u) <? 0)%Z eqn:E1; [discriminate|].
        apply Z.ltb_ge in E1. inversion H1. right. split; [exact E1 | reflexivity].
Qed.

Lemma child_of_c_dag (cg : c_graph) (u i : nat) :
  c_graph_wf cg ->
  u < cn cg ->
  child_of_c cg u i = true ->
  i < u.
Proof.
  intros Hwf Hu Hc.
  apply child_of_c_iff_uses in Hc.
  exact (c_graph_wf_implies_dag cg Hwf u i Hu Hc).
Qed.

(* One step of graph.c:152-159 at topological index i *)
Definition c_propagate_from (cg : c_graph) (d : nat -> bool) (i : nat) : nat -> bool :=
  let d1 :=
    if negb (cselect cg) then fun u => if Nat.eqb u i then true else d u
    else d in
  if d1 i then
    fun u => if Nat.ltb u (cn cg) && child_of_c cg u i then true else d1 u
  else d1.

(* Full topological dirty-flag propagation sweep over 0..k-1 *)
Fixpoint c_mark_dirty_pass (cg : c_graph) (seed : nat -> bool) (k : nat) : nat -> bool :=
  match k with
  | 0 => seed
  | S m => c_propagate_from cg (c_mark_dirty_pass cg seed m) m
  end.

(* Native selective compute loop using the dirty mask produced by c_mark_dirty_pass *)
Definition c_selective_loop (cg : c_graph) (seed : nat -> bool) (init : nat -> Z) (k : nat) : nat -> Z :=
  c_pass cg (c_mark_dirty_pass cg seed (cn cg)) init k.

(* ------------------------------------------------------------------------- *)
(* Explicit Reach.graph for (cg, seed) with virtual source vertex (cn cg)    *)
(* ------------------------------------------------------------------------- *)

Definition c_root_edges (n : nat) (seed : nat -> bool) : Reach.graph :=
  map (fun i => (n, i)) (filter seed (seq 0 n)).

Definition c_dag_edges (cg : c_graph) : Reach.graph :=
  flat_map
    (fun u =>
      map (fun p => (p, u))
          (filter (fun p => child_of_c cg u p) (seq 0 u)))
    (seq 0 (cn cg)).

Definition c_reach_edges (cg : c_graph) (seed : nat -> bool) : Reach.graph :=
  c_root_edges (cn cg) seed ++ c_dag_edges cg.

Lemma in_c_root_edges (n : nat) (seed : nat -> bool) (x y : nat) :
  In (x, y) (c_root_edges n seed) <-> x = n /\ y < n /\ seed y = true.
Proof.
  unfold c_root_edges. rewrite in_map_iff. split.
  - intros [i [Heq Hin]]. inversion Heq. subst x y.
    rewrite filter_In, in_seq in Hin. destruct Hin as [[_ Hlt] Hs].
    repeat split; [lia | exact Hs].
  - intros [Hx [Hy Hs]]. subst x. exists y. split; [reflexivity|].
    rewrite filter_In, in_seq. split; [lia | exact Hs].
Qed.

Lemma in_c_dag_edges (cg : c_graph) (x y : nat) :
  c_graph_wf cg ->
  In (x, y) (c_dag_edges cg) <-> y < cn cg /\ x < y /\ child_of_c cg y x = true.
Proof.
  intro Hwf. unfold c_dag_edges. rewrite in_flat_map. split.
  - intros [u [Hu Hin]]. rewrite in_seq in Hu.
    rewrite in_map_iff in Hin. destruct Hin as [p [Heq Hp]].
    inversion Heq. subst x y.
    rewrite filter_In, in_seq in Hp. destruct Hp as [[_ Hpu] Hc].
    repeat split; [lia | lia | exact Hc].
  - intros [Hy [Hxy Hc]]. exists y. split.
    + rewrite in_seq. lia.
    + rewrite in_map_iff. exists x. split; [reflexivity|].
      rewrite filter_In, in_seq. split; [lia | exact Hc].
Qed.

Lemma in_c_reach_edges (cg : c_graph) (seed : nat -> bool) (x y : nat) :
  c_graph_wf cg ->
  In (x, y) (c_reach_edges cg seed) <->
    (x = cn cg /\ y < cn cg /\ seed y = true) \/
    (y < cn cg /\ x < y /\ child_of_c cg y x = true).
Proof.
  intro Hwf. unfold c_reach_edges. rewrite in_app_iff.
  rewrite in_c_root_edges, in_c_dag_edges by exact Hwf. reflexivity.
Qed.

(* ------------------------------------------------------------------------- *)
(* Monotonicity, stability, and child propagation of c_mark_dirty_pass       *)
(* ------------------------------------------------------------------------- *)

Lemma c_propagate_from_mono cg d i u :
  d u = true -> c_propagate_from cg d i u = true.
Proof.
  intro Hd. unfold c_propagate_from.
  set (d1 := if negb (cselect cg) then fun v => if Nat.eqb v i then true else d v else d).
  assert (Hd1 : d1 u = true).
  { unfold d1. destruct (negb (cselect cg)); [destruct (Nat.eqb u i); [reflexivity | exact Hd] | exact Hd]. }
  destruct (d1 i).
  - destruct (Nat.ltb u (cn cg) && child_of_c cg u i); [reflexivity | exact Hd1].
  - exact Hd1.
Qed.

Lemma c_mark_dirty_step_mono cg seed k1 k2 u :
  k1 <= k2 ->
  c_mark_dirty_pass cg seed k1 u = true ->
  c_mark_dirty_pass cg seed k2 u = true.
Proof.
  intros Hle Hd. induction Hle.
  - exact Hd.
  - cbn [c_mark_dirty_pass]. apply c_propagate_from_mono. exact IHHle.
Qed.

Lemma c_mark_dirty_seed_mono cg seed k u :
  seed u = true -> c_mark_dirty_pass cg seed k u = true.
Proof.
  intro Hs. apply (c_mark_dirty_step_mono cg seed 0 k u ltac:(lia) Hs).
Qed.

Lemma c_propagate_from_stable cg d i u :
  c_graph_wf cg ->
  u < i ->
  c_propagate_from cg d i u = d u.
Proof.
  intros Hwf Hlt. unfold c_propagate_from.
  set (d1 := if negb (cselect cg) then fun v => if Nat.eqb v i then true else d v else d).
  assert (Hd1 : d1 u = d u).
  { unfold d1. destruct (negb (cselect cg)); [|reflexivity].
    replace (Nat.eqb u i) with false by (symmetry; apply Nat.eqb_neq; lia). reflexivity. }
  destruct (d1 i); [|exact Hd1].
  destruct (Nat.ltb u (cn cg)) eqn:Hun; [|cbn [andb]; exact Hd1].
  apply Nat.ltb_lt in Hun.
  destruct (child_of_c cg u i) eqn:Hc.
  - exfalso. pose proof (child_of_c_dag cg u i Hwf Hun Hc). lia.
  - cbn [andb]. exact Hd1.
Qed.

Lemma c_mark_dirty_stable cg seed k i :
  c_graph_wf cg ->
  i < k ->
  c_mark_dirty_pass cg seed k i = c_mark_dirty_pass cg seed (S i) i.
Proof.
  intros Hwf Hlt. induction k as [|m IH]; [lia|].
  destruct (Nat.eq_dec i m).
  - subst m. reflexivity.
  - cbn [c_mark_dirty_pass].
    rewrite c_propagate_from_stable by (assumption || lia).
    apply IH. lia.
Qed.

Lemma c_propagate_from_marks_child cg d i u :
  d i = true ->
  u < cn cg ->
  child_of_c cg u i = true ->
  c_propagate_from cg d i u = true.
Proof.
  intros Hdi Hu Hc. unfold c_propagate_from.
  set (d1 := if negb (cselect cg) then fun v => if Nat.eqb v i then true else d v else d).
  assert (H1i : d1 i = true).
  { unfold d1. destruct (negb (cselect cg)); [rewrite Nat.eqb_refl; reflexivity | exact Hdi]. }
  rewrite H1i.
  replace (Nat.ltb u (cn cg)) with true by (symmetry; apply Nat.ltb_lt; exact Hu).
  rewrite Hc. reflexivity.
Qed.

Lemma c_mark_dirty_dense_all cg seed i :
  cselect cg = false ->
  i < cn cg ->
  c_mark_dirty_pass cg seed (cn cg) i = true.
Proof.
  intros Hsel Hi.
  apply (c_mark_dirty_step_mono cg seed (S i) (cn cg) i ltac:(lia)).
  cbn [c_mark_dirty_pass]. unfold c_propagate_from.
  rewrite Hsel. cbn [negb].
  rewrite !Nat.eqb_refl.
  destruct (Nat.ltb i (cn cg) && child_of_c cg i i); reflexivity.
Qed.

(* ------------------------------------------------------------------------- *)
(* Theorem 1 (D3.1): Reachability soundness                                  *)
(* Every node reachable from an edited root (in Reach.v sense) is marked     *)
(* dirty = 1 by the native topological sweep c_mark_dirty_pass.              *)
(* ------------------------------------------------------------------------- *)

Theorem c_dirty_covers_reach (cg : c_graph) (seed : nat -> bool) (z : nat) :
  c_graph_wf cg ->
  z < cn cg ->
  Reach.path (c_reach_edges cg seed) (cn cg) z ->
  c_mark_dirty_pass cg seed (cn cg) z = true.
Proof.
  intros Hwf Hz Hpath.
  induction Hpath as [| x y Hpx IH Hedge].
  - lia.
  - apply (in_c_reach_edges cg seed x y Hwf) in Hedge.
    destruct Hedge as [[Hx [Hy Hsy]] | [Hy [Hxy Hc]]].
    + apply c_mark_dirty_seed_mono. exact Hsy.
    + assert (Hdx : c_mark_dirty_pass cg seed (cn cg) x = true) by (apply IH; lia).
      rewrite c_mark_dirty_stable in Hdx by (assumption || lia).
      assert (Hdxm : c_mark_dirty_pass cg seed x x = true \/ cselect cg = false).
      { destruct (cselect cg) eqn:Hs; [left | right; reflexivity].
        cbn [c_mark_dirty_pass] in Hdx. unfold c_propagate_from in Hdx.
        rewrite Hs in Hdx. cbn [negb] in Hdx.
        destruct (c_mark_dirty_pass cg seed x x) eqn:Ex; [reflexivity | rewrite Ex in Hdx; discriminate]. }
      destruct Hdxm as [Hdx_at | Hdense].
      * apply (c_mark_dirty_step_mono cg seed (S x) (cn cg) y ltac:(lia)).
        cbn [c_mark_dirty_pass].
        apply c_propagate_from_marks_child; assumption.
      * apply c_mark_dirty_dense_all; assumption.
Qed.

(* Bonus: Exact reachability equivalence in selective mode (cselect = true) *)
Theorem c_dirty_exact_reach (cg : c_graph) (seed : nat -> bool) (z : nat) :
  c_graph_wf cg ->
  cselect cg = true ->
  z < cn cg ->
  c_mark_dirty_pass cg seed (cn cg) z = true <->
  Reach.path (c_reach_edges cg seed) (cn cg) z.
Proof.
  intros Hwf Hsel Hz. split.
  - intro Hd.
    assert (Hgen : forall k u, u < cn cg -> c_mark_dirty_pass cg seed k u = true ->
                               Reach.path (c_reach_edges cg seed) (cn cg) u).
    { induction k as [|m IH]; intros u Hu Hdu.
      - cbn [c_mark_dirty_pass] in Hdu.
        eapply Reach.step with (x := cn cg); [constructor|].
        apply (in_c_reach_edges cg seed (cn cg) u Hwf).
        left. repeat split; assumption.
      - cbn [c_mark_dirty_pass] in Hdu. unfold c_propagate_from in Hdu.
        rewrite Hsel in Hdu. cbn [negb] in Hdu.
        destruct (c_mark_dirty_pass cg seed m m) eqn:Em.
        + destruct (Nat.ltb u (cn cg) && child_of_c cg u m) eqn:Eum.
          * rewrite andb_true_iff in Eum. destruct Eum as [_ Hc].
            pose proof (child_of_c_dag cg u m Hwf Hu Hc) as Hmu.
            eapply Reach.step with (x := m).
            -- apply IH; [lia | exact Em].
            -- apply (in_c_reach_edges cg seed m u Hwf).
               right. repeat split; assumption.
          * apply IH; assumption.
        + apply IH; assumption. }
    exact (Hgen (cn cg) z Hz Hd).
  - exact (c_dirty_covers_reach cg seed z Hwf Hz).
Qed.

(* ------------------------------------------------------------------------- *)
(* Theorem 2 (D3.2): Non-dirty invariance                                    *)
(* Every clean node (dirty = 0) has identical parents/inputs/on-flags to     *)
(* pre-edit state, all its parents are also clean, and it computes the exact *)
(* same value/definedness as dense recomputation.                            *)
(* ------------------------------------------------------------------------- *)

Lemma c_dirty_schedule_safe (cg_before cg_after : c_graph) (seed : nat -> bool) :
  c_graph_wf cg_after ->
  (forall i, i < cn cg_after -> abs_node cg_before i <> abs_node cg_after i -> seed i = true) ->
  Propagate.safe (abs_node cg_before) (abs_node cg_after) (cn cg_after)
                 (c_mark_dirty_pass cg_after seed (cn cg_after)).
Proof.
  intros Hwf Hcov i Hi Hclean.
  assert (Hdec : abs_node cg_before i = abs_node cg_after i \/
                 abs_node cg_before i <> abs_node cg_after i).
  { assert (D : forall a b : node, {a = b} + {a <> b}).
    { decide equality; try apply Bool.bool_dec; try apply N.eq_dec;
      decide equality; apply Nat.eq_dec. }
    destruct (D (abs_node cg_before i) (abs_node cg_after i)); [left|right]; assumption. }
  split.
  - destruct Hdec as [Heq | Hneq]; [exact Heq|].
    exfalso.
    pose proof (Hcov i Hi Hneq) as Hs.
    pose proof (c_dirty_covers_reach cg_after seed i Hwf Hi) as HcovR.
    assert (Hp : Reach.path (c_reach_edges cg_after seed) (cn cg_after) i).
    { eapply Reach.step with (x := cn cg_after); [constructor|].
      apply (in_c_reach_edges cg_after seed (cn cg_after) i Hwf).
      left. repeat split; assumption. }
    rewrite (HcovR Hp) in Hclean. discriminate.
  - intros j Hu.
    destruct (c_mark_dirty_pass cg_after seed (cn cg_after) j) eqn:Ej; [|reflexivity].
    exfalso.
    pose proof (c_graph_wf_implies_dag cg_after Hwf i j Hi Hu) as Hji.
    apply child_of_c_iff_uses in Hu.
    destruct (cselect cg_after) eqn:Hsel.
    + apply (c_dirty_exact_reach cg_after seed j Hwf Hsel ltac:(lia)) in Ej.
      assert (Hpi : Reach.path (c_reach_edges cg_after seed) (cn cg_after) i).
      { eapply Reach.step with (x := j); [exact Ej|].
        apply (in_c_reach_edges cg_after seed j i Hwf).
        right. repeat split; assumption. }
      rewrite (c_dirty_covers_reach cg_after seed i Hwf Hi Hpi) in Hclean.
      discriminate.
    + rewrite (c_mark_dirty_dense_all cg_after seed i Hsel Hi) in Hclean.
      discriminate.
Qed.

Theorem c_clean_node_unchanged (cg_before cg_after : c_graph) (seed : nat -> bool)
  (init : nat -> Z) (i : nat) :
  c_graph_wf cg_after ->
  (forall j, j < cn cg_after -> abs_node cg_before j <> abs_node cg_after j -> seed j = true) ->
  (forall j, j < cn cg_after -> R_val (init j) (Propagate.dense (abs_node cg_before) (cn cg_after) j)) ->
  i < cn cg_after ->
  c_mark_dirty_pass cg_after seed (cn cg_after) i = false ->
  abs_node cg_before i = abs_node cg_after i /\
  (forall j, Propagate.uses (abs_node cg_after i) j ->
     c_mark_dirty_pass cg_after seed (cn cg_after) j = false) /\
  R_val (c_selective_loop cg_after seed init (cn cg_after) i)
        (Propagate.dense (abs_node cg_after) (cn cg_after) i).
Proof.
  intros Hwf Hcov Hinit Hi Hclean.
  pose proof (c_dirty_schedule_safe cg_before cg_after seed Hwf Hcov) as Hsafe.
  destruct (Hsafe i Hi Hclean) as [Hsame Hparents].
  repeat split; [exact Hsame | exact Hparents |].
  unfold c_selective_loop.
  apply (c_selective_pass_matches_dense cg_after (abs_node cg_before)
           (c_mark_dirty_pass cg_after seed (cn cg_after)) init
           (Propagate.dense (abs_node cg_before) (cn cg_after))).
  - exact Hwf.
  - exact (c_graph_wf_implies_dag cg_after Hwf).
  - exact Hsafe.
  - exact Hinit.
  - intros j _ _. reflexivity.
  - exact Hi.
Qed.

(* ------------------------------------------------------------------------- *)
(* Theorem 3 (D3.3): Selective == Dense via Reachability                     *)
(* Full native apply_batch dirty-scheduled loop produces bit-for-bit         *)
(* identical (value, definedness) for all 0 <= i < n as dense recomputation, *)
(* directly via Reach.v!                                                     *)
(* ------------------------------------------------------------------------- *)

Definition c_with_select (cg : c_graph) (sel : bool) : c_graph :=
  CGraph (cn cg) sel (cmode cg) (cinputs cg) (cfailed cg) (ctable cg) (cnodes cg).

Lemma c_with_select_wf cg sel :
  c_graph_wf cg -> c_graph_wf (c_with_select cg sel).
Proof. intro H. exact H. Qed.

Theorem c_native_dirty_schedule_refines_dense (cg_before : c_graph) (edits : list c_edit) :
  c_graph_wf cg_before ->
  c_validate_edits_rc (cn cg_before) edits = 0%Z ->
  (forall j, j < cn cg_before ->
     R_val (cval (cnodes cg_before j))
           (Propagate.dense (abs_node cg_before) (cn cg_before) j)) ->
  let cg_after := c_apply_edits cg_before edits in
  let seed := fun j => cdirty (cnodes cg_after j) in
  let init := fun j => cval (cnodes cg_after j) in
  let cg_sel := c_with_select cg_after true in
  let cg_dns := c_with_select cg_after false in
  forall i, i < cn cg_after ->
    R_val (c_selective_loop cg_after seed init (cn cg_after) i)
          (Propagate.dense (abs_node cg_after) (cn cg_after) i) /\
    c_selective_loop cg_sel seed init (cn cg_after) i =
    c_selective_loop cg_dns seed init (cn cg_after) i /\
    Z.leb 0%Z (c_selective_loop cg_sel seed init (cn cg_after) i) =
    Z.leb 0%Z (c_selective_loop cg_dns seed init (cn cg_after) i).
Proof.
  intros Hwf_b Hval Hinit_b cg_after seed init cg_sel cg_dns i Hi.
  pose proof (c_apply_edits_preserves_wf cg_before edits Hwf_b Hval) as Hwf_a.
  destruct (c_apply_edits_meta cg_before edits) as [Hn_eq _].
  assert (Hcov : forall j, j < cn cg_after ->
    abs_node cg_before j <> abs_node cg_after j -> seed j = true).
  { intros j _ Hneq. apply c_apply_edits_marks_changed. exact Hneq. }
  assert (Hinit_a : forall j, j < cn cg_after ->
    R_val (init j) (Propagate.dense (abs_node cg_before) (cn cg_after) j)).
  { intros j Hj. unfold init, cg_after.
    rewrite c_apply_edits_preserves_cval. unfold cg_after in *. rewrite Hn_eq in *.
    apply Hinit_b. exact Hj. }
  assert (Hmain : forall sel,
    R_val (c_selective_loop (c_with_select cg_after sel) seed init (cn cg_after) i)
          (Propagate.dense (abs_node cg_after) (cn cg_after) i)).
  { intro sel. unfold c_selective_loop.
    pose proof (c_with_select_wf cg_after sel Hwf_a) as Hwf_s.
    assert (Habs_s : abs_node (c_with_select cg_after sel) = abs_node cg_after) by reflexivity.
    pose proof (c_dirty_schedule_safe cg_before (c_with_select cg_after sel) seed Hwf_s Hcov) as Hsafe_s.
    exact (c_selective_pass_matches_dense (c_with_select cg_after sel) (abs_node cg_before)
             (c_mark_dirty_pass (c_with_select cg_after sel) seed (cn cg_after)) init
             (Propagate.dense (abs_node cg_before) (cn cg_after))
             Hwf_s (c_graph_wf_implies_dag _ Hwf_s) Hsafe_s Hinit_a
             (fun _ _ _ => eq_refl) i Hi). }
  pose proof (c_dirty_schedule_safe cg_before cg_after seed Hwf_a Hcov) as Hsafe_a.
  assert (Href_a : R_val (c_selective_loop cg_after seed init (cn cg_after) i)
                         (Propagate.dense (abs_node cg_after) (cn cg_after) i)).
  { unfold c_selective_loop.
    exact (c_selective_pass_matches_dense cg_after (abs_node cg_before)
             (c_mark_dirty_pass cg_after seed (cn cg_after)) init
             (Propagate.dense (abs_node cg_before) (cn cg_after))
             Hwf_a (c_graph_wf_implies_dag _ Hwf_a) Hsafe_a Hinit_a
             (fun _ _ _ => eq_refl) i Hi). }
  pose proof (Hmain true) as Hsel.
  pose proof (Hmain false) as Hdns.
  pose proof (R_val_det _ _ _ Hsel Hdns) as Heq.
  repeat split.
  - exact Href_a.
  - exact Heq.
  - unfold cg_sel, cg_dns. rewrite Heq. reflexivity.
Qed.

Print Assumptions child_of_c_iff_uses.
Print Assumptions c_dirty_covers_reach.
Print Assumptions c_dirty_exact_reach.
Print Assumptions c_clean_node_unchanged.
Print Assumptions c_native_dirty_schedule_refines_dense.
