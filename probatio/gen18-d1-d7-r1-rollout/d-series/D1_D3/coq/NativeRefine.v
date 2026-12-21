From Coq Require Import List Bool NArith ZArith PeanoNat Arith.Wf_nat Lia.
Require Import Reach Crystal Geometry Bound Propagate Binding Continuity World Identity Concrete Fundamentum Admit Transfer.
Import ListNotations.
Open Scope Z_scope.

(* ========================================================================= *)
(* D2: Tightened Concrete C-Machine Model of graph.c (R19 / PROBATIO-R24)    *)
(*                                                                           *)
(* Models every C struct field, invariant, guard, return code, and state     *)
(* transition in graph.c:                                                    *)
(*   - Node (p[2], value, on, dirty, defined)                                *)
(*   - Graph (n, select, mode, inputs[3], failed, table[512], nodes[])       *)
(*   - op(mode, table, a, b)               [graph.c:74-76]                   *)
(*   - sweep(mode, table, out)             [graph.c:77-81]                   *)
(*   - compute(g, i)                       [graph.c:82-92]                   *)
(*   - make_graph(n,sel,mode,p,en,in,tab)  [graph.c:97-121]                  *)
(*   - apply_batch validation & edits      [graph.c:127-150]                 *)
(*   - failed latch & snapshot_json guards [graph.c:128,166,173-208]         *)
(*   - selective pass & Admit/Transfer     [graph.c:161]                     *)
(* ========================================================================= *)

Record c_node := CNode {
  cp0 : Z;
  cp1 : Z;
  con : bool;
  cval : Z;
  cdirty : bool;
  cdefined : bool
}.

Record c_graph := CGraph {
  cn : nat;
  cselect : bool;
  cmode : Z;
  cinputs : nat -> Z;
  cfailed : bool;
  ctable : list N;
  cnodes : nat -> c_node
}.

Record c_edit := CEdit {
  ek : Z;
  ei : Z;
  ea : Z;
  eb : Z
}.

Definition byte_z (v : Z) : Prop := 0 <= v /\ v < 256.

(* Abstraction relation between C signed int sentinel and Coq option N *)
Definition R_val (z : Z) (o : option N) : Prop :=
  match o with
  | None => z = -1
  | Some x => byte_z z /\ Z.to_N z = x
  end.

Definition c_opt_parent (p : Z) : option nat :=
  if p <? 0 then None else Some (Z.to_nat p).

Definition abs_node (cg : c_graph) (i : nat) : node :=
  let q := cnodes cg i in
  if Nat.ltb i 3 then
    Input (con q) (Z.to_N (cinputs cg i))
  else
    Gate (con q) (c_opt_parent (cp0 q)) (c_opt_parent (cp1 q)).

Definition abs_val (z : Z) : option N :=
  if z <? 0 then None else Some (Z.to_N z).

Definition abs_state (cg : c_graph) : state :=
  fun i => abs_val (cval (cnodes cg i)).

(* Full well-formedness invariant matching graph.c make_graph/apply_batch *)
Definition c_graph_wf (cg : c_graph) : Prop :=
  ((3 <= cn cg)%nat /\ Z.of_nat (cn cg) <= 1000000) /\
  (0 <= cmode cg /\ cmode cg <= 2) /\
  cfailed cg = false /\
  (forall j, (j < 3)%nat -> byte_z (cinputs cg j)) /\
  (ctable cg = table) /\
  (forall i, (i < cn cg)%nat ->
     let q := cnodes cg i in
     (cval q = -1 \/ byte_z (cval q)) /\
     ((3 <= i)%nat ->
       -1 <= cp0 q /\ cp0 q < Z.of_nat i /\
       -1 <= cp1 q /\ cp1 q < Z.of_nat i)).

Lemma c_graph_wf_implies_dag (cg : c_graph) :
  c_graph_wf cg -> Propagate.dag (abs_node cg) (cn cg).
Proof.
  intros [_ [_ [_ [_ [_ Hnodes]]]]] i j Hi Hu.
  unfold abs_node in Hu.
  destruct (Nat.ltb i 3) eqn:Ei3.
  - cbn [Propagate.uses] in Hu. contradiction.
  - apply Nat.ltb_ge in Ei3.
    destruct (Hnodes i Hi) as [_ Hdag].
    destruct (Hdag Ei3) as [Hp0l [Hp0u [Hp1l Hp1u]]].
    cbn [Propagate.uses] in Hu.
    unfold c_opt_parent in Hu.
    destruct Hu as [H0 | H1].
    + destruct (cp0 (cnodes cg i) <? 0) eqn:E0; [discriminate|].
      apply Z.ltb_ge in E0. inversion H0. lia.
    + destruct (cp1 (cnodes cg i) <? 0) eqn:E1; [discriminate|].
      apply Z.ltb_ge in E1. inversion H1. lia.
Qed.

(* ------------------------------------------------------------------------- *)
(* 1. op(mode, table, a, b) [graph.c:74-76] and sweep [graph.c:77-81]        *)
(* ------------------------------------------------------------------------- *)

Definition c_op (mode : Z) (t : list N) (a b : Z) : Z :=
  if Z.eqb mode 2 then
    Z.of_N (splitop t (Z.to_N a) (Z.to_N b))
  else
    Z.of_N (nand 8 (Z.to_N a) (Z.to_N b)).

Definition c_sweep_rc (mode : Z) (has_table has_out : bool) : Z :=
  if (mode <? 0) || (2 <? mode) || negb has_table || negb has_out then -1 else 0.

Definition c_sweep_entry (mode : Z) (t : list N) (a b : Z) : Z :=
  c_op mode t a b.

Lemma nand8_bound (x y : N) : (x < 256)%N -> (y < 256)%N -> (nand 8 x y < 256)%N.
Proof.
  intros X Y.
  assert (Heq : nand 8 x y = ((nand 8 x y) mod (2 ^ 8))%N).
  { apply N.bits_inj. intro k.
    destruct (N.lt_ge_cases k 8%N) as [K|K].
    - rewrite N.mod_pow2_bits_low by exact K. reflexivity.
    - rewrite N.mod_pow2_bits_high by exact K.
      rewrite packed by assumption.
      destruct (N.ltb_spec k 8%N); [lia|reflexivity]. }
  rewrite Heq. apply N.mod_lt. discriminate.
Qed.

Lemma splitop_eq_packed (x y : N) :
  (x < 256)%N -> (y < 256)%N ->
  splitop table x y = packedOp x y.
Proof.
  intros X Y.
  exact (proj2 (representations x y X Y)).
Qed.

Theorem c_op_refines (mode : Z) (a b : Z) :
  byte_z a -> byte_z b ->
  byte_z (c_op mode table a b) /\
  Z.to_N (c_op mode table a b) = packedOp (Z.to_N a) (Z.to_N b).
Proof.
  intros [Ha0 Ha1] [Hb0 Hb1].
  assert (Xa : (Z.to_N a < 256)%N) by lia.
  assert (Xb : (Z.to_N b < 256)%N) by lia.
  unfold c_op, byte_z.
  destruct (Z.eqb mode 2).
  - rewrite splitop_eq_packed by assumption.
    pose proof (nand8_bound (Z.to_N a) (Z.to_N b) Xa Xb) as Bnd.
    unfold packedOp. rewrite N2Z.id. split; [lia|reflexivity].
  - pose proof (nand8_bound (Z.to_N a) (Z.to_N b) Xa Xb) as Bnd.
    unfold packedOp. rewrite N2Z.id. split; [lia|reflexivity].
Qed.

Theorem c_sweep_refines (mode : Z) :
  ((0 <= mode /\ mode <= 2) ->
     c_sweep_rc mode true true = 0 /\
     forall a b, byte_z a -> byte_z b ->
       byte_z (c_sweep_entry mode table a b) /\
       Z.to_N (c_sweep_entry mode table a b) = packedOp (Z.to_N a) (Z.to_N b)) /\
  ((mode < 0 \/ 2 < mode) -> c_sweep_rc mode true true = -1).
Proof.
  split.
  - intros [H0 H2]. split.
    + unfold c_sweep_rc.
      replace (mode <? 0) with false by (symmetry; apply Z.ltb_ge; lia).
      replace (2 <? mode) with false by (symmetry; apply Z.ltb_ge; lia).
      reflexivity.
    + intros a b Ha Hb. apply c_op_refines; assumption.
  - intros [Hlt | Hgt]; unfold c_sweep_rc.
    + replace (mode <? 0) with true by (symmetry; apply Z.ltb_lt; lia). reflexivity.
    + replace (2 <? mode) with true by (symmetry; apply Z.ltb_lt; lia).
      destruct (mode <? 0); reflexivity.
Qed.

(* ------------------------------------------------------------------------- *)
(* 2. compute(g, i) [graph.c:82-92]                                          *)
(* ------------------------------------------------------------------------- *)

Definition c_compute_val (cg : c_graph) (vals : nat -> Z) (i : nat) : Z :=
  let q := cnodes cg i in
  if con q then
    if Nat.ltb i 3 then cinputs cg i
    else if (0 <=? cp0 q) && (0 <=? cp1 q) then
      let a := vals (Z.to_nat (cp0 q)) in
      let b := vals (Z.to_nat (cp1 q)) in
      if (0 <=? a) && (0 <=? b) then c_op (cmode cg) (ctable cg) a b
      else -1
    else -1
  else -1.

Lemma R_val_abs (z : Z) :
  (z = -1 \/ byte_z z) -> R_val z (abs_val z).
Proof.
  intros [H | H]; unfold R_val, abs_val.
  - subst. reflexivity.
  - destruct H as [H0 H1]. destruct (Z.ltb_spec z 0); [lia|split; [split; assumption|reflexivity]].
Qed.

Lemma R_val_det (z1 z2 : Z) (o : option N) :
  R_val z1 o -> R_val z2 o -> z1 = z2.
Proof.
  destruct o as [x|]; cbn [R_val]; intros H1 H2.
  - destruct H1 as [[A0 A1] Ea]. destruct H2 as [[B0 B1] Eb]. lia.
  - congruence.
Qed.

Lemma R_val_bounds (z : Z) (o : option N) :
  R_val z o -> z = -1 \/ byte_z z.
Proof.
  destruct o as [x|]; cbn [R_val]; intro H.
  - right. exact (proj1 H).
  - left. exact H.
Qed.

Lemma byte_small_mod (x : N) : (x < 256)%N -> byte x = x.
Proof.
  intro H. unfold byte. apply N.mod_small. exact H.
Qed.

Theorem c_compute_step_refines (cg : c_graph) (vals : nat -> Z) (s : state) (i : nat) :
  c_graph_wf cg ->
  (i < cn cg)%nat ->
  (forall j, (j < i)%nat -> R_val (vals j) (s j)) ->
  R_val (c_compute_val cg vals i)
        (Propagate.compute packedOp (abs_node cg i) s).
Proof.
  intros [_ [_ [_ [Hinp [Htab Hnodes]]]]] Hi Hvals.
  unfold c_compute_val, abs_node, c_opt_parent.
  destruct (cnodes cg i) as [p0 p1 on v d df] eqn:Hq.
  cbn [cp0 cp1 con cval cdirty cdefined] in *.
  destruct on.
  - destruct (Nat.ltb i 3) eqn:Ei3.
    + apply Nat.ltb_lt in Ei3. cbn [Propagate.compute R_val].
      pose proof (Hinp i Ei3) as [Bi0 Bi1].
      rewrite byte_small_mod by lia.
      split; [split; assumption|reflexivity].
    + apply Nat.ltb_ge in Ei3. rename Ei3 into I3.
      destruct (Hnodes i Hi) as [_ Hdag].
      rewrite Hq in Hdag. simpl in Hdag.
      destruct (Hdag I3) as [_ [Hp0 [_ Hp1]]].
      destruct (p0 <? 0) eqn:Ep0.
      * apply Z.ltb_lt in Ep0.
        replace (0 <=? p0) with false by (symmetry; apply Z.leb_gt; lia).
        cbn [Propagate.compute get andb R_val]. reflexivity.
      * apply Z.ltb_ge in Ep0.
        replace (0 <=? p0) with true by (symmetry; apply Z.leb_le; lia).
        destruct (p1 <? 0) eqn:Ep1.
        -- apply Z.ltb_lt in Ep1.
           replace (0 <=? p1) with false by (symmetry; apply Z.leb_gt; lia).
           cbn [Propagate.compute get andb].
           destruct (s (Z.to_nat p0)); cbn [R_val]; reflexivity.
        -- apply Z.ltb_ge in Ep1.
           replace (0 <=? p1) with true by (symmetry; apply Z.leb_le; lia).
           cbn [Propagate.compute get andb].
           assert (Hlt0 : (Z.to_nat p0 < i)%nat) by lia.
           assert (Hlt1 : (Z.to_nat p1 < i)%nat) by lia.
           pose proof (Hvals (Z.to_nat p0) Hlt0) as Rv0.
           pose proof (Hvals (Z.to_nat p1) Hlt1) as Rv1.
           destruct (s (Z.to_nat p0)) as [x|] eqn:Es0;
           destruct (s (Z.to_nat p1)) as [y|] eqn:Es1.
           ++ destruct Rv0 as [[Ba0 Ba1] Ea]. destruct Rv1 as [[Bb0 Bb1] Eb].
              replace (0 <=? vals (Z.to_nat p0)) with true by (symmetry; apply Z.leb_le; lia).
              replace (0 <=? vals (Z.to_nat p1)) with true by (symmetry; apply Z.leb_le; lia).
              cbn [andb R_val]. rewrite Htab.
              destruct (c_op_refines (cmode cg) (vals (Z.to_nat p0)) (vals (Z.to_nat p1))
                          (conj Ba0 Ba1) (conj Bb0 Bb1)) as [Bop Eop].
              subst x y. unfold byte. rewrite !N.mod_small by lia.
              split; [exact Bop|exact Eop].
           ++ destruct Rv0 as [[Ba0 Ba1] _].
              replace (0 <=? vals (Z.to_nat p0)) with true by (symmetry; apply Z.leb_le; lia).
              cbn [R_val] in Rv1. rewrite Rv1. cbn [andb R_val]. reflexivity.
           ++ cbn [R_val] in Rv0. rewrite Rv0. cbn [andb R_val]. reflexivity.
           ++ cbn [R_val] in Rv0. rewrite Rv0. cbn [andb R_val]. reflexivity.
  - destruct (Nat.ltb i 3); cbn [Propagate.compute R_val]; reflexivity.
Qed.

(* ------------------------------------------------------------------------- *)
(* 3. Sequential pass [graph.c:161]                                          *)
(* ------------------------------------------------------------------------- *)

Fixpoint c_pass (cg : c_graph) (dirty : nat -> bool) (init : nat -> Z) (k : nat) : nat -> Z :=
  match k with
  | 0%nat => init
  | S m =>
      let prev := c_pass cg dirty init m in
      fun i => if Nat.eqb i m then
        if dirty m then c_compute_val cg prev m else init m
      else prev i
  end.

Lemma c_pass_row (cg : c_graph) (dirty : nat -> bool) (init : nat -> Z) (k i : nat) :
  (i < k)%nat ->
  c_pass cg dirty init k i =
  if dirty i then c_compute_val cg (c_pass cg dirty init i) i else init i.
Proof.
  induction k as [|m IH]; intro H; [lia|].
  cbn [c_pass]. destruct (Nat.eqb_spec i m).
  - subst. reflexivity.
  - apply IH. lia.
Qed.

Theorem c_pass_refines_propagate (cg : c_graph) (dirty : nat -> bool)
  (init : nat -> Z) (cache : state) (k : nat) :
  c_graph_wf cg ->
  (k <= cn cg)%nat ->
  (forall i, (i < k)%nat -> R_val (init i) (cache i)) ->
  forall i, (i < k)%nat ->
    R_val (c_pass cg dirty init k i)
          (Propagate.pass splitOp (abs_node cg) dirty cache k i).
Proof.
  intros Hwf.
  induction k as [m IH] using lt_wf_ind.
  intros Hk Hinit i Hi.
  rewrite c_pass_row by assumption.
  rewrite Propagate.row by assumption.
  destruct (dirty i) eqn:Ed.
  - assert (Hprev : forall j, (j < i)%nat ->
      R_val (c_pass cg dirty init i j)
            (Propagate.pass splitOp (abs_node cg) dirty cache i j)).
    { intros j Hj. apply IH; try lia.
      intros r Hr. apply Hinit. lia. }
    pose proof (c_compute_step_refines cg (c_pass cg dirty init i)
                  (Propagate.pass splitOp (abs_node cg) dirty cache i) i
                  Hwf ltac:(lia) Hprev) as Hstep.
    replace (Propagate.compute splitOp (abs_node cg i)
               (Propagate.pass splitOp (abs_node cg) dirty cache i))
      with (Propagate.compute packedOp (abs_node cg i)
               (Propagate.pass splitOp (abs_node cg) dirty cache i)).
    + exact Hstep.
    + symmetry. apply Propagate.local_eq. intros j _. reflexivity.
  - apply Hinit. exact Hi.
Qed.

(* ------------------------------------------------------------------------- *)
(* 4. make_graph(n, sel, mode, p, enabled, inputs, table) [graph.c:97-121]   *)
(* ------------------------------------------------------------------------- *)

Definition c_make_graph_valid (n : nat) (mode : Z)
  (p0 p1 : nat -> Z) (en : nat -> Z) (inp : nat -> Z) (tab : list N) : Prop :=
  ((3 <= n)%nat /\ Z.of_nat n <= 1000000) /\
  (0 <= mode /\ mode <= 2) /\
  (tab = table) /\
  (forall j, (j < 3)%nat -> byte_z (inp j)) /\
  (forall i, (i < n)%nat ->
     (en i = 0 \/ en i = 1) /\
     p0 i < Z.of_nat i /\ p1 i < Z.of_nat i /\
     ((3 <= i)%nat -> -1 <= p0 i /\ -1 <= p1 i)).

Definition c_make_graph_raw (n : nat) (sel : bool) (mode : Z)
  (p0 p1 : nat -> Z) (en : nat -> Z) (inp : nat -> Z) (tab : list N) : c_graph :=
  CGraph n sel mode inp false tab
    (fun i => CNode (p0 i) (p1 i) (Z.eqb (en i) 1) (-1) false true).

Definition c_make_graph (n : nat) (sel : bool) (mode : Z)
  (p0 p1 : nat -> Z) (en : nat -> Z) (inp : nat -> Z) (tab : list N) : c_graph :=
  let raw := c_make_graph_raw n sel mode p0 p1 en inp tab in
  let vals := c_pass raw (fun _ => true) (fun _ => -1) n in
  CGraph n sel mode inp false tab
    (fun i =>
      let q := cnodes raw i in
      CNode (cp0 q) (cp1 q) (con q) (vals i) false true).

Lemma c_make_graph_raw_wf n sel mode p0 p1 en inp tab :
  c_make_graph_valid n mode p0 p1 en inp tab ->
  c_graph_wf (c_make_graph_raw n sel mode p0 p1 en inp tab).
Proof.
  intros [[Hn3 HnM] [[Hm0 Hm2] [Htab [Hinp Hnodes]]]].
  unfold c_graph_wf, c_make_graph_raw. cbn [cn cselect cmode cinputs cfailed ctable cnodes].
  split; [split; [exact Hn3 | exact HnM]|].
  split; [split; [exact Hm0 | exact Hm2]|].
  split; [reflexivity|].
  split; [exact Hinp|].
  split; [exact Htab|].
  intros i Hi. cbn [cp0 cp1 cval]. destruct (Hnodes i Hi) as [_ [Hp0 [Hp1 Hge]]].
  split; [left; reflexivity|].
  intro I3. destruct (Hge I3). lia.
Qed.

Theorem c_make_graph_wf n sel mode p0 p1 en inp tab :
  c_make_graph_valid n mode p0 p1 en inp tab ->
  c_graph_wf (c_make_graph n sel mode p0 p1 en inp tab).
Proof.
  intro Hv.
  pose proof (c_make_graph_raw_wf n sel mode p0 p1 en inp tab Hv) as Hrwf.
  assert (Hvals : forall i, (i < n)%nat ->
    R_val (c_pass (c_make_graph_raw n sel mode p0 p1 en inp tab) (fun _ => true) (fun _ => -1) n i)
          (Propagate.pass splitOp (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab))
                          (fun _ => true) (fun _ => None) n i)).
  { intros i Hi.
    apply (c_pass_refines_propagate _ (fun _ => true) (fun _ => -1) (fun _ => None) n Hrwf ltac:(cbn; lia)).
    - intros j _. reflexivity.
    - exact Hi. }
  destruct Hv as [[Hn3 HnM] [[Hm0 Hm2] [Htab [Hinp Hnodes]]]].
  unfold c_graph_wf, c_make_graph. cbn [cn cselect cmode cinputs cfailed ctable cnodes].
  split; [split; [exact Hn3 | exact HnM]|].
  split; [split; [exact Hm0 | exact Hm2]|].
  split; [reflexivity|].
  split; [exact Hinp|].
  split; [exact Htab|].
  intros i Hi. cbn [cp0 cp1 cval cnodes]. destruct (Hnodes i Hi) as [_ [Hp0 [Hp1 Hge]]].
  split.
  - apply R_val_bounds with (o := Propagate.pass splitOp (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab)) (fun _ => true) (fun _ => None) n i).
    apply Hvals. exact Hi.
  - intro I3. unfold c_make_graph_raw. cbn [cnodes cp0 cp1]. destruct (Hge I3). lia.
Qed.

Theorem c_make_graph_refines_dense n sel mode p0 p1 en inp tab :
  c_make_graph_valid n mode p0 p1 en inp tab ->
  let cg := c_make_graph n sel mode p0 p1 en inp tab in
  forall i, (i < n)%nat ->
    R_val (cval (cnodes cg i)) (Propagate.dense (abs_node cg) n i).
Proof.
  intros Hv cg i Hi.
  pose proof (c_make_graph_raw_wf n sel mode p0 p1 en inp tab Hv) as Hrwf.
  pose proof (c_graph_wf_implies_dag _ Hrwf) as Hdag. cbn [c_make_graph_raw cn] in Hdag.
  assert (Habs : forall j, abs_node cg j = abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab) j).
  { intro j. unfold abs_node, cg, c_make_graph, c_make_graph_raw. cbn.
    destruct (Nat.ltb j 3); reflexivity. }
  assert (Hpass : R_val (cval (cnodes cg i))
                        (Propagate.pass splitOp (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab))
                                        (fun _ => true) (fun _ => None) n i)).
  { unfold cg, c_make_graph. cbn [cnodes cval].
    apply (c_pass_refines_propagate _ (fun _ => true) (fun _ => -1) (fun _ => None) n Hrwf ltac:(cbn; lia)).
    - intros j _. reflexivity.
    - exact Hi. }
  assert (Hsel : Propagate.pass splitOp (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab))
                                (fun _ => true) (fun _ => None) n i =
                 Propagate.dense (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab)) n i).
  { apply (Propagate.selective (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab))).
    - exact Hdag.
    - intros j _ Hd. discriminate.
    - intros j _ Hd. discriminate.
    - exact Hi. }
  rewrite Hsel in Hpass.
  assert (Hdeq : forall m, (m <= n)%nat -> forall j, (j < m)%nat ->
    Propagate.dense (abs_node cg) m j =
    Propagate.dense (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab)) m j).
  { induction m using lt_wf_ind. intros Hm j Hj.
    rewrite !Propagate.dense_row by assumption.
    rewrite Habs.
    destruct (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab) j) as [e v|e a b] eqn:En.
    - reflexivity.
    - assert (Ha : get (Propagate.dense (abs_node cg) j) a =
                   get (Propagate.dense (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab)) j) a).
      { destruct a as [pa|]; [|reflexivity].
        assert (Hu : Propagate.uses (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab) j) pa)
          by (rewrite En; left; reflexivity).
        pose proof (Hdag j pa ltac:(lia) Hu) as Hlt.
        apply H; lia. }
      assert (Hb : get (Propagate.dense (abs_node cg) j) b =
                   get (Propagate.dense (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab)) j) b).
      { destruct b as [pb|]; [|reflexivity].
        assert (Hu : Propagate.uses (abs_node (c_make_graph_raw n sel mode p0 p1 en inp tab) j) pb)
          by (rewrite En; right; reflexivity).
        pose proof (Hdag j pb ltac:(lia) Hu) as Hlt.
        apply H; lia. }
      destruct e; [cbn [Propagate.compute]; rewrite Ha, Hb|]; reflexivity. }
  rewrite (Hdeq n ltac:(lia) i Hi). exact Hpass.
Qed.

(* ------------------------------------------------------------------------- *)
(* 5. apply_batch validation, edit application, and failed latch             *)
(*    [graph.c:127-150, 166, 173-175]                                        *)
(* ------------------------------------------------------------------------- *)

Definition c_validate_edit_rc (n : nat) (e : c_edit) : Z :=
  let k := ek e in let i := ei e in let a := ea e in let b := eb e in
  if (i <? 0) || (Z.of_nat n <=? i) || (k <? 0) || (2 <? k) then -2
  else if ((Z.eqb k 0) && ((3 <=? i) || (a <? 0) || (255 <? a))) ||
          ((Z.eqb k 1) && ((a <? 0) || (1 <? a))) ||
          ((Z.eqb k 2) && ((i <? 3) || (a <? -1) || (b <? -1) || (i <=? a) || (i <=? b)))
       then -3
       else 0.

Fixpoint c_validate_edits_rc (n : nat) (edits : list c_edit) : Z :=
  match edits with
  | [] => 0
  | e :: rest =>
      let r := c_validate_edit_rc n e in
      if Z.eqb r 0 then c_validate_edits_rc n rest else r
  end.

Definition c_validate_batch_rc (cg : c_graph) (edits : list c_edit) : Z :=
  if cfailed cg || (1000000 <? Z.of_nat (length edits)) then -1
  else c_validate_edits_rc (cn cg) edits.

Definition c_edit_valid (n : nat) (e : c_edit) : Prop :=
  c_validate_edit_rc n e = 0.

(* Single edit mutation matching graph.c:137-150 *)
Definition c_apply_edit (cg : c_graph) (e : c_edit) : c_graph :=
  let k := ek e in let i := Z.to_nat (ei e) in let a := ea e in let b := eb e in
  let q := cnodes cg i in
  if Z.eqb k 0 then
    if Z.eqb (cinputs cg i) a then cg
    else CGraph (cn cg) (cselect cg) (cmode cg)
                (fun j => if Nat.eqb j i then a else cinputs cg j)
                (cfailed cg) (ctable cg)
                (fun j => if Nat.eqb j i
                          then CNode (cp0 q) (cp1 q) (con q) (cval q) true (cdefined q)
                          else cnodes cg j)
  else if Z.eqb k 1 then
    let on_a := Z.eqb a 1 in
    if Bool.eqb (con q) on_a then cg
    else CGraph (cn cg) (cselect cg) (cmode cg) (cinputs cg) (cfailed cg) (ctable cg)
                (fun j => if Nat.eqb j i
                          then CNode (cp0 q) (cp1 q) on_a (cval q) true (cdefined q)
                          else cnodes cg j)
  else if Z.eqb k 2 then
    if (Z.eqb (cp0 q) a) && (Z.eqb (cp1 q) b) then cg
    else CGraph (cn cg) (cselect cg) (cmode cg) (cinputs cg) (cfailed cg) (ctable cg)
                (fun j => if Nat.eqb j i
                          then CNode a b (con q) (cval q) true false
                          else cnodes cg j)
  else cg.

Fixpoint c_apply_edits (cg : c_graph) (edits : list c_edit) : c_graph :=
  match edits with
  | [] => cg
  | e :: rest => c_apply_edits (c_apply_edit cg e) rest
  end.

(* Atomic batch wrapper: returns (rc, cg') where rc < 0 leaves cg unchanged *)
Definition c_apply_batch_edits_checked (cg : c_graph) (edits : list c_edit) : Z * c_graph :=
  let rc := c_validate_batch_rc cg edits in
  if Z.eqb rc 0 then (0, c_apply_edits cg edits)
  else (rc, cg).

Definition c_snapshot_rc (cg : c_graph) (has_buf : bool) (cap : nat) : Z :=
  if cfailed cg || negb has_buf || Nat.ltb cap (128 + cn cg * 112) then -1 else 0.

Theorem c_failed_latch_refuses (cg : c_graph) (edits : list c_edit) (has_buf : bool) (cap : nat) :
  cfailed cg = true ->
  fst (c_apply_batch_edits_checked cg edits) = -1 /\
  snd (c_apply_batch_edits_checked cg edits) = cg /\
  c_snapshot_rc cg has_buf cap = -1.
Proof.
  intro Hf.
  unfold c_apply_batch_edits_checked, c_validate_batch_rc, c_snapshot_rc.
  rewrite Hf. cbn. repeat split; reflexivity.
Qed.

Theorem c_validate_batch_atomic (cg : c_graph) (edits : list c_edit) :
  c_validate_batch_rc cg edits <> 0 ->
  snd (c_apply_batch_edits_checked cg edits) = cg.
Proof.
  intro Hne.
  unfold c_apply_batch_edits_checked.
  destruct (Z.eqb (c_validate_batch_rc cg edits) 0) eqn:Ez.
  - apply Z.eqb_eq in Ez. contradiction.
  - reflexivity.
Qed.

Lemma c_validate_edits_cons n e rest :
  c_validate_edits_rc n (e :: rest) = 0 ->
  c_validate_edit_rc n e = 0 /\ c_validate_edits_rc n rest = 0.
Proof.
  cbn [c_validate_edits_rc].
  destruct (Z.eqb (c_validate_edit_rc n e) 0) eqn:Ez.
  - apply Z.eqb_eq in Ez. intro H. split; assumption.
  - intro H. exfalso. rewrite H in Ez. discriminate.
Qed.

Lemma c_apply_edit_meta cg e :
  cn (c_apply_edit cg e) = cn cg /\
  cselect (c_apply_edit cg e) = cselect cg /\
  cmode (c_apply_edit cg e) = cmode cg /\
  cfailed (c_apply_edit cg e) = cfailed cg /\
  ctable (c_apply_edit cg e) = ctable cg.
Proof.
  unfold c_apply_edit.
  destruct (Z.eqb (ek e) 0); [destruct (Z.eqb (cinputs cg (Z.to_nat (ei e))) (ea e)); repeat split|].
  destruct (Z.eqb (ek e) 1); [destruct (Bool.eqb (con (cnodes cg (Z.to_nat (ei e)))) (Z.eqb (ea e) 1)); repeat split|].
  destruct (Z.eqb (ek e) 2); [destruct ((Z.eqb (cp0 (cnodes cg (Z.to_nat (ei e)))) (ea e)) && (Z.eqb (cp1 (cnodes cg (Z.to_nat (ei e)))) (eb e))); repeat split|].
  repeat split.
Qed.

Lemma c_apply_edits_meta cg edits :
  cn (c_apply_edits cg edits) = cn cg /\
  cselect (c_apply_edits cg edits) = cselect cg /\
  cmode (c_apply_edits cg edits) = cmode cg /\
  cfailed (c_apply_edits cg edits) = cfailed cg /\
  ctable (c_apply_edits cg edits) = ctable cg.
Proof.
  induction edits as [|e rest IH] in cg |- *; [repeat split|].
  cbn [c_apply_edits].
  destruct (IH (c_apply_edit cg e)) as [H1 [H2 [H3 [H4 H5]]]].
  destruct (c_apply_edit_meta cg e) as [G1 [G2 [G3 [G4 G5]]]].
  repeat split; congruence.
Qed.

Lemma c_apply_edit_preserves_wf cg e :
  c_graph_wf cg ->
  c_validate_edit_rc (cn cg) e = 0 ->
  c_graph_wf (c_apply_edit cg e).
Proof.
  intros Hwf Hv.
  pose proof Hwf as Hwf0. destruct Hwf as [[Hn3 HnM] [[Hm0 Hm2] [Hfail [Hinp [Htab Hnodes]]]]].
  unfold c_validate_edit_rc in Hv.
  destruct ((ei e <? 0) || (Z.of_nat (cn cg) <=? ei e) || (ek e <? 0) || (2 <? ek e)) eqn:Eb; [discriminate|].
  destruct (((Z.eqb (ek e) 0) && ((3 <=? ei e) || (ea e <? 0) || (255 <? ea e))) ||
            ((Z.eqb (ek e) 1) && ((ea e <? 0) || (1 <? ea e))) ||
            ((Z.eqb (ek e) 2) && ((ei e <? 3) || (ea e <? -1) || (eb e <? -1) || (ei e <=? ea e) || (ei e <=? eb e)))) eqn:Ec; [discriminate|].
  apply orb_false_iff in Eb as [Eb Hk2].
  apply orb_false_iff in Eb as [Eb Hk0].
  apply orb_false_iff in Eb as [Hi0 Hin].
  apply Z.ltb_ge in Hi0, Hk0, Hk2. apply Z.leb_gt in Hin.
  apply orb_false_iff in Ec as [Ec Ec2].
  apply orb_false_iff in Ec as [Ec0 Ec1].
  unfold c_apply_edit.
  destruct (Z.eqb (ek e) 0) eqn:Ek0.
  - cbn [andb] in Ec0.
    apply orb_false_iff in Ec0 as [Ec0 Ha255].
    apply orb_false_iff in Ec0 as [Hi3 Ha0].
    apply Z.leb_gt in Hi3. apply Z.ltb_ge in Ha0, Ha255.
    destruct (Z.eqb (cinputs cg (Z.to_nat (ei e))) (ea e)); [exact Hwf0|].
    unfold c_graph_wf. cbn [cn cselect cmode cinputs cfailed ctable cnodes].
    split; [split; [exact Hn3 | exact HnM]|]. split; [split; [exact Hm0 | exact Hm2]|]. split; [exact Hfail|].
    split.
    + intros j Hj. destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [unfold byte_z; lia | apply Hinp; exact Hj].
    + split; [exact Htab|]. intros j Hj. destruct (Nat.eqb_spec j (Z.to_nat (ei e))).
      * subst j. exact (Hnodes (Z.to_nat (ei e)) Hj).
      * exact (Hnodes j Hj).
  - destruct (Z.eqb (ek e) 1) eqn:Ek1.
    + destruct (Bool.eqb (con (cnodes cg (Z.to_nat (ei e)))) (Z.eqb (ea e) 1)); [exact Hwf0|].
      unfold c_graph_wf. cbn [cn cselect cmode cinputs cfailed ctable cnodes].
      split; [split; [exact Hn3 | exact HnM]|]. split; [split; [exact Hm0 | exact Hm2]|]. split; [exact Hfail|]. split; [exact Hinp|]. split; [exact Htab|].
      intros j Hj. destruct (Nat.eqb_spec j (Z.to_nat (ei e))).
      * subst j. exact (Hnodes (Z.to_nat (ei e)) Hj).
      * exact (Hnodes j Hj).
    + destruct (Z.eqb (ek e) 2) eqn:Ek2.
      * cbn [andb] in Ec2.
        apply orb_false_iff in Ec2 as [Ec2 Hbi].
        apply orb_false_iff in Ec2 as [Ec2 Hai].
        apply orb_false_iff in Ec2 as [Ec2 Hb1].
        apply orb_false_iff in Ec2 as [Hi3 Ha1].
        apply Z.ltb_ge in Hi3, Ha1, Hb1. apply Z.leb_gt in Hai, Hbi.
        destruct ((Z.eqb (cp0 (cnodes cg (Z.to_nat (ei e)))) (ea e)) &&
                  (Z.eqb (cp1 (cnodes cg (Z.to_nat (ei e)))) (eb e))); [exact Hwf0|].
        unfold c_graph_wf. cbn [cn cselect cmode cinputs cfailed ctable cnodes].
        split; [split; [exact Hn3 | exact HnM]|]. split; [split; [exact Hm0 | exact Hm2]|]. split; [exact Hfail|]. split; [exact Hinp|]. split; [exact Htab|].
        intros j Hj. destruct (Nat.eqb_spec j (Z.to_nat (ei e))).
        -- subst j. destruct (Hnodes (Z.to_nat (ei e)) Hj) as [Hvj _].
           cbn. split; [exact Hvj | intros _; lia].
        -- exact (Hnodes j Hj).
      * exact Hwf0.
Qed.

Theorem c_apply_edits_preserves_wf cg edits :
  c_graph_wf cg ->
  c_validate_edits_rc (cn cg) edits = 0 ->
  c_graph_wf (c_apply_edits cg edits).
Proof.
  induction edits as [|e rest IH] in cg |- *; [intros Hwf _; exact Hwf|].
  intros Hwf Hv. apply c_validate_edits_cons in Hv. destruct Hv as [He Hrest].
  cbn [c_apply_edits].
  apply IH.
  - apply c_apply_edit_preserves_wf; assumption.
  - destruct (c_apply_edit_meta cg e) as [Hn _]. rewrite Hn. exact Hrest.
Qed.

Lemma c_apply_edit_dirty_mono cg e j :
  cdirty (cnodes cg j) = true ->
  cdirty (cnodes (c_apply_edit cg e) j) = true.
Proof.
  intro Hd. unfold c_apply_edit.
  destruct (Z.eqb (ek e) 0); [destruct (Z.eqb (cinputs cg (Z.to_nat (ei e))) (ea e)); [exact Hd|cbn; destruct (Nat.eqb j (Z.to_nat (ei e))); [reflexivity|exact Hd]]|].
  destruct (Z.eqb (ek e) 1); [destruct (Bool.eqb (con (cnodes cg (Z.to_nat (ei e)))) (Z.eqb (ea e) 1)); [exact Hd|cbn; destruct (Nat.eqb j (Z.to_nat (ei e))); [reflexivity|exact Hd]]|].
  destruct (Z.eqb (ek e) 2); [destruct ((Z.eqb (cp0 (cnodes cg (Z.to_nat (ei e)))) (ea e)) && (Z.eqb (cp1 (cnodes cg (Z.to_nat (ei e)))) (eb e))); [exact Hd|cbn; destruct (Nat.eqb j (Z.to_nat (ei e))); [reflexivity|exact Hd]]|].
  exact Hd.
Qed.

Lemma c_apply_edit_marks_changed cg e j :
  abs_node cg j <> abs_node (c_apply_edit cg e) j ->
  cdirty (cnodes (c_apply_edit cg e) j) = true.
Proof.
  intro Hneq. unfold c_apply_edit in *.
  destruct (Z.eqb (ek e) 0).
  - destruct (Z.eqb (cinputs cg (Z.to_nat (ei e))) (ea e)); [contradiction|].
    cbn [cnodes]. destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [reflexivity|].
    exfalso. apply Hneq. unfold abs_node. cbn.
    replace (Nat.eqb j (Z.to_nat (ei e))) with false by (symmetry; apply Nat.eqb_neq; assumption).
    destruct (Nat.ltb j 3); reflexivity.
  - destruct (Z.eqb (ek e) 1).
    + destruct (Bool.eqb (con (cnodes cg (Z.to_nat (ei e)))) (Z.eqb (ea e) 1)); [contradiction|].
      cbn [cnodes]. destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [reflexivity|].
      exfalso. apply Hneq. unfold abs_node. cbn.
      replace (Nat.eqb j (Z.to_nat (ei e))) with false by (symmetry; apply Nat.eqb_neq; assumption).
      destruct (Nat.ltb j 3); reflexivity.
    + destruct (Z.eqb (ek e) 2).
      * destruct ((Z.eqb (cp0 (cnodes cg (Z.to_nat (ei e)))) (ea e)) &&
                  (Z.eqb (cp1 (cnodes cg (Z.to_nat (ei e)))) (eb e))); [contradiction|].
        cbn [cnodes]. destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [reflexivity|].
        exfalso. apply Hneq. unfold abs_node. cbn.
        replace (Nat.eqb j (Z.to_nat (ei e))) with false by (symmetry; apply Nat.eqb_neq; assumption).
        destruct (Nat.ltb j 3); reflexivity.
      * contradiction.
Qed.

Lemma c_apply_edits_dirty_mono cg edits j :
  cdirty (cnodes cg j) = true ->
  cdirty (cnodes (c_apply_edits cg edits) j) = true.
Proof.
  induction edits as [|e rest IH] in cg |- *; [tauto|].
  intro Hd. cbn [c_apply_edits]. apply IH. apply c_apply_edit_dirty_mono. exact Hd.
Qed.

Theorem c_apply_edits_marks_changed cg edits j :
  abs_node cg j <> abs_node (c_apply_edits cg edits) j ->
  cdirty (cnodes (c_apply_edits cg edits) j) = true.
Proof.
  induction edits as [|e rest IH] in cg |- *; [intro H; contradiction|].
  cbn [c_apply_edits]. intro Hneq.
  assert (Hdec : abs_node cg j = abs_node (c_apply_edit cg e) j \/
                 abs_node cg j <> abs_node (c_apply_edit cg e) j).
  { assert (D : forall a b : node, {a = b} + {a <> b}).
    { decide equality; try apply Bool.bool_dec; try apply N.eq_dec;
      decide equality; apply Nat.eq_dec. }
    destruct (D (abs_node cg j) (abs_node (c_apply_edit cg e) j)); [left|right]; assumption. }
  destruct Hdec as [Heq | Hdiff].
  - apply IH. rewrite <- Heq. exact Hneq.
  - apply c_apply_edits_dirty_mono. apply c_apply_edit_marks_changed. exact Hdiff.
Qed.

Lemma c_apply_edit_preserves_cval cg e j :
  cval (cnodes (c_apply_edit cg e) j) = cval (cnodes cg j).
Proof.
  unfold c_apply_edit.
  destruct (Z.eqb (ek e) 0); [destruct (Z.eqb (cinputs cg (Z.to_nat (ei e))) (ea e)); [reflexivity|cbn; destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [subst; reflexivity|reflexivity]]|].
  destruct (Z.eqb (ek e) 1); [destruct (Bool.eqb (con (cnodes cg (Z.to_nat (ei e)))) (Z.eqb (ea e) 1)); [reflexivity|cbn; destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [subst; reflexivity|reflexivity]]|].
  destruct (Z.eqb (ek e) 2); [destruct ((Z.eqb (cp0 (cnodes cg (Z.to_nat (ei e)))) (ea e)) && (Z.eqb (cp1 (cnodes cg (Z.to_nat (ei e)))) (eb e))); [reflexivity|cbn; destruct (Nat.eqb_spec j (Z.to_nat (ei e))); [subst; reflexivity|reflexivity]]|].
  reflexivity.
Qed.

Lemma c_apply_edits_preserves_cval cg edits j :
  cval (cnodes (c_apply_edits cg edits) j) = cval (cnodes cg j).
Proof.
  induction edits as [|e rest IH] in cg |- *; [reflexivity|].
  cbn [c_apply_edits]. rewrite IH. apply c_apply_edit_preserves_cval.
Qed.

(* ------------------------------------------------------------------------- *)
(* 6. Observable Output Buffer, Selective == Dense, and Admit/Transfer       *)
(* ------------------------------------------------------------------------- *)

Definition c_obs_buffer (vals : nat -> Z) (n : nat) : list Z :=
  map vals (seq 0 n).

Theorem c_selective_pass_matches_dense (cg : c_graph) (o : net)
  (dirty : nat -> bool) (init : nat -> Z) (cache : state) :
  c_graph_wf cg ->
  Propagate.dag (abs_node cg) (cn cg) ->
  Propagate.safe o (abs_node cg) (cn cg) dirty ->
  (forall i, (i < cn cg)%nat -> R_val (init i) (cache i)) ->
  (forall i, (i < cn cg)%nat -> dirty i = false -> cache i = Propagate.dense o (cn cg) i) ->
  forall i, (i < cn cg)%nat ->
    R_val (c_pass cg dirty init (cn cg) i)
          (Propagate.dense (abs_node cg) (cn cg) i).
Proof.
  intros Hwf Hdag Hsafe Hinit Hcache i Hi.
  pose proof (c_pass_refines_propagate cg dirty init cache (cn cg) Hwf ltac:(lia) Hinit i Hi) as Href.
  rewrite (Propagate.selective o (abs_node cg) (cn cg) dirty cache Hdag Hsafe Hcache i Hi) in Href.
  exact Href.
Qed.

(* Connect Admit.admitted directly to the concrete C observable output byte *)
Theorem c_admitted_transfer_refines (n : nat) (z : sample) (q : stage) (i : nat)
  (cg_target : c_graph) (dirty : nat -> bool) (init : nat -> Z) (cache : state) :
  test n z = true ->
  In i (Admit.allowed n q z) ->
  cn cg_target = n ->
  abs_node cg_target = topology (fresh z) ->
  c_graph_wf cg_target ->
  Propagate.dag (abs_node cg_target) n ->
  Propagate.safe (topology (old z)) (abs_node cg_target) n dirty ->
  (forall j, (j < n)%nat -> R_val (init j) (cache j)) ->
  (forall j, (j < n)%nat -> dirty j = false -> cache j = Propagate.dense (topology (old z)) n j) ->
  (i < n)%nat ->
  R_val (c_pass cg_target dirty init n i) (values (old z) i).
Proof.
  intros Htest Hin Hn Habs Hwf Hdag Hsafe Hinit Hcache Hi.
  pose proof (Admit.admitted n z Htest q i Hin) as [[Hcorr _] _].
  unfold Admit.retained, Admit.target in Hcorr. cbn [Admit.obs Admit.slot] in Hcorr.
  rewrite Hcorr. rewrite <- Habs.
  rewrite <- Hn in *.
  apply (c_selective_pass_matches_dense cg_target (topology (old z)) dirty init cache
           Hwf Hdag Hsafe Hinit Hcache i Hi).
Qed.

(* Connect Concrete.joined + Transfer.historical_admission to C execution *)
Theorem c_historical_transfer_refines (z : sample) (q : stage) (i : nat)
  (cg_target : c_graph) (dirty : nat -> bool) (init : nat -> Z) (cache : state) :
  In z Concrete.joined ->
  In i (Admit.allowed size q z) ->
  cn cg_target = size ->
  abs_node cg_target = topology (fresh z) ->
  c_graph_wf cg_target ->
  Propagate.safe (topology (old z)) (abs_node cg_target) size dirty ->
  (forall j, (j < size)%nat -> R_val (init j) (cache j)) ->
  (forall j, (j < size)%nat -> dirty j = false -> cache j = Propagate.dense (topology (old z)) size j) ->
  (i < size)%nat ->
  R_val (c_pass cg_target dirty init size i) (values (old z) i).
Proof.
  intros Hz Hin Hn Habs Hwf Hsafe Hinit Hcache Hi.
  pose proof Concrete.checked_rows as Hrows.
  rewrite forallb_forall in Hrows.
  pose proof (Hrows z Hz) as Htest.
  pose proof (c_graph_wf_implies_dag cg_target Hwf) as Hdag.
  rewrite Hn in Hdag.
  exact (c_admitted_transfer_refines size z q i cg_target dirty init cache
           Htest Hin Hn Habs Hwf Hdag Hsafe Hinit Hcache Hi).
Qed.

Print Assumptions c_op_refines.
Print Assumptions c_sweep_refines.
Print Assumptions c_compute_step_refines.
Print Assumptions c_make_graph_wf.
Print Assumptions c_make_graph_refines_dense.
Print Assumptions c_failed_latch_refuses.
Print Assumptions c_validate_batch_atomic.
Print Assumptions c_apply_edits_preserves_wf.
Print Assumptions c_apply_edits_marks_changed.
Print Assumptions c_selective_pass_matches_dense.
Print Assumptions c_admitted_transfer_refines.
Print Assumptions c_historical_transfer_refines.
