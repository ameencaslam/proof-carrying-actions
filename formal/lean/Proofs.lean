import Model

namespace Pca

/-! ## P1. Total decision -/

theorem p1_total (p : Policy) (a c : List (String × Value)) :
    ∃ d : Decision, decide p a c = d :=
  ⟨decide p a c, rfl⟩

theorem p1_unique (p : Policy) (a c : List (String × Value))
    (d₁ d₂ : Decision) (h₁ : d₁ = decide p a c) (h₂ : d₂ = decide p a c) :
    d₁ = d₂ := by
  rw [h₁, h₂]

/-! ## P2. Determinism and canonical binding -/

theorem p2_determinism (p : Policy) (a c : List (String × Value)) :
    decide p a c = decide p a c := rfl

theorem p2_extensional {p₁ p₂ : Policy} {a₁ a₂ c₁ c₂ : List (String × Value)}
    (hp : p₁ = p₂) (ha : a₁ = a₂) (hc : c₁ = c₂) :
    decide p₁ a₁ c₁ = decide p₂ a₂ c₂ := by
  rw [hp, ha, hc]

/-! ## Shared list and order lemmas -/

theorem perm_any {α : Type} : ∀ {l₁ l₂ : List α}, l₁.Perm l₂ →
    ∀ (p : α → Bool), l₁.any p = l₂.any p
  | _, _, .nil, _ => rfl
  | _, _, .cons x h, p => by
    simp [List.any_cons, perm_any h p]
  | _, _, .swap x y l, p => by
    simp only [List.any_cons]
    cases p x <;> cases p y <;> simp
  | _, _, .trans h₁ h₂, p => by
    rw [perm_any h₁ p, perm_any h₂ p]

theorem perm_all {α : Type} : ∀ {l₁ l₂ : List α}, l₁.Perm l₂ →
    ∀ (p : α → Bool), l₁.all p = l₂.all p
  | _, _, .nil, _ => rfl
  | _, _, .cons x h, p => by
    simp [List.all_cons, perm_all h p]
  | _, _, .swap x y l, p => by
    simp only [List.all_cons]
    cases p x <;> cases p y <;> simp
  | _, _, .trans h₁ h₂, p => by
    rw [perm_all h₁ p, perm_all h₂ p]

theorem nodup_map_filter {α β : Type} (f : α → β) (p : α → Bool) :
    ∀ {l : List α}, (l.map f).Nodup → ((l.filter p).map f).Nodup
  | [], _ => by simp
  | a :: as, h => by
    rw [List.map_cons, List.nodup_cons] at h
    by_cases hp : p a = true
    · rw [List.filter_cons_of_pos hp, List.map_cons, List.nodup_cons]
      constructor
      · intro hmem
        rw [List.mem_map] at hmem
        rcases hmem with ⟨x, hx, hfx⟩
        rw [List.mem_filter] at hx
        exact h.1 (List.mem_map.mpr ⟨x, hx.1, hfx⟩)
      · exact nodup_map_filter f p h.2
    · rw [List.filter_cons_of_neg hp]
      exact nodup_map_filter f p h.2

theorem idLE_trans (a b c : String)
    (h₁ : idLE a b = true) (h₂ : idLE b c = true) : idLE a c = true := by
  unfold idLE at *
  rw [decide_eq_true_eq] at h₁ h₂ ⊢
  exact Std.le_trans h₁ h₂

theorem idLE_total (a b : String) : (idLE a b || idLE b a) = true := by
  rcases Std.le_total (a := a) (b := b) with h | h
  · simp [idLE, h]
  · have hb : idLE b a = true := by
      unfold idLE
      exact decide_eq_true h
    simp [hb]

theorem min?_perm {l₁ l₂ : List String} (h : l₁.Perm l₂) :
    l₁.min? = l₂.min? := by
  cases h₁ : l₁.min? with
  | none =>
    have hl₁ : l₁ = [] := List.min?_eq_none_iff.mp h₁
    have hlen : l₂.length = 0 := by
      rw [← h.length_eq, hl₁]
      rfl
    have hl₂ : l₂ = [] := List.length_eq_zero_iff.mp hlen
    subst hl₂
    rfl
  | some a =>
    have hp := (List.min?_eq_some_iff (xs := l₁)).mp h₁
    have hmem : a ∈ l₂ := (List.Perm.mem_iff h).mp hp.1
    have hle : ∀ b, b ∈ l₂ → a ≤ b := by
      intro b hb
      exact hp.2 b ((List.Perm.mem_iff h).mpr hb)
    exact ((List.min?_eq_some_iff (xs := l₂)).mpr ⟨hmem, hle⟩).symm

theorem pairwise_head_le {a : String} {l : List String}
    (h : List.Pairwise (fun x y => idLE x y = true) (a :: l)) :
    ∀ b, b ∈ a :: l → a ≤ b := by
  intro b hb
  rw [List.pairwise_cons] at h
  rcases List.mem_cons.mp hb with heq | hmem
  · rw [heq]
    exact Std.le_refl a
  · have hle := h.1 b hmem
    unfold idLE at hle
    exact of_decide_eq_true hle

theorem sorted_nodup_perm_eq : ∀ {l₁ l₂ : List String},
    List.Pairwise (fun x y => idLE x y = true) l₁ →
    List.Pairwise (fun x y => idLE x y = true) l₂ →
    l₁.Nodup → l₂.Nodup → l₁.Perm l₂ → l₁ = l₂
  | [], l₂, _, _, _, _, hp => by
    cases l₂ with
    | nil => rfl
    | cons b bs =>
      have hb : b ∈ ([] : List String) := (List.Perm.mem_iff hp).mpr (by simp)
      simp at hb
  | a :: as, [], _, _, _, _, hp => by
    have ha : a ∈ ([] : List String) := (List.Perm.mem_iff hp).mp (by simp)
    simp at ha
  | a :: as, b :: bs, hs₁, hs₂, hn₁, hn₂, hp => by
    have hb_in : b ∈ a :: as := (List.Perm.mem_iff hp).mpr (by simp)
    have ha_in : a ∈ b :: bs := (List.Perm.mem_iff hp).mp (by simp)
    have hab : a ≤ b := pairwise_head_le hs₁ b hb_in
    have hba : b ≤ a := pairwise_head_le hs₂ a ha_in
    have heq : a = b := Std.le_antisymm hab hba
    subst heq
    have hp_tail : as.Perm bs := List.Perm.cons_inv hp
    rw [List.pairwise_cons] at hs₁ hs₂
    rw [List.nodup_cons] at hn₁ hn₂
    have htail := sorted_nodup_perm_eq hs₁.2 hs₂.2 hn₁.2 hn₂.2 hp_tail
    rw [htail]

theorem rule_eq_of_id_eq : ∀ {l : List Rule},
    (l.map Rule.id).Nodup →
    ∀ {r₁ r₂ : Rule}, r₁ ∈ l → r₂ ∈ l → r₁.id = r₂.id → r₁ = r₂
  | [], _, _, _, h₁, _, _ => by simp at h₁
  | x :: xs, hnodup, r₁, r₂, h₁, h₂, hid => by
    rw [List.map_cons, List.nodup_cons] at hnodup
    rcases List.mem_cons.mp h₁ with hx₁ | h₁'
    · rcases List.mem_cons.mp h₂ with hx₂ | h₂'
      · exact hx₁.trans hx₂.symm
      · have hx : Rule.id x ∈ xs.map Rule.id := by
          refine List.mem_map.mpr ⟨r₂, h₂', ?_⟩
          rw [← hid, hx₁]
        exact False.elim (hnodup.1 hx)
    · rcases List.mem_cons.mp h₂ with hx₂ | h₂'
      · have hx : Rule.id x ∈ xs.map Rule.id := by
          refine List.mem_map.mpr ⟨r₁, h₁', ?_⟩
          rw [hid, hx₂]
        exact False.elim (hnodup.1 hx)
      · exact rule_eq_of_id_eq hnodup.2 h₁' h₂' hid

/-! ## P4. Precedence -/

theorem p4_deny_of_any (p : Policy) (m : List Rule)
    (h : m.any (fun r => r.effect = .deny) = true) :
    winningEffect p m = .deny := by
  simp [winningEffect, h]

theorem p4_ask_of_any (p : Policy) (m : List Rule)
    (hdeny : m.any (fun r => r.effect = .deny) = false)
    (hask : m.any (fun r => r.effect = .ask) = true) :
    winningEffect p m = .ask := by
  simp [winningEffect, hdeny, hask]

theorem p4_allow_of_any (p : Policy) (m : List Rule)
    (hdeny : m.any (fun r => r.effect = .deny) = false)
    (hask : m.any (fun r => r.effect = .ask) = false)
    (hallow : m.any (fun r => r.effect = .allow) = true) :
    winningEffect p m = .allow := by
  simp [winningEffect, hdeny, hask, hallow]

theorem p4_default_of_empty (p : Policy) (m : List Rule) (hm : m = []) :
    winningEffect p m = p.default := by
  subst hm
  rfl

theorem p4_precedence (p : Policy) (a c : List (String × Value)) :
    let m := matchedRules p a c
    let d := decide p a c
    (m.any (fun r => r.effect = .deny) = true → d.effect = .deny) ∧
    (m.any (fun r => r.effect = .deny) = false →
      m.any (fun r => r.effect = .ask) = true → d.effect = .ask) ∧
    (m.any (fun r => r.effect = .deny) = false →
      m.any (fun r => r.effect = .ask) = false →
      m.any (fun r => r.effect = .allow) = true → d.effect = .allow) ∧
    (m = [] → d.effect = p.default) := by
  intro m d
  constructor
  · intro h
    exact p4_deny_of_any p m h
  constructor
  · intro hdeny hask
    exact p4_ask_of_any p m hdeny hask
  constructor
  · intro hdeny hask hallow
    exact p4_allow_of_any p m hdeny hask hallow
  · intro hm
    exact p4_default_of_empty p m hm

/-! ## P5. Rule provenance -/

theorem mem_matchedRules (p : Policy) (a c : List (String × Value)) (r : Rule) :
    r ∈ matchedRules p a c ↔ r ∈ p.rules ∧ ruleMatches r a c = true := by
  simp [matchedRules, List.mem_filter]

theorem effect_eq_winningEffect (p : Policy) (a c : List (String × Value)) :
    (decide p a c).effect = winningEffect p (matchedRules p a c) := by
  rfl

theorem mem_winners (m : List Rule) (eff : Effect) (r : Rule) :
    r ∈ winners m eff ↔ r ∈ m ∧ r.effect = eff := by
  simp [winners, List.mem_filter]

theorem exists_winner_of_ne_nil (p : Policy) (m : List Rule) (hm : m ≠ []) :
    ∃ r, r ∈ m ∧ r.effect = winningEffect p m := by
  by_cases hd : m.any (fun r => r.effect = .deny) = true
  · have he : winningEffect p m = .deny := by simp [winningEffect, hd]
    rw [he]
    rcases List.any_eq_true.mp hd with ⟨r, hr, hre⟩
    exact ⟨r, hr, by simpa using hre⟩
  · have hdf : m.any (fun r => r.effect = .deny) = false := by
      cases h : m.any (fun r => r.effect = .deny) <;> simp_all
    by_cases ha : m.any (fun r => r.effect = .ask) = true
    · have he : winningEffect p m = .ask := by simp [winningEffect, hdf, ha]
      rw [he]
      rcases List.any_eq_true.mp ha with ⟨r, hr, hre⟩
      exact ⟨r, hr, by simpa using hre⟩
    · have haf : m.any (fun r => r.effect = .ask) = false := by
        cases h : m.any (fun r => r.effect = .ask) <;> simp_all
      by_cases hall : m.any (fun r => r.effect = .allow) = true
      · have he : winningEffect p m = .allow := by simp [winningEffect, hdf, haf, hall]
        rw [he]
        rcases List.any_eq_true.mp hall with ⟨r, hr, hre⟩
        exact ⟨r, hr, by simpa using hre⟩
      · have hallf : m.any (fun r => r.effect = .allow) = false := by
          cases h : m.any (fun r => r.effect = .allow) <;> simp_all
        have he : winningEffect p m = p.default := by
          simp [winningEffect, hdf, haf, hallf]
        rw [he]
        have hd' := List.any_eq_false.mp hdf
        have ha' := List.any_eq_false.mp haf
        have hall' := List.any_eq_false.mp hallf
        cases m with
        | nil => exact False.elim (hm rfl)
        | cons r rs =>
          have hmem : r ∈ r :: rs := by simp
          cases hr : r.effect with
          | deny =>
            have := hd' r hmem
            simp [hr] at this
          | ask =>
            have := ha' r hmem
            simp [hr] at this
          | allow =>
            have := hall' r hmem
            simp [hr] at this

theorem winners_ne_nil (p : Policy) (m : List Rule) (hm : m ≠ []) :
    winners m (winningEffect p m) ≠ [] := by
  rcases exists_winner_of_ne_nil p m hm with ⟨r, hrm, hre⟩
  intro hnil
  have hmem : r ∈ winners m (winningEffect p m) :=
    (mem_winners m (winningEffect p m) r).mpr ⟨hrm, hre⟩
  rw [hnil] at hmem
  exact List.not_mem_nil hmem

theorem winningId?_some_of_ne_nil (p : Policy) (m : List Rule) (hm : m ≠ []) :
    ∃ id, winningId? m (winningEffect p m) = some id := by
  unfold winningId?
  have hw := winners_ne_nil p m hm
  cases hlist : winners m (winningEffect p m) with
  | nil => exact False.elim (hw hlist)
  | cons w ws =>
    cases hmin : (List.map Rule.id (w :: ws)).min? with
    | none =>
      have hnil := List.min?_eq_none_iff.mp hmin
      simp at hnil
    | some id => exact ⟨id, rfl⟩

theorem find?_mem {α : Type} {p : α → Bool} :
    ∀ {l : List α} {y : α}, l.find? p = some y → y ∈ l
  | [], y, h => by simp [List.find?] at h
  | a :: as, y, h => by
    by_cases hp : p a = true
    · have h' : (a :: as).find? p = some a := by simp [List.find?, hp]
      rw [h'] at h
      injection h with hy
      subst hy
      simp
    · have h' : (a :: as).find? p = as.find? p := by simp [List.find?, hp]
      rw [h'] at h
      exact List.mem_cons_of_mem a (find?_mem h)

theorem exists_find?_of_mem {α : Type} {p : α → Bool} {l : List α} {x : α}
    (hx : x ∈ l) (hp : p x = true) :
    ∃ y, l.find? p = some y := by
  have his : (l.find? p).isSome = true :=
    List.find?_isSome.mpr ⟨x, hx, hp⟩
  cases h : l.find? p with
  | none => simp [h] at his
  | some y => exact ⟨y, rfl⟩

theorem p5_matched_rules_exact (p : Policy) (a c : List (String × Value)) :
    (decide p a c).matchedRules =
      ((matchedRules p a c).map Rule.id).mergeSort idLE := by
  rfl

theorem p5_matched_rules_mem (p : Policy) (a c : List (String × Value)) (x : String) :
    x ∈ (decide p a c).matchedRules ↔
      ∃ r, r ∈ matchedRules p a c ∧ r.id = x := by
  simp [decide, List.mem_mergeSort, List.mem_map]

theorem p5_matched_rules_sorted (p : Policy) (a c : List (String × Value)) :
    List.Pairwise (fun x y => idLE x y = true) (decide p a c).matchedRules := by
  simpa [decide] using
    List.pairwise_mergeSort (le := idLE) idLE_trans idLE_total
      ((matchedRules p a c).map Rule.id)

theorem p5_matched_rules_nodup (p : Policy) (a c : List (String × Value))
    (huniq : (p.rules.map Rule.id).Nodup) :
    (decide p a c).matchedRules.Nodup := by
  have hmap : ((matchedRules p a c).map Rule.id).Nodup :=
    nodup_map_filter Rule.id (fun r => ruleMatches r a c) huniq
  have hperm := List.mergeSort_perm ((matchedRules p a c).map Rule.id) idLE
  simpa [decide] using List.Nodup.perm hmap hperm.symm

theorem p5_empty (p : Policy) (a c : List (String × Value))
    (hm : matchedRules p a c = []) :
    (decide p a c).rule = none ∧
    (decide p a c).reason = defaultReason ∧
    (decide p a c).matchedRules = [] := by
  simp [decide, hm, winningId?, winners]

theorem p5_winning_rule (p : Policy) (a c : List (String × Value))
    (hm : matchedRules p a c ≠ []) :
    ∃ r, r ∈ matchedRules p a c ∧
         r.effect = (decide p a c).effect ∧
         (decide p a c).rule = some r.id ∧
         (decide p a c).reason = r.reason ∧
         ∀ s, s ∈ matchedRules p a c → s.effect = r.effect → r.id ≤ s.id := by
  have hdecEff : (decide p a c).effect = winningEffect p (matchedRules p a c) := rfl
  rcases winningId?_some_of_ne_nil p (matchedRules p a c) hm with ⟨id, hid⟩
  have hidmem : id ∈ (winners (matchedRules p a c)
      (winningEffect p (matchedRules p a c))).map Rule.id :=
    List.min?_mem hid
  rcases List.mem_map.mp hidmem with ⟨r, hrw, hrid⟩
  have hpred : (fun y : Rule => y.id == id) r = true := by
    simp [hrid]
  rcases exists_find?_of_mem (p := fun y : Rule => y.id == id) hrw hpred with ⟨w, hwfind⟩
  have hwmem : w ∈ winners (matchedRules p a c) (winningEffect p (matchedRules p a c)) :=
    find?_mem hwfind
  have hw : w ∈ matchedRules p a c ∧
      w.effect = winningEffect p (matchedRules p a c) :=
    (mem_winners (matchedRules p a c) (winningEffect p (matchedRules p a c)) w).mp hwmem
  have hwpred : (w.id == id) = true :=
    List.find?_some (p := fun y : Rule => y.id == id) (a := w) hwfind
  have hwid : w.id = id := by
    simpa using hwpred
  have hmin : ∀ b, b ∈ (winners (matchedRules p a c)
      (winningEffect p (matchedRules p a c))).map Rule.id → id ≤ b :=
    ((List.min?_eq_some_iff (xs := (winners (matchedRules p a c)
      (winningEffect p (matchedRules p a c))).map Rule.id)).mp hid).2
  have hsmall : ∀ s, s ∈ matchedRules p a c →
      s.effect = winningEffect p (matchedRules p a c) → w.id ≤ s.id := by
    intro s hsm hse
    have hsmap : s.id ∈ (winners (matchedRules p a c)
        (winningEffect p (matchedRules p a c))).map Rule.id :=
      List.mem_map.mpr ⟨s,
        (mem_winners (matchedRules p a c) (winningEffect p (matchedRules p a c)) s).mpr
          ⟨hsm, hse⟩, rfl⟩
    rw [hwid]
    exact hmin s.id hsmap
  have hwr : winningReason (matchedRules p a c)
      (winningEffect p (matchedRules p a c)) = some w.reason := by
    unfold winningReason
    rw [hid]
    dsimp only
    rw [hwfind]
  have hreason : (decide p a c).reason = w.reason := by
    dsimp [decide]
    split
    · rename_i hnil
      exact False.elim (hm hnil)
    · simp [hwr]
  refine ⟨w, hw.1, ?_, ?_, hreason, ?_⟩
  · rw [hdecEff, hw.2]
  · rw [hwid]
    exact hid
  · intro s hs hse
    exact hsmall s hs (hse.trans hw.2)

/-! ## P3. Rule-order invariance -/

theorem p3_rule_order_invariance (p q : Policy)
    (a c : List (String × Value))
    (hperm : q.rules.Perm p.rules)
    (hdefault : q.default = p.default)
    (huniq : (p.rules.map Rule.id).Nodup) :
    (decide q a c).effect = (decide p a c).effect ∧
    (decide q a c).reason = (decide p a c).reason ∧
    (decide q a c).rule = (decide p a c).rule ∧
    (decide q a c).matchedRules = (decide p a c).matchedRules := by
  have hmatched : (matchedRules q a c).Perm (matchedRules p a c) := by
    unfold matchedRules
    exact List.Perm.filter (fun r => ruleMatches r a c) hperm
  have huniqQ : (q.rules.map Rule.id).Nodup := by
    have hmap : (q.rules.map Rule.id).Perm (p.rules.map Rule.id) :=
      List.Perm.map Rule.id hperm
    exact List.Nodup.perm huniq hmap.symm
  have heff : winningEffect q (matchedRules q a c) =
      winningEffect p (matchedRules p a c) := by
    have hd := perm_any hmatched (fun r => r.effect = .deny)
    have ha := perm_any hmatched (fun r => r.effect = .ask)
    have hall := perm_any hmatched (fun r => r.effect = .allow)
    simp [winningEffect, hd, ha, hall, hdefault]
  have heffDec : (decide q a c).effect = (decide p a c).effect := by
    simpa [decide] using heff
  have hmatchedIds : (decide q a c).matchedRules = (decide p a c).matchedRules := by
    let idsQ := (matchedRules q a c).map Rule.id
    let idsP := (matchedRules p a c).map Rule.id
    have hmapPerm : idsQ.Perm idsP := List.Perm.map Rule.id hmatched
    have hsortQ : List.Pairwise (fun x y => idLE x y = true) (idsQ.mergeSort idLE) :=
      List.pairwise_mergeSort (le := idLE) idLE_trans idLE_total idsQ
    have hsortP : List.Pairwise (fun x y => idLE x y = true) (idsP.mergeSort idLE) :=
      List.pairwise_mergeSort (le := idLE) idLE_trans idLE_total idsP
    have hnodupQ : idsQ.Nodup :=
      nodup_map_filter Rule.id (fun r => ruleMatches r a c) huniqQ
    have hnodupP : idsP.Nodup :=
      nodup_map_filter Rule.id (fun r => ruleMatches r a c) huniq
    have hnodupSortedQ : (idsQ.mergeSort idLE).Nodup :=
      List.Nodup.perm hnodupQ (List.mergeSort_perm idsQ idLE).symm
    have hnodupSortedP : (idsP.mergeSort idLE).Nodup :=
      List.Nodup.perm hnodupP (List.mergeSort_perm idsP idLE).symm
    have hpermSorted : (idsQ.mergeSort idLE).Perm (idsP.mergeSort idLE) :=
      (List.mergeSort_perm idsQ idLE).trans
        (hmapPerm.trans (List.mergeSort_perm idsP idLE).symm)
    have hEq := sorted_nodup_perm_eq hsortQ hsortP hnodupSortedQ hnodupSortedP hpermSorted
    simpa [decide, idsQ, idsP] using hEq
  have hruleReason :
      (decide q a c).reason = (decide p a c).reason ∧
      (decide q a c).rule = (decide p a c).rule := by
    by_cases hqEmpty : matchedRules q a c = []
    · have hpEmpty : matchedRules p a c = [] := by
        have hlen : (matchedRules p a c).length = 0 := by
          rw [← hmatched.length_eq, hqEmpty]
          rfl
        exact List.length_eq_zero_iff.mp hlen
      have hqSpec := p5_empty q a c hqEmpty
      have hpSpec := p5_empty p a c hpEmpty
      constructor
      · rw [hqSpec.2.1, hpSpec.2.1]
      · rw [hqSpec.1, hpSpec.1]
    · have hpEmpty : matchedRules p a c = [] → False := by
        intro hp0
        apply hqEmpty
        have hlen : (matchedRules q a c).length = 0 := by
          rw [hmatched.length_eq, hp0]
          rfl
        exact List.length_eq_zero_iff.mp hlen
      have hpNe : matchedRules p a c ≠ [] := fun hp0 => hpEmpty hp0
      rcases p5_winning_rule q a c hqEmpty with
        ⟨rq, hqmem, hqeff, hqrule, hqreason, hqmin⟩
      rcases p5_winning_rule p a c hpNe with
        ⟨rp, hpmem, hpeff, hprule, hpreason, hpmin⟩
      have hrq_eff_rp : rq.effect = rp.effect :=
        (hqeff.trans heffDec).trans hpeff.symm
      have hrq_mem_p : rq ∈ matchedRules p a c :=
        (List.Perm.mem_iff hmatched).mp hqmem
      have hrp_mem_q : rp ∈ matchedRules q a c :=
        (List.Perm.mem_iff hmatched).mpr hpmem
      have hle₁ : rp.id ≤ rq.id :=
        hpmin rq hrq_mem_p hrq_eff_rp
      have hle₂ : rq.id ≤ rp.id :=
        hqmin rp hrp_mem_q hrq_eff_rp.symm
      have hidEq : rq.id = rp.id :=
        (Std.le_antisymm hle₁ hle₂).symm
      have hqNodup : ((matchedRules q a c).map Rule.id).Nodup :=
        nodup_map_filter Rule.id (fun r => ruleMatches r a c) huniqQ
      have hrEq : rq = rp := rule_eq_of_id_eq hqNodup hqmem hrp_mem_q hidEq
      constructor
      · rw [hqreason, hpreason, hrEq]
      · rw [hqrule, hprule, hidEq]
  exact ⟨heffDec, hruleReason.1, hruleReason.2, hmatchedIds⟩

/-! ## P6. Type safety -/

theorem p6_not_inverts (field : Option Value) (c : Condition) :
    evalOp field (.not c) = !evalCondition field c := by
  simp [evalOp]

theorem p6_bool_int_distinct (b : Bool) (n : Int) :
    valueEq (.bool b) (.int n) = false := by
  simp [valueEq, valueSize, valueEqFuel]

theorem p6_int_bool_distinct (n : Int) (b : Bool) :
    valueEq (.int n) (.bool b) = false := by
  simp [valueEq, valueSize, valueEqFuel]

theorem p6_exists_null_present :
    evalOp (some .null) (.exists true) = true ∧
    evalOp (some .null) (.exists false) = false := by
  simp [evalOp]

theorem p6_missing_ops (v : Value) (n : Int) (xs : List Value) (s : String) :
    evalOp none (.eq v) = false ∧
    evalOp none (.ne v) = false ∧
    evalOp none (.in xs) = false ∧
    evalOp none (.not_in xs) = false ∧
    evalOp none (.contains v) = false ∧
    evalOp none (.not_contains v) = false ∧
    evalOp none (.contains_any xs) = false ∧
    evalOp none (.contains_all xs) = false ∧
    evalOp none (.starts_with s) = false ∧
    evalOp none (.ends_with s) = false ∧
    evalOp none (.exists true) = false ∧
    evalOp none (.exists false) = true ∧
    evalOp none (.gt n) = false ∧
    evalOp none (.gte n) = false ∧
    evalOp none (.lt n) = false ∧
    evalOp none (.lte n) = false := by
  simp [evalOp, valueGt, valueGte, valueLt, valueLte]

theorem p6_missing_not_of_fails (c : Condition)
    (h : evalCondition none c = false) :
    evalOp none (.not c) = true := by
  rw [p6_not_inverts, h]
  rfl

theorem p6_numeric_rejects_non_int (v : Value) (n : Int)
    (hv : ∀ m : Int, v ≠ .int m) :
    evalOp (some v) (.gt n) = false ∧
    evalOp (some v) (.gte n) = false ∧
    evalOp (some v) (.lt n) = false ∧
    evalOp (some v) (.lte n) = false := by
  cases v with
  | int m => exact False.elim (hv m rfl)
  | null => simp [evalOp, valueGt, valueGte, valueLt, valueLte]
  | bool b => simp [evalOp, valueGt, valueGte, valueLt, valueLte]
  | str s => simp [evalOp, valueGt, valueGte, valueLt, valueLte]
  | arr xs => simp [evalOp, valueGt, valueGte, valueLt, valueLte]
  | obj fs => simp [evalOp, valueGt, valueGte, valueLt, valueLte]

/-! ## P7. Approval binding -/

theorem p7_ask_binding (p : Policy) (a c : List (String × Value))
    (h : (decide p a c).effect = .ask) :
    (decide p a c).approvalRequest =
      some (Digest.approval (Digest.action a) (Digest.context c) (Digest.policy p)) := by
  have heff : winningEffect p (matchedRules p a c) = .ask := by
    simpa [decide] using h
  simp [decide, approvalRequestFor, heff]

theorem p7_non_ask (p : Policy) (a c : List (String × Value))
    (h : (decide p a c).effect ≠ .ask) :
    (decide p a c).approvalRequest = none := by
  cases (decide p a c).effect <;> simp [decide, approvalRequestFor] at h ⊢

theorem p7_binding_injective (p₁ p₂ : Policy)
    (a₁ a₂ c₁ c₂ : List (String × Value))
    (h : approvalRequestFor .ask p₁ a₁ c₁ = approvalRequestFor .ask p₂ a₂ c₂) :
    a₁ = a₂ ∧ c₁ = c₂ ∧ p₁ = p₂ := by
  simp only [approvalRequestFor, Option.some.injEq] at h
  cases h
  exact ⟨rfl, rfl, rfl⟩

end Pca
