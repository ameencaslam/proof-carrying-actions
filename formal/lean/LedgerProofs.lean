import Ledger

namespace PcaLedger

/-! ## Valid chains and append -/

theorem verifyFrom_buildFrom (seq : Nat) (prev : Hash) (ds : List Nat) :
    verifyFrom seq prev (buildFrom seq prev ds) = true := by
  induction ds generalizing seq prev with
  | nil => rfl
  | cons d ds ih =>
    simp [buildFrom, verifyFrom, verifyStep, ih]

theorem verify_build (ds : List Nat) : verify (build ds) = true :=
  verifyFrom_buildFrom 1 Hash.genesis ds

theorem lastHash_append_one (default : Hash) (rs : List Receipt) (r : Receipt) :
    lastHash default (rs ++ [r]) = r.hash := by
  induction rs generalizing default with
  | nil => rfl
  | cons x xs ih => simp [lastHash, ih]

theorem verifyFrom_append_one (seq : Nat) (prev : Hash) (rs : List Receipt) (r : Receipt)
    (hv : verifyFrom seq prev rs = true)
    (hstep : verifyStep (seq + rs.length) (lastHash prev rs) r = true) :
    verifyFrom seq prev (rs ++ [r]) = true := by
  induction rs generalizing seq prev with
  | nil =>
    simpa [verifyFrom, lastHash] using hstep
  | cons x xs ih =>
    simp only [verifyFrom, Bool.and_eq_true] at hv
    rcases hv with ⟨hx, htail⟩
    have hstep' : verifyStep ((seq + 1) + xs.length) (lastHash x.hash xs) r = true := by
      simp only [List.length_cons, lastHash] at hstep
      have hlen : seq + (xs.length + 1) = (seq + 1) + xs.length := by omega
      rwa [hlen] at hstep
    have happ := ih (seq + 1) x.hash htail hstep'
    simp [verifyFrom, hx, happ]

theorem append_refuses_invalid (rs : List Receipt) (d : Nat)
    (h : verify rs = false) : appendReceipt rs d = none := by
  simp [appendReceipt, h]

theorem append_extends_build (ds : List Nat) (d : Nat) :
    ∃ rs', appendReceipt (build ds) d = some rs' ∧ verify rs' = true := by
  let r : Receipt :=
    { seq := 1 + (build ds).length,
      prev := lastHash Hash.genesis (build ds),
      decision := d,
      hash := Hash.mk (1 + (build ds).length) (lastHash Hash.genesis (build ds)) d }
  have ha : appendReceipt (build ds) d = some (build ds ++ [r]) := by
    simp [appendReceipt, verify_build, r]
  refine ⟨build ds ++ [r], ha, ?_⟩
  have hstep : verifyStep (1 + (build ds).length) (lastHash Hash.genesis (build ds)) r = true := by
    simp [verifyStep, r]
  have hv := verifyFrom_buildFrom 1 Hash.genesis ds
  have h := verifyFrom_append_one 1 Hash.genesis (build ds) r hv hstep
  simpa [verify] using h

/-! ## Step-level tamper detection -/

theorem verifyStep_change_decision (seq : Nat) (prev : Hash) (r : Receipt) (d : Nat)
    (h : verifyStep seq prev r = true) (hd : d ≠ r.decision) :
    verifyStep seq prev { r with decision := d } = false := by
  simp only [verifyStep, Bool.and_eq_true, beq_iff_eq] at h
  have hseq : r.seq = seq := h.1.1
  have hprev : r.prev = prev := h.1.2
  have hhash : r.hash = Hash.mk r.seq r.prev r.decision := h.2
  rw [verifyStep]
  simp [hseq, hprev, hhash]
  intro hd'
  exact hd hd'.symm

theorem verifyStep_change_seq (seq : Nat) (s' : Nat) (prev : Hash) (r : Receipt)
    (h : verifyStep seq prev r = true) (hs : s' ≠ r.seq) :
    verifyStep seq prev { r with seq := s' } = false := by
  simp only [verifyStep, Bool.and_eq_true, beq_iff_eq] at h
  have hseq : r.seq = seq := h.1.1
  rw [verifyStep]
  simp
  intro hs' _ _
  exact hs (hs'.trans hseq.symm)

theorem verifyStep_change_prev (seq : Nat) (prev p' : Hash) (r : Receipt)
    (h : verifyStep seq prev r = true) (hp : p' ≠ r.prev) :
    verifyStep seq prev { r with prev := p' } = false := by
  simp only [verifyStep, Bool.and_eq_true, beq_iff_eq] at h
  have hprev : r.prev = prev := h.1.2
  rw [verifyStep]
  simp
  intro _ hp' _
  exact hp (hp'.trans hprev.symm)

theorem verifyStep_change_hash (seq : Nat) (prev : Hash) (r : Receipt) (h' : Hash)
    (h : verifyStep seq prev r = true) (hh : h' ≠ r.hash) :
    verifyStep seq prev { r with hash := h' } = false := by
  simp only [verifyStep, Bool.and_eq_true, beq_iff_eq] at h
  have hhash : r.hash = Hash.mk r.seq r.prev r.decision := h.2
  rw [verifyStep]
  simp
  intro _ _ hh'
  exact hh (hh'.trans hhash.symm)

/-! ## Chain-level tamper detection -/

def nthReceipt? : List Receipt → Nat → Option Receipt
  | [], _ => none
  | r :: _, 0 => some r
  | _ :: rs, n + 1 => nthReceipt? rs n

def modifyAt : Nat → (Receipt → Receipt) → List Receipt → List Receipt
  | _, _, [] => []
  | 0, f, r :: rs => f r :: rs
  | n + 1, f, r :: rs => r :: modifyAt n f rs

theorem verifyFrom_modifyAt_false :
    ∀ (n : Nat) (seq : Nat) (prev : Hash) (rs : List Receipt)
      (f : Receipt → Receipt),
      verifyFrom seq prev rs = true →
      (∃ r, nthReceipt? rs n = some r) →
      (∀ r s p, nthReceipt? rs n = some r → verifyStep s p r = true →
        verifyStep s p (f r) = false) →
      verifyFrom seq prev (modifyAt n f rs) = false := by
  intro n
  induction n with
  | zero =>
    intro seq prev rs f hv hex hbad
    cases rs with
    | nil =>
      rcases hex with ⟨r, hr⟩
      simp [nthReceipt?] at hr
    | cons r rs =>
      simp only [verifyFrom, Bool.and_eq_true] at hv
      have hstep := hv.1
      have hf : verifyStep seq prev (f r) = false := by
        apply hbad r seq prev
        · rfl
        · exact hstep
      simp [modifyAt, verifyFrom, hf]
  | succ n ih =>
    intro seq prev rs f hv hex hbad
    cases rs with
    | nil =>
      rcases hex with ⟨r, hr⟩
      simp [nthReceipt?] at hr
    | cons r rs =>
      simp only [verifyFrom, Bool.and_eq_true] at hv
      rcases hv with ⟨hstep, htail⟩
      rcases hex with ⟨target, htarget⟩
      have htarget' : nthReceipt? rs n = some target := by
        simpa [nthReceipt?] using htarget
      have htailBad : verifyFrom (seq + 1) r.hash (modifyAt n f rs) = false := by
        apply ih (seq + 1) r.hash rs f htail ⟨target, htarget'⟩
        intro t s p ht hs
        apply hbad t s p
        · simpa [nthReceipt?] using ht
        · exact hs
      simp [modifyAt, verifyFrom, hstep, htailBad]

theorem verify_modifyAt_false (n : Nat) (rs : List Receipt) (f : Receipt → Receipt)
    (hv : verify rs = true) (hex : ∃ r, nthReceipt? rs n = some r)
    (hbad : ∀ r s p, nthReceipt? rs n = some r → verifyStep s p r = true →
      verifyStep s p (f r) = false) :
    verify (modifyAt n f rs) = false :=
  verifyFrom_modifyAt_false n 1 Hash.genesis rs f hv hex hbad

theorem verify_rejects_changed_decision (n : Nat) (rs : List Receipt) (d : Nat)
    (hv : verify rs = true) (hex : ∃ r, nthReceipt? rs n = some r)
    (hneq : ∀ r, nthReceipt? rs n = some r → d ≠ r.decision) :
    verify (modifyAt n (fun r => { r with decision := d }) rs) = false := by
  apply verify_modifyAt_false n rs _ hv hex
  intro r s p hr hstep
  exact verifyStep_change_decision s p r d hstep (hneq r hr)

theorem verify_rejects_changed_seq (n : Nat) (rs : List Receipt) (s' : Nat)
    (hv : verify rs = true) (hex : ∃ r, nthReceipt? rs n = some r)
    (hneq : ∀ r, nthReceipt? rs n = some r → s' ≠ r.seq) :
    verify (modifyAt n (fun r => { r with seq := s' }) rs) = false := by
  apply verify_modifyAt_false n rs _ hv hex
  intro r s p hr hstep
  exact verifyStep_change_seq s s' p r hstep (hneq r hr)

theorem verify_rejects_changed_prev (n : Nat) (rs : List Receipt) (p' : Hash)
    (hv : verify rs = true) (hex : ∃ r, nthReceipt? rs n = some r)
    (hneq : ∀ r, nthReceipt? rs n = some r → p' ≠ r.prev) :
    verify (modifyAt n (fun r => { r with prev := p' }) rs) = false := by
  apply verify_modifyAt_false n rs _ hv hex
  intro r s p hr hstep
  exact verifyStep_change_prev s p p' r hstep (hneq r hr)

theorem verify_rejects_changed_hash (n : Nat) (rs : List Receipt) (h' : Hash)
    (hv : verify rs = true) (hex : ∃ r, nthReceipt? rs n = some r)
    (hneq : ∀ r, nthReceipt? rs n = some r → h' ≠ r.hash) :
    verify (modifyAt n (fun r => { r with hash := h' }) rs) = false := by
  apply verify_modifyAt_false n rs _ hv hex
  intro r s p hr hstep
  exact verifyStep_change_hash s p r h' hstep (hneq r hr)

end PcaLedger
