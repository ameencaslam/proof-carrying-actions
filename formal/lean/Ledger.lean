import Init

/-!
A small model of the Proof-Carrying Actions receipt ledger (obligation P8).

The model abstracts a receipt hash as a constructor that stores the schema,
sequence, previous hash and decision structurally. Real SHA-256 is a trusted
primitive outside this model. Under the usual collision-resistance assumption,
changing a covered field changes the receipt hash.
-/

namespace PcaLedger

inductive Hash
  | genesis
  | mk (seq : Nat) (prev : Hash) (decision : Nat)
  deriving DecidableEq, Repr

structure Receipt where
  seq : Nat
  prev : Hash
  decision : Nat
  hash : Hash
  deriving DecidableEq, Repr

def verifyStep (seq : Nat) (prev : Hash) (r : Receipt) : Bool :=
  r.seq == seq && r.prev == prev && r.hash == Hash.mk r.seq r.prev r.decision

def verifyFrom (seq : Nat) (prev : Hash) : List Receipt → Bool
  | [] => true
  | r :: rs => verifyStep seq prev r && verifyFrom (seq + 1) r.hash rs

def verify (rs : List Receipt) : Bool :=
  verifyFrom 1 Hash.genesis rs

def buildFrom (seq : Nat) (prev : Hash) : List Nat → List Receipt
  | [] => []
  | d :: ds =>
    let h := Hash.mk seq prev d
    { seq := seq, prev := prev, decision := d, hash := h } :: buildFrom (seq + 1) h ds

def build (ds : List Nat) : List Receipt :=
  buildFrom 1 Hash.genesis ds

def lastHash (default : Hash) : List Receipt → Hash
  | [] => default
  | r :: rs => lastHash r.hash rs

def appendReceipt (rs : List Receipt) (decision : Nat) : Option (List Receipt) :=
  if verify rs then
    let seq := 1 + rs.length
    let prev := lastHash Hash.genesis rs
    let h := Hash.mk seq prev decision
    some (rs ++ [{ seq := seq, prev := prev, decision := decision, hash := h }])
  else
    none

end PcaLedger
