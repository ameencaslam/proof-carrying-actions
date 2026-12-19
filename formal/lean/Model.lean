import Init

set_option linter.unusedVariables false

namespace Pca

/-!
A small typed model of the Proof-Carrying Actions decision core.

The model covers parsed policy, action and context values, field lookup,
all v1 condition operators, nested `not`, precedence, provenance and the
structural approval binding. JSON parsing, validation, canonical encoding,
SHA-256 and file IO are outside this model and are listed as trust
assumptions in the accompanying README.
-/

inductive Value
  | null
  | bool (b : Bool)
  | int (n : Int)
  | str (s : String)
  | arr (xs : List Value)
  | obj (fields : List (String × Value))

def findField : List (String × Value) → String → Option Value
  | [], _ => none
  | (k, v) :: rest, key => if k == key then some v else findField rest key

mutual
def valueSize : Value → Nat
  | .null => 1
  | .bool _ => 1
  | .int _ => 1
  | .str _ => 1
  | .arr xs => listValueSize xs
  | .obj fs => fieldsSize fs

def listValueSize : List Value → Nat
  | [] => 1
  | x :: xs => valueSize x + listValueSize xs

def fieldsSize : List (String × Value) → Nat
  | [] => 1
  | (_, v) :: rest => valueSize v + fieldsSize rest
end

mutual
/-- Fuel-bounded structural equality for v1 values. The public `valueEq`
supplies enough fuel for the full value tree. Values are modeled after
canonicalization: object field lists are already in canonical key order, so
structural equality matches the specification's equal-key-set rule. -/
def valueEqFuel : Nat → Value → Value → Bool
  | 0, _, _ => false
  | fuel + 1, .null, .null => true
  | fuel + 1, .bool a, .bool b => a == b
  | fuel + 1, .int a, .int b => a == b
  | fuel + 1, .str a, .str b => a == b
  | fuel + 1, .arr xs, .arr ys => listValueEqFuel fuel xs ys
  | fuel + 1, .obj xs, .obj ys => objEqFuel fuel xs ys
  | fuel + 1, _, _ => false

def listValueEqFuel (fuel : Nat) : List Value → List Value → Bool
  | [], [] => true
  | x :: xs, y :: ys => valueEqFuel fuel x y && listValueEqFuel fuel xs ys
  | _, _ => false

def objEqFuel (fuel : Nat) (a b : List (String × Value)) : Bool :=
  a.all (fun kv =>
    match findField b kv.1 with
    | some v => valueEqFuel fuel kv.2 v
    | none => false) &&
  b.all (fun kv =>
    match findField a kv.1 with
    | some v => valueEqFuel fuel kv.2 v
    | none => false)
end

def valueEq (a b : Value) : Bool :=
  valueEqFuel (valueSize a + valueSize b + 1) a b

def listContains (needle : List Char) : List Char → Bool
  | [] => needle.isEmpty
  | c :: rest =>
    if needle.isPrefixOf (c :: rest) then true else listContains needle rest

def strContains (hay needle : String) : Bool :=
  listContains needle.toList hay.toList

def strStartsWith (s pre : String) : Bool :=
  pre.toList.isPrefixOf s.toList

def strEndsWith (s suf : String) : Bool :=
  suf.toList.reverse.isPrefixOf s.toList.reverse

def lookupPathIn (fields : List (String × Value)) : List String → Option Value
  | [] => some (Value.obj fields)
  | k :: rest =>
    match findField fields k with
    | none => none
    | some v =>
      match rest with
      | [] => some v
      | _ :: _ =>
        match v with
        | .obj sub => lookupPathIn sub rest
        | _ => none

def lookupRoot (action context : List (String × Value)) (path : List String) : Option Value :=
  lookupPathIn (("context", Value.obj context) :: action) path

mutual
inductive Condition
  | lit (v : Value)
  | ops (ops : List Op)

inductive Op
  | eq (v : Value)
  | ne (v : Value)
  | in (xs : List Value)
  | not_in (xs : List Value)
  | contains (v : Value)
  | not_contains (v : Value)
  | contains_any (xs : List Value)
  | contains_all (xs : List Value)
  | starts_with (s : String)
  | ends_with (s : String)
  | exists (b : Bool)
  | gt (n : Int)
  | gte (n : Int)
  | lt (n : Int)
  | lte (n : Int)
  | not (c : Condition)
end

def anyValueEq (v : Value) (xs : List Value) : Bool :=
  xs.any (fun x => valueEq v x)

def containsValue (field v : Value) : Bool :=
  match field with
  | .str s =>
    match v with
    | .str needle => strContains s needle
    | _ => false
  | .arr xs => anyValueEq v xs
  | _ => false

def containsAnyValue (field : Value) (xs : List Value) : Bool :=
  match field with
  | .str s =>
    xs.any (fun x =>
      match x with
      | .str needle => strContains s needle
      | _ => false)
  | .arr ys => xs.any (fun x => anyValueEq x ys)
  | _ => false

def containsAllValue (field : Value) (xs : List Value) : Bool :=
  match field with
  | .str s =>
    xs.all (fun x =>
      match x with
      | .str needle => strContains s needle
      | _ => false)
  | .arr ys => xs.all (fun x => anyValueEq x ys)
  | _ => false

def valueGt (field : Option Value) (n : Int) : Bool :=
  match field with
  | some (.int m) => decide (m > n)
  | _ => false

def valueGte (field : Option Value) (n : Int) : Bool :=
  match field with
  | some (.int m) => decide (m ≥ n)
  | _ => false

def valueLt (field : Option Value) (n : Int) : Bool :=
  match field with
  | some (.int m) => decide (m < n)
  | _ => false

def valueLte (field : Option Value) (n : Int) : Bool :=
  match field with
  | some (.int m) => decide (m ≤ n)
  | _ => false

mutual
def evalCondition (field : Option Value) : Condition → Bool
  | .lit v =>
    match field with
    | some x => valueEq x v
    | none => false
  | .ops ops => ops.all (evalOp field)

def evalOp (field : Option Value) : Op → Bool
  | .eq v =>
    match field with
    | some x => valueEq x v
    | none => false
  | .ne v =>
    match field with
    | some x => !valueEq x v
    | none => false
  | .in xs =>
    match field with
    | some x => anyValueEq x xs
    | none => false
  | .not_in xs =>
    match field with
    | some x => !anyValueEq x xs
    | none => false
  | .contains v =>
    match field with
    | some x => containsValue x v
    | none => false
  | .not_contains v =>
    match field with
    | some x => !containsValue x v
    | none => false
  | .contains_any xs =>
    match field with
    | some x => containsAnyValue x xs
    | none => false
  | .contains_all xs =>
    match field with
    | some x => containsAllValue x xs
    | none => false
  | .starts_with s =>
    match field with
    | some (.str x) => strStartsWith x s
    | _ => false
  | .ends_with s =>
    match field with
    | some (.str x) => strEndsWith x s
    | _ => false
  | .exists b =>
    match field with
    | some _ => b
    | none => !b
  | .gt n => valueGt field n
  | .gte n => valueGte field n
  | .lt n => valueLt field n
  | .lte n => valueLte field n
  | .not c => !evalCondition field c
end

inductive Effect
  | allow
  | ask
  | deny
  deriving Repr, DecidableEq

structure Rule where
  id : String
  conditions : List (List String × Condition)
  effect : Effect
  reason : String

structure Policy where
  default : Effect
  rules : List Rule

def ruleMatches (r : Rule) (action context : List (String × Value)) : Bool :=
  r.conditions.all (fun pc => evalCondition (lookupRoot action context pc.1) pc.2)

def matchedRules (p : Policy) (action context : List (String × Value)) : List Rule :=
  p.rules.filter (fun r => ruleMatches r action context)

def idLE (a b : String) : Bool :=
  decide (a ≤ b)

def winningEffect (p : Policy) (matched : List Rule) : Effect :=
  if matched.any (fun r => r.effect = .deny) then .deny
  else if matched.any (fun r => r.effect = .ask) then .ask
  else if matched.any (fun r => r.effect = .allow) then .allow
  else p.default

def winners (matched : List Rule) (eff : Effect) : List Rule :=
  matched.filter (fun r => r.effect = eff)

def winningId? (matched : List Rule) (eff : Effect) : Option String :=
  ((winners matched eff).map Rule.id).min?

def winningReason (matched : List Rule) (eff : Effect) : Option String :=
  match winningId? matched eff with
  | none => none
  | some id =>
    match (winners matched eff).find? (fun r => r.id == id) with
    | some r => some r.reason
    | none => none

inductive Digest
  | policy (p : Policy)
  | action (a : List (String × Value))
  | context (c : List (String × Value))
  | approval (a c p : Digest)

def approvalRequestFor (eff : Effect) (p : Policy)
    (a c : List (String × Value)) : Option Digest :=
  match eff with
  | .ask => some (Digest.approval (Digest.action a) (Digest.context c) (Digest.policy p))
  | _ => none

def defaultReason : String :=
  "no rule matched; default effect applied"

structure Decision where
  schema : String
  effect : Effect
  reason : String
  rule : Option String
  matchedRules : List String
  actionDigest : Digest
  contextDigest : Digest
  policyDigest : Digest
  approvalRequest : Option Digest

def decide (p : Policy) (a c : List (String × Value)) : Decision :=
  let matched := matchedRules p a c
  let eff := winningEffect p matched
  let ids := (matched.map Rule.id).mergeSort idLE
  let rid := winningId? matched eff
  let reason :=
    match matched with
    | [] => defaultReason
    | _ :: _ =>
      match winningReason matched eff with
      | some r => r
      | none => defaultReason
  { schema := "pca.decision.v1",
    effect := eff,
    reason := reason,
    rule := rid,
    matchedRules := ids,
    actionDigest := Digest.action a,
    contextDigest := Digest.context c,
    policyDigest := Digest.policy p,
    approvalRequest := approvalRequestFor eff p a c }

end Pca
