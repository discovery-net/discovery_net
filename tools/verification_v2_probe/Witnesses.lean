import Sealed

private theorem support : (42 : Nat) ≠ 0 := succ_nonzero 41
theorem via_succ : (42 : Nat) ≠ 0 := support
theorem direct : (42 : Nat) ≠ 0 := by intro h; cases h
theorem zero_refutes : (∀ n : Nat, n ≠ 0) → False := fun h => h 0 rfl
def dataOnly : Nat := 42
set_option linter.defProp false in
def proofDef : True := True.intro

#print axioms via_succ
#print axioms direct
#print axioms zero_refutes
#print axioms proofDef
