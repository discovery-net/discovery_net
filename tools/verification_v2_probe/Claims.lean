def nonzero (n : Nat) : Prop := n ≠ 0
theorem succ_nonzero (n : Nat) : nonzero n.succ := Nat.succ_ne_zero n
#print axioms succ_nonzero

-- Independent target types, never imported by the witnesses.
axiom all_ne_zero (n : Nat) : n ≠ 0
axiom answer_nonzero : (42 : Nat) ≠ 0
