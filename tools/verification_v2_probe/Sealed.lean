-- Fixed specimen of a seal for succ_nonzero. Keep its helper, erase the proof.
def nonzero (n : Nat) : Prop := n ≠ 0
axiom succ_nonzero (n : Nat) : nonzero n.succ
#print axioms succ_nonzero
