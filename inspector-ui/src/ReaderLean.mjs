// The verdict belongs to this check. Another row may refer to the same
// assumption but have a different closure or an inconclusive result.
export function assumptionRows(item) {
  const direct = new Set(item.assumptions);
  const results = new Map(item.assumptions.map((id) => [id, "unknown"]));
  for (const id of item.discharged_assumptions) results.set(id, "proved");
  for (const id of item.undischarged_assumptions) results.set(id, "open");
  for (const id of item.refuted_assumptions) results.set(id, "refuted");
  // A refuted statement lists its own ID. This is a verdict on the statement,
  // not a self-referential assumption.
  results.delete(item.artifact_ref);
  return [...results].map(([id, outcome]) => ({ id, outcome, inherited: !direct.has(id) }));
}

export function explanation(item, enabled, kind) {
  if (!enabled) return "Local checks are off. Start the Inspector with --verify-lean to check this code.";
  if (item.status == null) return "Waiting for the local verifier to finish.";
  if (item.status === "unverifiable")
    return item.reason || "The local verifier could not complete this check.";
  if (item.status === "failed") {
    if (item.refuted_assumptions.includes(item.artifact_ref))
      return "Lean verified a refutation of this statement.";
    if (item.refuted_assumptions.length)
      return "This check failed because a required assumption was refuted.";
    return item.reason || "Lean rejected the formal submission. The original claim may still be true.";
  }
  if (item.status === "well_formed") {
    if (item.role === "context") return "Lean accepted these definitions for use in other contributions.";
    if (kind === "axiom") return "Lean accepted this axiom as an assumption. It remains unproved.";
    return "Lean accepted the statement. It still needs a proof.";
  }
  if (item.status === "conditional") {
    if (item.role === "statement")
      return "Open assumptions prevent Lean from treating this statement as proved.";
    if (item.role === "context") return "These definitions rely on the open assumptions below.";
    return "This " + item.role + " relies on the open assumptions below.";
  }
  if (item.status === "verified") {
    if (item.role === "refutation")
      return "Lean verified that the target statement leads to a contradiction.";
    if (item.role === "statement") return "Lean verified a proof targeting this exact statement.";
    return "Lean checked this proof with no open ledger assumptions.";
  }
  return "No local verdict is available.";
}
