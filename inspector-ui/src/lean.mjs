// Keep the judgment about a particular formal artifact separate from a
// review of its mathematical interpretation. Never synthesize a verdict
// from a "proves" relation, a filename, a title or the author's prose.
export function judgment(item, enabled) {
  if (!enabled) return ["unchecked", "Not checked"];
  if (!item.status) return ["pending", "Checking"];
  if (item.status === "verified")
    return [
      "verified",
      item.role === "refutation" ? "Refutation verified" : item.role === "statement" ? "Proved" : "Verified",
    ];
  if (item.status === "conditional") return ["conditional", "Conditional"];
  if (item.status === "well_formed")
    return ["well_formed", item.role === "statement" ? "Open statement" : "Well-formed"];
  if (item.status === "failed") {
    const refuted = item.refuted_assumptions || [];
    return [
      "failed",
      item.role === "statement" && refuted.includes(item.artifact_ref)
        ? "Refuted"
        : refuted.length
          ? "Assumption refuted"
          : "Check failed",
    ];
  }
  return ["unverifiable", "Unverifiable"];
}

export function verificationView(snapshot, height) {
  if (!snapshot || snapshot.indexed_height !== height || !Array.isArray(snapshot.items)) return null;
  return {
    enabled: snapshot.enabled === true,
    indexed_height: height,
    byId: new Map(snapshot.items.map((item) => [item.artifact_ref, item])),
  };
}
