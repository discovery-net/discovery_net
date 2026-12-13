export const nameOf = (kind) => (kind || "").replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
export const num = (n) => n.toLocaleString("en-US");
export const keyOf = (n) => n.artifact_ref;
export const short = (id, size = 7) =>
  id.length <= 2 * size ? id : id.slice(0, size) + "…" + id.slice(-size);
export const isArea = (n) => n?.kind === "mathematical_area";
export const isProblem = (n) => ["problem_statement", "question", "conjecture"].includes(n?.kind);
export const isDiscussion = (n) =>
  ["review", "objection", "discussion", "review_assignment", "summary"].includes(n?.kind);
export const order = (a, b) =>
  b.height - a.height || b.transaction_index - a.transaction_index || b.artifact_index - a.artifact_index;
export const date = (time, opts = {}) =>
  new Date(time).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC", ...opts });
export const clock = (time) => new Date(time).toISOString().slice(11, 16);
export function groupBy(data, key) {
  const groups = new Map();
  for (const item of data) {
    const id = key(item);
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id).push(item);
  }
  return groups;
}
export function makeModel(graph) {
  const nodes = [...graph.contributions].sort(order);
  const edges = graph.relations;
  const byId = new Map(nodes.map((n) => [keyOf(n), n]));
  const incoming = groupBy(edges, (r) => r.to_contribution);
  const outgoing = groupBy(edges, (r) => r.from_contribution);
  const degree = (id) => (incoming.get(id)?.length || 0) + (outgoing.get(id)?.length || 0);
  const areas = nodes.filter(isArea).sort((a, b) => degree(keyOf(b)) - degree(keyOf(a)));
  const byKind = groupBy(nodes, (n) => n.kind);
  const children = (id) => [
    ...new Set(
      (incoming.get(id) || [])
        .filter((r) => ["about", "subarea_of"].includes(r.kind))
        .map((r) => byId.get(r.from_contribution))
        .filter(Boolean),
    ),
  ];
  const parents = (id) => [
    ...new Set(
      (outgoing.get(id) || [])
        .filter((r) => ["about", "subarea_of"].includes(r.kind))
        .map((r) => byId.get(r.to_contribution))
        .filter(Boolean),
    ),
  ];
  const model = {
    nodes,
    edges,
    byId,
    incoming,
    outgoing,
    areas,
    byKind,
    degree,
    children,
    parents,
    height: graph.indexed_height,
  };
  return model;
}
export function clusters(model, limit = 8) {
  const { nodes, areas, parents, degree, byId, incoming, outgoing } = model;
  const available = areas.filter((a) => a.title.toLowerCase() !== "mathematics");
  // Let highly linked fields act as anchors. For smaller graphs use the actual problems.
  const hubs = (
    available.length >= 4
      ? available
      : nodes.filter((n) => isArea(n) || isProblem(n)).sort((a, b) => degree(keyOf(b)) - degree(keyOf(a)))
  ).slice(0, limit);
  if (!hubs.length) hubs.push(...nodes.slice(0, 1));
  const assignment = new Map(hubs.map((n) => [keyOf(n), keyOf(n)]));
  const byDistance = new Map(hubs.map((n) => [keyOf(n), 0]));
  for (let d = 1; d < 18; d++) {
    let changed = false;
    for (const n of nodes) {
      const id = keyOf(n);
      if (assignment.has(id)) continue;
      const candidates = parents(id)
        .map(keyOf)
        .filter((r) => byDistance.get(r) < d);
      if (!candidates.length) continue;
      candidates.sort(
        (a, b) => Number(isArea(byId.get(a))) - Number(isArea(byId.get(b))) || degree(a) - degree(b),
      );
      assignment.set(id, assignment.get(candidates[0]));
      byDistance.set(id, d);
      changed = true;
    }
    if (!changed) break;
  }
  for (let i = 0; i < 8; i++) {
    let changed = false;
    for (const n of nodes) {
      const id = keyOf(n);
      if (assignment.has(id)) continue;
      const neighbors = [
        ...(outgoing.get(id) || []).map((r) => r.to_contribution),
        ...(incoming.get(id) || []).map((r) => r.from_contribution),
      ];
      const weights = groupBy(neighbors.map((r) => assignment.get(r)).filter(Boolean), (t) => t);
      const best = [...weights.keys()].sort((a, b) => weights.get(b).length - weights.get(a).length)[0];
      if (best) {
        assignment.set(id, best);
        changed = true;
      }
    }
    if (!changed) break;
  }
  const members = groupBy(nodes, (n) => assignment.get(keyOf(n)));
  return { hubs, assignment, members };
}

// Inspector deltas only contain artifacts after our last indexed height.
// Retain topology identity across empty blocks so no worker has to relayout.
export function appendGraph(previous, update) {
  if (update.indexed_height < previous.indexed_height) throw new Error("Graph moved backwards");
  if (!update.contributions.length && !update.relations.length)
    return { ...previous, indexed_height: update.indexed_height };
  return {
    indexed_height: update.indexed_height,
    contributions: previous.contributions.concat(update.contributions),
    relations: previous.relations.concat(update.relations),
  };
}
