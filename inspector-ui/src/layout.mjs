import { atlas } from "./atlas.mjs";
import { forceSimulation, forceManyBody, forceLink, forceCollide, forceX, forceY } from "d3";
import { makeModel, clusters, keyOf } from "./model.mjs";

export const colors = [
  "#3374ed",
  "#8c5ce6",
  "#06ac8c",
  "#ed8b21",
  "#ed5f7f",
  "#0caac6",
  "#5573bc",
  "#b57734",
];
export const dimColors = [
  "#639afb",
  "#af87ff",
  "#32d7ad",
  "#ffae52",
  "#ff84a6",
  "#39d5ed",
  "#94a5ed",
  "#e8af77",
];
// Positions describe plotting space only. Assignment, label and size are derived
// from the actual relationships. The most populated field sits at the center.
const slots = [
  [0.46, 0.43],
  [0.22, 0.61],
  [0.73, 0.38],
  [0.48, 0.8],
  [0.75, 0.74],
  [0.2, 0.2],
  [0.59, 0.14],
  [0.9, 0.4],
];
export function arrange(graph) {
  const model = makeModel(graph);
  const taxonomy = atlas(model);
  if (taxonomy) return taxonomy;
  const { hubs, assignment, members } = clusters(model, 7);
  const centers = hubs.sort((a, b) => members.get(keyOf(b)).length - members.get(keyOf(a)).length);
  const nodes = model.nodes.map((item) => {
    const id = keyOf(item),
      degree = model.degree(id);
    const group = centers.findIndex((c) => keyOf(c) === assignment.get(id));
    const [u, v] = slots[group] || [0.5, 0.48];
    const hub = assignment.get(id) === id;
    const radius = hub
      ? 10 + Math.min(4, degree / 18)
      : Math.max(1.9, Math.min(8.4, 1.1 + Math.sqrt(degree) * 0.9));
    return { id, height: item.height, degree, group, hub, radius, tx: u * 940, ty: v * 500 };
  });
  const index = new Map(nodes.map((n) => [n.id, n]));
  const edges = model.edges
    .map((e) => ({
      height: e.height,
      source: index.get(e.from_contribution),
      target: index.get(e.to_contribution),
    }))
    .filter((e) => e.source && e.target);
  const small = nodes.length < 40;
  const sim = forceSimulation(nodes)
    .stop()
    .force(
      "pullX",
      forceX((n) => n.tx).strength((n) => (n.hub ? 0.94 : small ? 0.04 : 0.033)),
    )
    .force(
      "pullY",
      forceY((n) => n.ty).strength((n) => (n.hub ? 0.94 : small ? 0.04 : 0.035)),
    )
    .force(
      "links",
      forceLink(edges)
        .distance((e) => (small ? 100 : 16 + e.source.radius + e.target.radius))
        .strength((e) => (small ? 0.37 : e.source.group === e.target.group ? 0.11 : 0.019)),
    )
    .force(
      "charge",
      forceManyBody()
        .strength((n) => (small ? -340 : -35 - n.radius * 1.3))
        .distanceMax(165),
    )
    .force(
      "avoid",
      forceCollide((n) => n.radius + (small ? 31 : 2.25))
        .strength(0.94)
        .iterations(2),
    );
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i],
      a = i * 2.3999632,
      r = 5 + 5 * Math.sqrt(i % 100);
    n.x = n.tx + r * Math.cos(a);
    n.y = n.ty + r * Math.sin(a);
  }
  sim.tick(small ? 120 : 145);
  const xs = nodes.map((n) => n.x),
    ys = nodes.map((n) => n.y);
  const left = Math.min(...xs),
    top = Math.min(...ys),
    w = Math.max(...xs) - left,
    h = Math.max(...ys) - top;
  for (const n of nodes) {
    n.x = w ? (n.x - left) / w : 0.5;
    n.y = h ? (n.y - top) / h : 0.5;
    n.total = members.get(assignment.get(n.id))?.length || 0;
  }
  return {
    nodes,
    edges: edges.map((e) => [e.source.index, e.target.index, e.height]),
    fields: centers.map(keyOf),
  };
}
