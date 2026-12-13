// A compact layout for the official three levels of MSC2020. All positions are
// local presentation choices. Only signed ledger edges are drawn.
import { packSiblings, packEnclose, forceSimulation, forceX, forceY, forceCollide } from "d3";
import { keyOf, isArea } from "./model.mjs";
export const family = (code) => {
  const k = Number(code.slice(0, 2));
  return k <= 8 ? 0 : k <= 22 ? 1 : k <= 49 ? 2 : k <= 58 ? 3 : k <= 68 ? 4 : k <= 86 ? 5 : 6;
};
export function mscCode(n) {
  return isArea(n) && /^\d\d(?:-XX|[A-Z]xx|[-A-Z]\d\d) · /.test(n.title) ? n.title.slice(0, 5) : null;
}
export const top = (n) => mscCode(n)?.endsWith("-XX");
export function fieldTitle(n) {
  if (!mscCode(n)) return n.title;
  const label = {
    "60-XX": "Probability",
    "90-XX": "Operations research",
    "35-XX": "Partial differential equations",
  };
  return (
    label[mscCode(n)] || n.title.slice(8).split(/[;{[]/)[0].trim().replaceAll("\\(", "").replaceAll("\\)", "")
  );
}
// Keep the most familiar subject names as labels at the lowest zoom.
const featured = ["05", "11", "35", "51", "60", "81", "90"];
const targets = [
  [0.48, 0.52],
  [0.24, 0.62],
  [0.71, 0.38],
  [0.48, 0.82],
  [0.76, 0.72],
  [0.2, 0.28],
  [0.47, 0.16],
];
export function atlas(model) {
  const msc = model.areas.filter(mscCode);
  const roots = msc.filter(top).sort((a, b) => a.title.localeCompare(b.title));
  if (roots.length < 12 || msc.length < 200) return null;
  const rootIDs = new Set(roots.map(keyOf));
  const children = new Map();
  const assigned = new Set();
  for (const node of [...msc].reverse()) {
    const p = model
      .parents(keyOf(node))
      .find((q) => mscCode(q) && q !== node && q.title.slice(0, 2) === node.title.slice(0, 2));
    if (!p || rootIDs.has(keyOf(node))) continue;
    if (!children.has(p)) children.set(p, []);
    children.get(p).push(node);
  }
  const points = new Map();
  function branch(item, level, group) {
    assigned.add(item);
    const id = keyOf(item),
      degree = model.degree(id);
    const leaf = level > 1 || !children.has(item);
    const radius = level === 0 ? Math.min(8, 4 + degree * 0.12) : leaf ? 1.36 : 2.85;
    const n = {
      id,
      height: item.height,
      degree,
      level,
      group,
      radius,
      x: 0,
      y: 0,
      hub: level === 0 && featured.includes(item.title.slice(0, 2)),
      r: radius + 0.9,
    };
    points.set(id, n);
    if (!leaf) {
      const sub = (children.get(item) || [])
        .filter((c) => !assigned.has(c))
        .map((c) => branch(c, level + 1, group));
      if (sub.length) {
        const core = { r: n.r + 1, x: 0, y: 0 };
        packSiblings([core, ...sub]);
        const boundary = packEnclose([core, ...sub]);
        n.dx = core.x - boundary.x;
        n.dy = core.y - boundary.y;
        for (const child of sub) {
          child.x -= boundary.x;
          child.y -= boundary.y;
        }
        n.children = sub;
        n.r = boundary.r + (level ? 1 : 3);
      }
    }
    return n;
  }
  const tree = roots.map((n) => branch(n, 0, family(n.title)));
  // Pack the 63 top-level subjects, leaving the authenticated hierarchy intact.
  const sim = forceSimulation(tree).stop();
  tree.forEach((n, i) => {
    const [u, v] = targets[n.group];
    const ang = i * 2.399963;
    n.tx = u * 1150;
    n.ty = v * 576;
    n.x = n.tx + Math.cos(ang) * 100;
    n.y = n.ty + Math.sin(ang) * 83;
  });
  sim
    .force(
      "x",
      forceX((n) => n.tx).strength((n) => (n.hub ? 0.8 : 0.09)),
    )
    .force(
      "y",
      forceY((n) => n.ty).strength((n) => (n.hub ? 0.85 : 0.16)),
    )
    .force("collide", forceCollide((n) => n.r + 1).iterations(4))
    .tick(110);
  const loX = Math.min(...tree.map((n) => n.x - n.r)),
    loY = Math.min(...tree.map((n) => n.y - n.r));
  const width = Math.max(...tree.map((n) => n.x + n.r)) - loX,
    height = Math.max(...tree.map((n) => n.y + n.r)) - loY;
  function position(n, ox, oy) {
    const x = ox + n.x,
      y = oy + n.y;
    for (const child of n.children || []) position(child, x, y);
    n.x = (x + (n.dx || 0) - loX) / width;
    n.y = (y + (n.dy || 0) - loY) / height;
    delete n.children;
  }
  tree.forEach((n) => position(n, 0, 0));
  // Keep new contributions outside the seed visible and independently selectable.
  let extra = 0;
  for (const n of [...model.nodes].reverse()) {
    const id = keyOf(n);
    if (points.has(id)) continue;
    const p = (model.outgoing.get(id) || []).map((r) => points.get(r.to_contribution)).find(Boolean);
    const angle = extra++ * 2.39996,
      d = 0.028 + 0.01 * Math.sqrt(extra % 26);
    points.set(id, {
      id,
      degree: model.degree(id),
      height: n.height,
      group: p?.group ?? 7,
      level: -1,
      radius: 5,
      hub: false,
      x: Math.min(0.98, Math.max(0.02, (p?.x ?? 0.5) + d * Math.cos(angle))),
      y: Math.min(0.98, Math.max(0.02, (p?.y ?? 0.48) + 1.5 * d * Math.sin(angle))),
    });
  }
  const nodes = model.nodes.map((n, index) => Object.assign(points.get(keyOf(n)), { index }));
  const edges = model.edges
    .filter((e) => points.has(e.from_contribution) && points.has(e.to_contribution))
    .map((e) => [points.get(e.from_contribution).index, points.get(e.to_contribution).index, e.height]);
  const fields = tree
    .filter((n) => n.hub)
    .sort((a, b) => a.group - b.group)
    .map((n) => n.id);
  return { fields, nodes, edges, atlas: true };
}

// Aggregate by MSC prefix. This is a browsing aid, never the authority on
// signatures or which parent-child relationships the ledger actually records.
export function directory(model) {
  const roots = model.areas.filter(top).sort((a, b) => a.title.localeCompare(b.title));
  if (roots.length < 12) return null;
  const subjects = new Map();
  for (const root of roots) {
    const code = root.title.slice(0, 2);
    if (!subjects.has(code)) subjects.set(code, { root, code, group: family(code), count: 0 });
  }
  const entries = [],
    seen = new Set(),
    research = [];
  for (const node of model.nodes) {
    const code = mscCode(node);
    if (!code || !subjects.has(code.slice(0, 2))) {
      entries.push({ node });
      if (!isArea(node)) research.push(node);
      continue;
    }
    const subject = subjects.get(code.slice(0, 2));
    if (!seen.has(subject)) {
      entries.push({ node: subject.root, subject, last: node });
      seen.add(subject);
    }
    if (!top(node)) subject.count++;
  }
  const list = [...subjects.values()];
  return { list, entries, research, ranked: [...list].sort((a, b) => b.count - a.count) };
}
