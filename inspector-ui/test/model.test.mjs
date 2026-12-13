import test from "node:test";
import assert from "node:assert/strict";
import { makeModel, clusters, keyOf } from "../src/model.mjs";
import { arrange } from "../src/layout.mjs";

const contribution = (id, height, kind = "lemma", tx = 0, index = 0) => ({
  kind,
  title: id,
  artifact_ref: id,
  height,
  transaction_index: tx,
  artifact_index: index,
});
const relation = (id, height, kind, from, to) => ({
  kind,
  height,
  from_contribution: from,
  to_contribution: to,
  artifact_ref: id,
});
const sample = {
  indexed_height: 7,
  contributions: [
    contribution("Geometry", 1, "mathematical_area"),
    contribution("Triangles", 2, "mathematical_area"),
    contribution("Result", 4),
    contribution("Proof", 5, "proof_attempt"),
    contribution("Check", 6, "review"),
  ],
  relations: [
    relation("e1", 2, "subarea_of", "Triangles", "Geometry"),
    relation("e2", 4, "about", "Result", "Triangles"),
    relation("e3", 5, "depends_on", "Proof", "Result"),
    relation("e4", 6, "supports", "Check", "Proof"),
    relation("e5", 7, "contradicts", "Check", "Proof"),
  ],
};
test("consensus sorting honors every component of the position", () => {
  const contributions = [
    contribution("first", 2),
    contribution("second", 2, "lemma", 0, 1),
    contribution("third", 2, "review", 1),
    contribution("fourth", 3),
  ];
  const m = makeModel({ ...sample, contributions });
  assert.deepEqual(m.nodes.map(keyOf), ["fourth", "third", "second", "first"]);
  assert.equal(contributions[0].title, "first");
});
test("only catalog relationships determine area counts", () => {
  const m = makeModel(sample);
  assert.deepEqual(m.children("Geometry").map(keyOf), ["Triangles"]);
  assert.deepEqual(m.parents("Result").map(keyOf), ["Triangles"]);
  assert.deepEqual(m.children("Result"), []);
  assert.deepEqual(
    m.incoming.get("Proof").map((n) => n.kind),
    ["supports", "contradicts"],
  );
  assert.equal(m.degree("Proof"), 3);
});
test("layout keeps all real relations with exact arrival heights and no synthetic edges", () => {
  const original = structuredClone(sample);
  const a = arrange(sample);
  assert.deepEqual(sample, original);
  assert.deepEqual(a, arrange(sample));
  assert.equal(a.nodes.length, 5);
  assert.deepEqual(
    a.edges.map(([i, j, h]) => [a.nodes[i].id, a.nodes[j].id, h]),
    sample.relations.map((r) => [r.from_contribution, r.to_contribution, r.height]),
  );
  assert.equal(a.edges.filter(([, , h]) => h <= 6).length, 4);
  assert.ok(a.nodes.every((n) => n.x >= 0 && n.x <= 1 && n.y >= 0 && n.y <= 1));
});
test("an empty or singleton ledger has a stable layout", () => {
  const empty = { indexed_height: 0, contributions: [], relations: [] };
  assert.deepEqual(arrange(empty), { edges: [], nodes: [], fields: [] });
  const single = arrange({ ...empty, contributions: [contribution("a", 1)] });
  assert.equal(single.nodes[0].x, 0.5);
  assert.equal(single.nodes[0].y, 0.5);
});
test("cyclic and isolated records remain inspectable", () => {
  const m = makeModel({
    ...sample,
    contributions: sample.contributions.concat(contribution("isolated", 7)),
    relations: sample.relations.concat(relation("e6", 5, "about", "Triangles", "Result")),
  });
  assert.equal(m.byId.size, 6);
  assert.equal(m.degree("isolated"), 0);
  const c = clusters(m);
  assert.equal(c.assignment.get("Check"), "Triangles");
  assert.equal([...c.members.values()].flat().length, 6);
});

import { directory, mscCode } from "../src/atlas.mjs";
test("MSC code matching excludes look-alike research", () => {
  assert.equal(mscCode(contribution("05Cxx · Graph theory", 4)), null);
  assert.equal(mscCode(contribution("05Cxx · Graph theory", 4, "mathematical_area")), "05Cxx");
});
test("A three-level catalog and later research keep separate totals and signed links", () => {
  const contributions = [],
    relations = [];
  function area(title, parent) {
    contributions.push(contribution(title, 2, "mathematical_area"));
    if (parent) relations.push(relation("r" + relations.length, 2, "subarea_of", title, parent));
    return title;
  }
  for (let i = 0; i < 16; i++) {
    const code = String(i).padStart(2, "0");
    const root = area(code + "-XX · Subject");
    const child = area(code + "Cxx · Group", root);
    for (let j = 0; j < 16; j++) area(code + "C" + String(j).padStart(2, "0") + " · Topic", child);
  }
  contributions.push(contribution("New lemma", 3));
  relations.push(relation("new", 3, "about", "New lemma", "05Cxx · Group"));
  const graph = { contributions, relations, indexed_height: 3 };
  const catalog = directory(makeModel(graph));
  assert.equal(catalog.list.length, 16);
  assert.equal(catalog.list[5].count, 17);
  assert.equal(catalog.entries[0].node.title, "New lemma");
  assert.equal(catalog.research.length, 1);
  const plotted = arrange(graph);
  assert.equal(plotted.atlas, true);
  assert.equal(plotted.nodes.length, contributions.length);
  assert.equal(plotted.edges.length, relations.length);
  assert.ok(plotted.nodes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  assert.deepEqual(
    plotted.edges
      .at(-1)
      .slice(0, 2)
      .map((i) => plotted.nodes[i].id),
    ["New lemma", "05Cxx · Group"],
  );
});
