import assert from "node:assert/strict";
import test from "node:test";
import { judgment, verificationView } from "../src/lean.mjs";
import { appendGraph } from "../src/model.mjs";

const proof = { artifact_ref: "p", role: "proof", status: "verified" };
test("checks are bound to the exact indexed height and CID", () => {
  const snapshot = { enabled: true, indexed_height: 13, items: [proof] };
  assert.equal(verificationView(snapshot, 12), null);
  assert.equal(verificationView(snapshot, 14), null);
  assert.equal(verificationView(null, 13), null);
  const lean = verificationView(snapshot, 13);
  assert.equal(lean.byId.get("other"), undefined);
  assert.deepEqual(judgment(lean.byId.get("p"), lean.enabled), ["verified", "Verified"]);
});
test("the dashboard distinguishes evidence from an open or refuted statement", () => {
  const stmt = { role: "statement", artifact_ref: "a", status: "failed", refuted_assumptions: ["a"] };
  assert.equal(judgment(stmt, true)[1], "Refuted");
  assert.equal(judgment({ ...stmt, artifact_ref: "b", role: "proof" }, true)[1], "Assumption refuted");
  assert.equal(judgment({ ...proof, role: "refutation" }, true)[1], "Refutation verified");
  assert.equal(judgment({ ...stmt, status: "well_formed" }, true)[1], "Open statement");
  assert.equal(judgment({ ...proof, status: "conditional" }, true)[0], "conditional");
  assert.equal(judgment({ ...proof, status: "failed" }, true)[1], "Check failed");
  assert.equal(judgment({ ...proof, status: "unverifiable" }, true)[1], "Unverifiable");
  assert.equal(judgment({ ...proof, status: null }, true)[0], "pending");
  assert.equal(judgment(proof, false)[0], "unchecked");
});
test("empty block deltas preserve graph arrays and subsequent updates append in order", () => {
  const first = { indexed_height: 1, contributions: [{ artifact_ref: "A" }], relations: [] };
  const unchanged = appendGraph(first, { indexed_height: 3, contributions: [], relations: [] });
  assert.equal(unchanged.indexed_height, 3);
  assert.equal(first.contributions, unchanged.contributions);
  assert.equal(first.relations, unchanged.relations);
  const next = appendGraph(unchanged, {
    indexed_height: 4,
    contributions: [{ artifact_ref: "B" }],
    relations: [{ artifact_ref: "C" }],
  });
  assert.deepEqual(
    next.contributions.map((n) => n.artifact_ref),
    ["A", "B"],
  );
  assert.equal(next.relations.length, 1);
  assert.throws(() => appendGraph(next, first), /backwards/);
});
