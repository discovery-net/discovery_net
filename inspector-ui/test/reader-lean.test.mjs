import test from "node:test";
import assert from "node:assert/strict";
import { assumptionRows, explanation } from "../src/ReaderLean.mjs";

const proof = {
  artifact_ref: "claim",
  status: "conditional",
  role: "proof",
  assumptions: ["A", "B"],
  discharged_assumptions: ["A"],
  undischarged_assumptions: ["B", "C"],
  refuted_assumptions: [],
};

test("Assumptions include the inherited obligations reported by this check", () => {
  assert.deepEqual(assumptionRows(proof), [
    { id: "A", outcome: "proved", inherited: false },
    { id: "B", outcome: "open", inherited: false },
    { id: "C", outcome: "open", inherited: true },
  ]);
  const pending = { ...proof, status: null, discharged_assumptions: [], undischarged_assumptions: [] };
  assert.deepEqual(
    assumptionRows(pending).map((r) => r.outcome),
    ["unknown", "unknown"],
  );
  assert.match(explanation(pending, false), /off/);
  assert.match(explanation(pending, true), /Waiting/);
});

test("A refuted statement is distinct from a failed proof that relies on it", () => {
  const failed = {
    ...proof,
    status: "failed",
    assumptions: ["B"],
    discharged_assumptions: [],
    undischarged_assumptions: [],
    refuted_assumptions: ["B"],
  };
  const statement = { ...failed, role: "statement", artifact_ref: "B", assumptions: [] };
  assert.deepEqual(assumptionRows(failed), [{ id: "B", outcome: "refuted", inherited: false }]);
  assert.deepEqual(assumptionRows(statement), []);
  assert.match(explanation(failed, true), /assumption was refuted/);
  assert.match(explanation(statement, true), /refutation of this statement/);
});

test("A valid context, an open statement and a verified refutation have different meanings", () => {
  const good = { status: "well_formed", role: "context" };
  assert.match(explanation(good, true), /definitions/);
  assert.match(explanation({ ...good, role: "statement" }, true), /still needs a proof/);
  assert.match(explanation({ ...good, role: "statement" }, true, "axiom"), /unproved/);
  assert.match(explanation({ role: "refutation", status: "verified" }, true), /contradiction/);
});
