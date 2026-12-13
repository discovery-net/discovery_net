import React from "react";
import {
  Binary,
  Braces,
  SquareFunction,
  MessagesSquare,
  BookOpenCheck,
  Files,
  FlaskConical,
  Lightbulb,
  FileText,
  Sigma,
  Shapes,
  CircleHelp,
  FileQuestion,
  FileX2,
  GitPullRequest,
  MessageSquareWarning,
} from "lucide-react";
import { nameOf } from "./model.mjs";

const types = {
  formalization: [Braces, "violet"],
  lemma: [SquareFunction, "blue"],
  review: [BookOpenCheck, "green"],
  conjecture: [Lightbulb, "gold"],
  discussion: [MessagesSquare, "pink"],
  objection: [MessageSquareWarning, "red"],
  problem_statement: [FileQuestion, "indigo"],
  mathematical_area: [Shapes, "cyan"],
  finding: [FlaskConical, "cyan"],
  proof_attempt: [Sigma, "blue"],
  reproduction: [Files, "green"],
  counterexample: [FileX2, "red"],
  review_assignment: [GitPullRequest, "indigo"],
  question: [CircleHelp, "gold"],
  summary: [FileText, "indigo"],
};
export function Kind({ kind, tile = false, iconOnly = false }) {
  const [Icon, color] = types[kind] || [Binary, "blue"];
  return (
    <span className={"kind-tag " + color + (tile ? " tiled" : "")}>
      <span className="kind-pic">
        <Icon size={tile ? 17 : 15} strokeWidth={1.8} aria-hidden="true" />
      </span>
      {!iconOnly && nameOf(kind)}
    </span>
  );
}
