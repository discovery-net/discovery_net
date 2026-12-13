import React from "react";
import { CheckCircle2, ChevronRight, CircleDashed, CircleHelp, CircleX } from "lucide-react";
import { LeanBadge } from "./Lean.jsx";
import { nameOf, num, short } from "./model.mjs";

import { assumptionRows, explanation } from "./ReaderLean.mjs";

const outcomes = {
  proved: ["Proved", CheckCircle2],
  open: ["Open", CircleDashed],
  refuted: ["Refuted", CircleX],
  unknown: ["Unchecked", CircleHelp],
};

function FormalLink({ id, model, visit, inherited, children }) {
  const node = model.byId.get(id);
  return (
    <button type="button" className="rd-formal-link" onClick={() => visit(id)} disabled={!node} title={id}>
      <span>
        <bdi>{node?.title || "Unavailable contribution"}</bdi>
        <small>
          <code>{short(id, 7)}</code>
          {inherited && " · Inherited"}
        </small>
      </span>
      {children}
      {node && <ChevronRight size={15} aria-hidden="true" />}
    </button>
  );
}

function Assumptions({ rows, model, visit }) {
  const proved = rows.filter((r) => r.outcome === "proved").length;
  const checked = rows.some((r) => r.outcome !== "unknown");
  return (
    <section className="rd-formal-group">
      <h4>
        Assumptions{" "}
        <span>
          {checked ? num(proved) + " of " + num(rows.length) + " proved" : num(rows.length) + " declared"}
        </span>
      </h4>
      {checked && (
        <div className="rd-assumption-track" aria-hidden="true">
          {rows.map(({ id, outcome }) => (
            <span key={id} data-outcome={outcome} />
          ))}
        </div>
      )}
      {rows.map(({ id, outcome, inherited }) => {
        const [label, Icon] = outcomes[outcome];
        return (
          <FormalLink key={id} {...{ id, inherited, model, visit }}>
            <span className="rd-outcome" data-outcome={outcome}>
              <Icon size={14} aria-hidden="true" />
              {label}
            </span>
          </FormalLink>
        );
      })}
    </section>
  );
}

export default function ReaderLean({ lean, item, model, visit, kind }) {
  const rows = assumptionRows(item);
  const targeting =
    item.role === "statement" ? [...lean.byId.values()].filter((n) => n.target === item.artifact_ref) : [];
  return (
    <section className="rd-lean" aria-label="Lean verification">
      <header>
        <h3>
          Lean 4 <span>·</span> {nameOf(item.role)}
        </h3>
        <span role="status">
          <LeanBadge item={item} enabled={lean.enabled} compact={false} />
        </span>
      </header>
      <p>{explanation(item, lean.enabled, kind)}</p>
      {item.target && (
        <section className="rd-formal-group">
          <h4>Target statement</h4>
          <FormalLink id={item.target} {...{ model, visit }} />
        </section>
      )}
      {rows.length > 0 && <Assumptions {...{ rows, model, visit }} />}
      {item.dependencies.length > 0 && (
        <section className="rd-formal-group">
          <h4>
            Lean dependencies <span>{num(item.dependencies.length)}</span>
          </h4>
          {item.dependencies.map((id) => (
            <FormalLink key={id} {...{ id, model, visit }} />
          ))}
        </section>
      )}
      {targeting.length > 0 && (
        <section className="rd-formal-group">
          <h4>
            Targeting this statement <span>{num(targeting.length)}</span>
          </h4>
          {targeting.map((n) => (
            <FormalLink key={n.artifact_ref} id={n.artifact_ref} {...{ model, visit }}>
              <span className="rd-role">{nameOf(n.role)}</span>
            </FormalLink>
          ))}
        </section>
      )}
      <details className="rd-check-facts">
        <summary>
          <ChevronRight size={15} aria-hidden="true" />
          Check details <span>Evidence through block {num(lean.indexed_height)}</span>
        </summary>
        <dl>
          {item.declaration && (
            <>
              <dt>Declaration</dt>
              <dd>{item.declaration}</dd>
            </>
          )}
          <dt>Entry file</dt>
          <dd>{item.entrypoint}</dd>
          <dt>Toolchain</dt>
          <dd>{item.toolchain}</dd>
          {item.axioms.length > 0 && (
            <>
              <dt>Kernel axioms</dt>
              <dd>{item.axioms.join(", ")}</dd>
            </>
          )}
        </dl>
      </details>
      <footer>Lean checks the formal code. Matching it to the written claim requires separate review.</footer>
    </section>
  );
}
