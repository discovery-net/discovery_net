import React, { createContext, useContext, useState, useMemo } from "react";
import {
  ArrowRight,
  CircleCheck,
  CircleDashed,
  CircleX,
  CircleHelp,
  CircleDot,
  FileCode2,
  Hourglass,
  LoaderCircle,
  Search,
  ShieldCheck,
  TriangleAlert,
  Waypoints,
} from "lucide-react";
import { assumptionRows, explanation } from "./ReaderLean.mjs";
import { judgment } from "./lean.mjs";
import { keyOf, nameOf, num } from "./model.mjs";
import "./Lean.css";

export const LeanContext = createContext(null);
const kinds = {
  verified: [CircleCheck, "Verified"],
  conditional: [Hourglass, "Conditional"],
  well_formed: [CircleDot, "Well-formed"],
  failed: [CircleX, "Failed"],
  unverifiable: [TriangleAlert, "Unverifiable"],
  pending: [LoaderCircle, "Checking"],
  unchecked: [CircleDashed, "Not checked"],
};
export function LeanBadge({ item, enabled, compact = false }) {
  if (!item) return null;
  const [status, text] = judgment(item, enabled);
  const [Icon] = kinds[status];
  return (
    <span className={"ln-badge ln-" + status + (compact ? " ln-compact" : "")} title={"Lean 4 · " + text}>
      <Icon
        className={status === "pending" ? "spinning" : ""}
        size={compact ? 13 : 15}
        strokeWidth={2.1}
        aria-hidden="true"
      />
      {text}
    </span>
  );
}

export function RecordBadge({ id }) {
  const lean = useContext(LeanContext);
  return <LeanBadge compact item={lean?.byId.get(id)} enabled={lean?.enabled} />;
}

function Details({ item, lean, model, open, showGraph }) {
  const id = item.artifact_ref;
  const assumptions = assumptionRows(item);
  const checked = assumptions.some((r) => r.outcome !== "unknown");
  const proved = assumptions.filter((r) => r.outcome === "proved").length;
  const statusColor = {
    proved: "ln-verified",
    refuted: "ln-failed",
    open: "ln-conditional",
    unknown: "ln-unchecked",
  };
  const linked = (ref, label) => {
    const row = model.byId.get(ref);
    return (
      <button key={ref} disabled={!row} className="ln-link" onClick={() => open(ref)}>
        <span>{row?.title || ref}</span>
        {label}
        <ArrowRight size={14} />
      </button>
    );
  };
  return (
    <section className="surface ln-details">
      <div className="ln-selected">
        <LeanBadge item={item} enabled={lean.enabled} />
        <span>Submitted at block {num(model.byId.get(id).height)}</span>
      </div>
      <h2>{model.byId.get(id).title}</h2>
      <p>{explanation(item, lean.enabled, model.byId.get(id).kind)}</p>
      <code className="ln-decl">
        <FileCode2 size={16} />
        {item.declaration || item.entrypoint}
      </code>
      {item.target && (
        <div className="ln-section">
          <h3>Formal target</h3>
          {linked(item.target)}
        </div>
      )}
      {!!assumptions.length && (
        <div className="ln-section">
          <h3>
            Assumptions{" "}
            <span>
              {checked ? proved + " of " + assumptions.length + " proved" : assumptions.length + " declared"}
            </span>
          </h3>
          {checked && (
            <div className="ln-track" aria-hidden="true">
              {assumptions.map(({ id, outcome }) => (
                <i key={id} className={statusColor[outcome]} />
              ))}
            </div>
          )}
          {assumptions.map(({ id, outcome }) =>
            linked(
              id,
              <small className={statusColor[outcome]}>
                {outcome === "unknown" ? "Unchecked" : nameOf(outcome)}
              </small>,
            ),
          )}
        </div>
      )}
      {!!item.dependencies.length && (
        <div className="ln-section">
          <h3>Dependencies</h3>
          {item.dependencies.map((ref) => linked(ref))}
        </div>
      )}
      <div className="ln-actions">
        <button className="btn" onClick={() => open(id)}>
          Inspect source <ArrowRight size={15} />
        </button>
        <button className="btn" onClick={() => showGraph(id)}>
          <Waypoints size={15} />
          Graph
        </button>
      </div>
      <div className="ln-note">
        <CircleHelp size={16} />
        <span>
          Lean checks the formal code. Whether it captures the original mathematical claim needs separate
          review.
        </span>
      </div>
    </section>
  );
}

export function LeanPanel({ lean, model, open, showGraph }) {
  const [filter, setFilter] = useState("");
  const [term, setTerm] = useState("");
  const [selected, select] = useState(null);
  const [limit, setLimit] = useState(30);
  const rows = useMemo(() => model.nodes.filter((n) => lean?.byId.has(keyOf(n))), [model, lean]);
  if (!lean)
    return (
      <section className="surface blank" role="status">
        Lean results are unavailable for this ledger snapshot. Refresh to try again.
      </section>
    );
  if (!rows.length)
    return (
      <section className="surface ln-empty">
        <ShieldCheck size={35} strokeWidth={1.6} />
        <h2>No Lean contributions yet</h2>
        <p>
          This ledger has no signed Lean statements, proofs, contexts or refutations. Once submitted, they
          will appear here with their formal dependencies.
        </p>
        <span>
          {lean.enabled
            ? "Local verification is enabled."
            : "Start the Inspector with --verify-lean to enable local checks."}
        </span>
      </section>
    );
  const query = term.trim().toLowerCase();
  const counts = {};
  const match = rows.filter((n) => {
    const i = lean.byId.get(keyOf(n));
    const [state] = judgment(i, lean.enabled);
    counts[state] = (counts[state] || 0) + 1;
    return (
      (!filter || filter === state) &&
      (!query ||
        [n.title, keyOf(n), i.declaration, i.role, i.entrypoint].join(" ").toLowerCase().includes(query))
    );
  });
  const active = match.slice(0, limit).find((n) => keyOf(n) === selected) || match[0];
  return (
    <>
      <div className="ln-controls">
        <div role="group" aria-label="Filter Lean results" className="ln-filters">
          <button
            onClick={() => {
              setFilter("");
              setLimit(30);
            }}
            aria-pressed={!filter}
          >
            All <b>{rows.length}</b>
          </button>
          {Object.entries(kinds)
            .filter(([state]) => counts[state] || filter === state)
            .map(([state, [Icon, label]]) => (
              <button
                key={state}
                aria-pressed={filter === state}
                onClick={() => {
                  setFilter(filter === state ? "" : state);
                  setLimit(30);
                }}
              >
                <Icon className={"ln-" + state} size={15} />
                {label} <b>{counts[state] || 0}</b>
              </button>
            ))}
        </div>
        <label className="ln-search">
          <Search size={16} />
          <input
            type="search"
            aria-label="Search Lean artifacts"
            value={term}
            placeholder="Search title or declaration"
            onChange={(e) => {
              setTerm(e.target.value);
              setLimit(30);
            }}
          />
        </label>
      </div>
      {!lean.enabled && (
        <p className="ln-disabled">
          Local verification is off. Restart this Inspector with <code>--verify-lean</code> to run sandboxed
          checks.
        </p>
      )}
      {active ? (
        <div className="ln-layout">
          <section className="surface ln-list">
            <div className="ln-list-head">
              <h2>Formal contributions</h2>
              <span>
                {num(match.length)} {match.length === 1 ? "record" : "records"}
              </span>
            </div>
            {match.slice(0, limit).map((n) => {
              const id = keyOf(n),
                item = lean.byId.get(id);
              return (
                <button
                  key={id}
                  className="ln-row"
                  aria-pressed={active === n}
                  onClick={() => {
                    select(id);
                    if (window.matchMedia("(max-width: 820px)").matches) open(id);
                  }}
                >
                  <span>
                    <strong>{n.title}</strong>
                    <small>
                      {nameOf(item.role)}
                      <span>·</span>
                      <code>{item.declaration || item.entrypoint}</code>
                    </small>
                  </span>
                  <LeanBadge compact item={item} enabled={lean.enabled} />
                </button>
              );
            })}
            {limit < match.length && (
              <button className="ln-more" onClick={() => setLimit((n) => n + 30)}>
                Show more
              </button>
            )}
          </section>
          <Details item={lean.byId.get(keyOf(active))} {...{ lean, model, open, showGraph }} />
        </div>
      ) : (
        <div className="surface blank">
          No matching Lean artifacts.{" "}
          <button
            className="text-link"
            onClick={() => {
              setFilter("");
              setTerm("");
            }}
          >
            Clear filters
          </button>
        </div>
      )}
    </>
  );
}
