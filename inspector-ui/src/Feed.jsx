import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowDown,
  ArrowRight,
  Bookmark,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CircleDashed,
  GitCommitHorizontal,
  KeyRound,
  Layers3,
  Link2,
  Search,
  SearchX,
  X,
} from "lucide-react";
import { fieldTitle, mscCode, top } from "./atlas.mjs";
import { RecordBadge } from "./Lean.jsx";
import { Kind } from "./Kind.jsx";
import { clock, date, keyOf, nameOf, num, short } from "./model.mjs";
import "./Feed.css";

const position = (tx) => tx.height + ":" + tx.transaction_index;
const newestFirst = (a, b) => b.height - a.height || b.transaction_index - a.transaction_index;
const kinds = (tx) =>
  tx.contributions.length ? new Set(tx.contributions.map((c) => c.kind)) : ["relations"];
const empty = { rows: [], cursor: null, busy: true, error: null };

async function getPage(endpoint, cursor, signal) {
  const suffix = cursor ? "?before=" + encodeURIComponent(cursor) : "";
  const response = await fetch(endpoint + "/feed" + suffix, { signal, cache: "no-store" });
  if (!response.ok) throw new Error("Feed unavailable");
  return response.json();
}

function useFeed(endpoint, revision) {
  const [data, setData] = useState(empty);
  const request = useRef(null);
  const loaded = useRef(empty);

  async function load(older) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setData((current) => ({ ...current, busy: true, error: null }));
    const { rows, cursor } = loaded.current;
    try {
      const unique = new Map(rows.map((tx) => [position(tx), tx]));
      let next = older ? cursor : null;
      let overlap = false;
      // When polling resumes after a pause, fill any gap before merging old pages.
      do {
        const page = await getPage(endpoint, next, controller.signal);
        for (const tx of page.transactions) {
          overlap ||= unique.has(position(tx));
          unique.set(position(tx), tx);
        }
        next = page.next_before;
      } while (!older && rows.length && !overlap && next);
      if (controller.signal.aborted) return;
      const merged = {
        rows: [...unique.values()].sort(newestFirst),
        cursor: !older && overlap ? cursor : next,
        busy: false,
        error: null,
      };
      loaded.current = merged;
      setData(merged);
    } catch {
      if (!controller.signal.aborted)
        setData((current) => ({ ...current, busy: false, error: older ? "older" : "latest" }));
    } finally {
      if (controller === request.current) request.current = null;
    }
  }

  useEffect(() => {
    load(false);
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [endpoint, revision]);

  return [data, load];
}

// Extract one short paragraph. A full source, all equations and raw markdown
// remain available in the reader. Never inject ledger text into HTML.
function excerpt(body) {
  const blocks = body
    .slice(0, 7000)
    .replace(/```[\s\S]*?```/g, "")
    .split(/\n\s*\n/);
  const text = blocks
    .map((b) => b.trim())
    .find(
      (b) =>
        (b.length >= 48 || blocks.length === 1) &&
        !/^(?:#|\||- |```)|https?:\/\/|sha-?256|bafkrei|\$|\\\[|\\\(/i.test(b),
    );
  if (!text) return "";
  const simple = text.replace(/\*\*|`/g, "").replace(/\s+/g, " ");
  return simple.length > 235 ? simple.slice(0, 235).replace(/\s+\S*$/, "") + "…" : simple;
}

// A transaction can contain hundreds of signed records. Keep the matching
// subset together so a search can show a relevant title before expansion.
function matchTransaction(tx, search, model) {
  if (!search || position(tx).includes(search)) return tx;
  const contains = (value) => value?.toLowerCase().includes(search);
  const common = (r) => contains(nameOf(r.kind)) || contains(keyOf(r)) || contains(r.signer_public_key);
  const linked = (id) => contains(id) || contains(model.byId.get(id)?.title);
  const contributions = tx.contributions.filter((c) => contains(c.title) || contains(c.body) || common(c));
  const relations = tx.relations.filter(
    (r) => linked(r.from_contribution) || linked(r.to_contribution) || common(r),
  );
  return contributions.length || relations.length ? { ...tx, contributions, relations } : null;
}

function RelationLink({ id, model, open }) {
  const node = model.byId.get(id);
  return node ? (
    <button className="feed-related" onClick={() => open(id)}>
      {node.title}
    </button>
  ) : (
    <code title={id}>{short(id)}</code>
  );
}

function SaveButton({ c, saved, toggleSaved }) {
  const id = keyOf(c);
  const saveLabel = saved.has(id) ? "Remove from saved" : "Save contribution";
  return (
    <button
      className="feed-save"
      title={saveLabel}
      aria-label={saveLabel + " · " + c.title}
      aria-pressed={saved.has(id)}
      onClick={() => toggleSaved(id)}
    >
      <Bookmark size={17} fill={saved.has(id) ? "currentColor" : "none"} />
    </button>
  );
}

const batchPage = 12;
const isBatch = (tx) => tx.contributions.length > 8 || tx.relations.length > 24;
const plural = (n, word, ending = "s") => num(n) + " " + word + (n === 1 ? "" : ending);

function Batch({ tx, match, subjects, model, open, saved, toggleSaved }) {
  const [expanded, setExpanded] = useState(false);
  const [links, setLinks] = useState(!match.contributions.length);
  const [offset, setOffset] = useState(0);
  const tab = (relations) => {
    setLinks(relations);
    setOffset(0);
  };
  const { contributions, relations } = tx;
  const records = links ? match.relations : match.contributions;
  const total = records.length;
  const codes = contributions.map(mscCode);
  const taxonomy = codes.length > 0 && codes.every(Boolean);
  const classes = taxonomy
    ? [...new Set(codes.map((n) => n.slice(0, 2)))].map((k) => subjects.get(k)).filter(Boolean)
    : [];
  const first = match.contributions[0];
  const narrowed =
    contributions.length !== match.contributions.length || relations.length !== match.relations.length;
  const descriptor = [
    contributions.length > 0 && plural(contributions.length, taxonomy ? "area" : "contribution"),
    relations.length > 0 && plural(relations.length, "relation"),
  ]
    .filter(Boolean)
    .join(" · ");
  const preview = narrowed
    ? first?.title || model.byId.get(match.relations[0]?.from_contribution)?.title || "Matching relation"
    : classes.length > 3
      ? classes.slice(0, 2).join(" · ") + " · +" + num(classes.length - 2)
      : classes.join(" · ") || first?.title || "Related contributions";
  return (
    <div className="feed-batch">
      <button className="batch-head" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
        <span className="batch-text">
          <span className="batch-meta">
            <span className="cyan">
              <Layers3 size={15} />
              {taxonomy ? "MSC2020" : "Batch"}
            </span>
            <span>{descriptor}</span>
          </span>
          {taxonomy && (
            <span className="batch-range">
              {codes[0]} <ArrowRight size={15} />
              {codes.at(-1)}
            </span>
          )}
          <span className="batch-summary" title={preview}>
            {narrowed && (
              <strong>{plural(match.contributions.length + match.relations.length, "match", "es")} · </strong>
            )}
            {preview}
          </span>
        </span>
        <ChevronDown size={18} />
      </button>
      {expanded && (
        <>
          <div className="batch-options">
            <div>
              {match.contributions.length > 0 && (
                <button aria-pressed={!links} onClick={() => tab(false)}>
                  {taxonomy ? "Areas" : "Contributions"} {num(match.contributions.length)}
                </button>
              )}
              {match.relations.length > 0 && (
                <button aria-pressed={links} onClick={() => tab(true)}>
                  Relations {num(match.relations.length)}
                </button>
              )}
            </div>
            {total > batchPage && (
              <div>
                <button
                  disabled={!offset}
                  aria-label="Previous records"
                  onClick={() => setOffset(offset - batchPage)}
                >
                  <ChevronLeft size={15} />
                </button>
                <span aria-live="polite">
                  {offset + 1}–{Math.min(offset + batchPage, total)} of {num(total)}
                </span>
                <button
                  disabled={offset + batchPage >= total}
                  aria-label="Next records"
                  onClick={() => setOffset(offset + batchPage)}
                >
                  <ChevronRight size={15} />
                </button>
              </div>
            )}
          </div>
          {links ? (
            <div className="feed-links">
              <Relations rows={records.slice(offset, offset + batchPage)} {...{ model, open }} />
            </div>
          ) : (
            <ul className="batch-items">
              {records.slice(offset, offset + batchPage).map((c) => (
                <li key={keyOf(c)}>
                  <button className="feed-title" onClick={() => open(keyOf(c))}>
                    {taxonomy ? (
                      <>
                        <span>{mscCode(c)}</span>
                        {c.title.slice(8)}
                      </>
                    ) : (
                      c.title
                    )}
                  </button>
                  <SaveButton {...{ c, saved, toggleSaved }} />
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

function Relations({ rows, model, open }) {
  return (
    <ul>
      {rows.map((r) => (
        <li key={keyOf(r)}>
          <RelationLink model={model} id={r.from_contribution} open={open} />
          <span>
            {nameOf(r.kind).toLowerCase()} <ArrowRight size={13} />
          </span>
          <RelationLink model={model} id={r.to_contribution} open={open} />
        </li>
      ))}
    </ul>
  );
}

function Transaction({ tx, term, match, subjects, model, open, saved, toggleSaved }) {
  const first = tx.contributions[0] || tx.relations[0];
  const count = tx.relations.length;
  return (
    <li className="feed-tx">
      <div className="feed-position">
        <span title="Block height">#{num(tx.height)}</span>
        <span>Tx {tx.transaction_index}</span>
        {first && (
          <time dateTime={first.created_at} title={"Created " + first.created_at}>
            {date(first.created_at)} <span>{clock(first.created_at)} UTC</span>
          </time>
        )}
      </div>
      <div className="feed-record">
        {isBatch(tx) ? (
          <Batch key={term} {...{ tx, match, subjects, model, open, saved, toggleSaved }} />
        ) : (
          <>
            {tx.contributions.map((c) => {
              const id = keyOf(c);
              const summary = excerpt(c.body);
              return (
                <article key={id} className="feed-entry">
                  <div className="feed-entry-meta">
                    <Kind kind={c.kind} />
                    <RecordBadge id={id} />
                    <span className="feed-signer" title={"Signer " + c.signer_public_key}>
                      <KeyRound size={12} />
                      {short(c.signer_public_key, 6)}
                    </span>
                    <SaveButton {...{ c, saved, toggleSaved }} />
                  </div>
                  <h3>
                    <button className="feed-title" onClick={() => open(id)}>
                      {c.title}
                    </button>
                  </h3>
                  {summary && <p>{summary}</p>}
                </article>
              );
            })}
            {count > 0 && (
              <details className="feed-links" open={!tx.contributions.length}>
                <summary>
                  <Link2 size={14} />
                  {num(count)} {count === 1 ? "relation" : "relations"} in this transaction{" "}
                  <ChevronDown size={14} />
                </summary>
                <Relations rows={tx.relations} {...{ model, open }} />
              </details>
            )}
          </>
        )}
      </div>
    </li>
  );
}

function FeedPage({ model, endpoint, open, saved, toggleSaved, revision }) {
  const [{ rows, busy, cursor, error }, load] = useFeed(endpoint, revision);
  const [filter, setFilter] = useState("");
  const [query, setQuery] = useState("");
  const field = useRef(null);
  const term = query.trim().toLowerCase();
  const subjects = useMemo(
    () => new Map(model.areas.filter(top).map((n) => [mscCode(n).slice(0, 2), fieldTitle(n)])),
    [model],
  );
  const matches = useMemo(
    () => new Map(rows.map((tx) => [tx, matchTransaction(tx, term, model)])),
    [rows, term, model],
  );
  const results = rows.filter((tx) => matches.get(tx));
  const visible = filter ? results.filter((tx) => Array.from(kinds(tx)).includes(filter)) : results;
  // A five-character code also occurs in cross-references and parent links.
  // Offer the actual area directly without reordering the transaction history.
  const exact =
    term.length === 5 &&
    visible.flatMap((tx) => matches.get(tx).contributions).find((c) => mscCode(c)?.toLowerCase() === term);
  const counts = new Map();
  for (const tx of rows) for (const kind of kinds(tx)) counts.set(kind, 0);
  for (const tx of results) for (const kind of kinds(tx)) counts.set(kind, counts.get(kind) + 1);
  const reset = () => {
    setQuery("");
    setFilter("");
    field.current?.focus();
  };

  return (
    <div className="feed-layout">
      <div className="feed-tools">
        <label className="feed-search">
          <Search size={17} />
          <input
            ref={field}
            type="search"
            aria-label="Search loaded transactions"
            placeholder="Search loaded transactions"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query && (
            <button
              aria-label="Clear search"
              onClick={() => {
                setQuery("");
                field.current?.focus();
              }}
            >
              <X size={16} />
            </button>
          )}
        </label>
        {exact && (
          <button className="feed-exact" onClick={() => open(keyOf(exact))} title={exact.title}>
            Open {mscCode(exact)} <ArrowRight size={14} />
          </button>
        )}
        <span role="status">
          {num(visible.length)} of {num(rows.length)} loaded
        </span>
      </div>
      <aside className="feed-rail" aria-label="Filter loaded transactions">
        <h2>Contribution type</h2>
        <div className="feed-options">
          <button aria-pressed={!filter} onClick={() => setFilter("")}>
            <span>
              <Layers3 size={15} />
              All transactions
            </span>
            <span>{num(results.length)}</span>
          </button>
          {[...counts].map(([k, n]) => (
            <button key={k} aria-pressed={filter === k} onClick={() => setFilter(filter === k ? "" : k)}>
              {k === "relations" ? (
                <span>
                  <Link2 size={15} />
                  Relations only
                </span>
              ) : (
                <Kind kind={k} />
              )}
              <span>{num(n)}</span>
            </button>
          ))}
        </div>
        <p>
          Newest blocks first. Each transaction keeps its contributions and relations together, even when you
          filter the feed.{rows.some(isBatch) && " Expand a batch to browse matching records."}
        </p>
      </aside>
      <section className="feed-stream" aria-label="Committed transactions" aria-busy={busy}>
        {busy && !rows.length && (
          <div className="feed-wait" role="status">
            <CircleDashed size={18} />
            Loading transactions…
          </div>
        )}
        {visible.length > 0 && (
          <ol className="feed-list">
            {visible.map((tx) => (
              <Transaction
                key={position(tx)}
                match={matches.get(tx)}
                {...{ tx, term, subjects, model, open, saved, toggleSaved }}
              />
            ))}
          </ol>
        )}
        {!busy && !error && !visible.length && (
          <div className="feed-empty">
            {rows.length ? (
              <>
                <SearchX size={26} />
                <h2>No matches in loaded transactions</h2>
                <button onClick={reset}>Clear filters</button>
              </>
            ) : (
              <>
                <GitCommitHorizontal size={26} />
                <h2>No committed transactions yet</h2>
              </>
            )}
          </div>
        )}
        {error && (
          <div className="feed-failure" role="alert">
            <AlertCircle size={16} /> Couldn’t load {error} transactions.
            <button onClick={() => load(error === "older")}>Retry</button>
          </div>
        )}
        {cursor && !error && (
          <button className="feed-more" disabled={busy} onClick={() => load(true)}>
            <ArrowDown size={15} />
            {busy ? "Loading transactions…" : "Load older transactions"}
          </button>
        )}
      </section>
    </div>
  );
}

export default function Feed(props) {
  return <FeedPage key={props.endpoint} {...props} />;
}
