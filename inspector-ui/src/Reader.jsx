import React, { memo, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowDownLeft,
  ArrowLeft,
  ArrowUpRight,
  Bookmark,
  Check,
  ChevronRight,
  Copy,
  FileCode2,
  FileText,
  GitBranch,
  Network,
  RotateCw,
  X,
} from "lucide-react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import remarkMath from "remark-math";
import { date, keyOf, nameOf, num, order, short } from "./model.mjs";
import { Kind } from "./Kind.jsx";
import ReaderLean from "./ReaderLean.jsx";
import "./Reader.css";

const responses = new Set([
  "replies_to",
  "supports",
  "contradicts",
  "verifies",
  "reproduces",
  "formalizes",
  "refines",
]);

// Render directly into a DOM node. Parsing generated HTML with inline style
// attributes would conflict with the Inspector's self-only stylesheet policy.
function Formula({ source, displayMode = false }) {
  const target = useRef(null);
  useLayoutEffect(() => {
    try {
      window.katex.render(source, target.current, {
        displayMode,
        trust: false,
        throwOnError: false,
        strict: "ignore",
        maxSize: 20,
        maxExpand: 1000,
      });
    } catch {
      target.current.replaceChildren(document.createTextNode(source));
    }
  }, [source, displayMode]);
  return <span ref={target} />;
}

// The source is untrusted. Keep HTML disabled, leave ReactMarkdown's URL checks
// in place, and never fetch external images just because a record mentions one.
const markdown = {
  remarkPlugins: [remarkGfm, remarkMath],

  components: {
    pre: ({ node, children }) => {
      const block = node.children[0];
      if (block?.tagName === "code" && block.properties.className?.includes("language-math")) {
        return <Formula source={block.children.map((child) => child.value || "").join("")} displayMode />;
      }
      return <pre tabIndex={0}>{children}</pre>;
    },
    code: ({ className, children }) =>
      className?.includes("math-inline") ? (
        <Formula source={String(children)} />
      ) : (
        <code className={className}>{children}</code>
      ),
    a: ({ href, children }) =>
      href ? (
        <a href={href} target="_blank" rel="noreferrer noopener">
          {children}
        </a>
      ) : (
        children
      ),
    img: ({ src, alt }) =>
      src ? (
        <a href={src} target="_blank" rel="noreferrer noopener">
          {alt || "Open image"}
        </a>
      ) : (
        alt
      ),
    table: ({ children }) => (
      <div className="rd-table" tabIndex={0}>
        <table>{children}</table>
      </div>
    ),
  },
};

// Support the ledger's LaTeX delimiters as well as dollar math. Fenced code
// and inline code keep literal backslashes. Source view always uses the raw text.
function withDollarMath(text) {
  return text.replace(
    /```[\s\S]*?```|~~~[\s\S]*?~~~|`[^`\n]*`|\\\(([\s\S]*?)\\\)|\\\[([\s\S]*?)\\\]/g,
    (match, inline, display) => {
      if (inline != null) return "$" + inline + "$";
      if (display != null) return "\n\n$$\n" + display.trim() + "\n$$\n\n";
      return match;
    },
  );
}

const Prose = memo(function Prose({ body }) {
  return (
    <div className="rd-prose">
      <ReactMarkdown {...markdown}>{withDollarMath(body)}</ReactMarkdown>
    </div>
  );
});

function CopyButton({ value, name }) {
  const [status, setStatus] = useState("");
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("Copied");
    } catch {
      setStatus("Select text to copy");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setStatus(""), 2100);
  };
  return (
    <button
      type="button"
      className="rd-action rd-copy"
      onClick={copy}
      aria-label={"Copy " + name}
      title={"Copy " + name}
    >
      {status === "Copied" ? <Check size={15} /> : <Copy size={15} />}
      <span role="status">{status}</span>
    </button>
  );
}

function Record({ item }) {
  return (
    <dl className="rd-record">
      {[
        [
          "Ledger position",
          "Block " +
            num(item.height) +
            " · Transaction " +
            item.transaction_index +
            " · Artifact " +
            item.artifact_index,
        ],
        ["Created at", item.created_at],
        ["Artifact reference", keyOf(item)],
        ["Signer public key", item.signer_public_key],
        ["Signature", item.signature],
      ].map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>
            <code>{value}</code>
            <CopyButton value={value} name={label.toLowerCase()} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function discussion(model, root) {
  const seen = new Set([root]);
  const replies = [];
  const stack = [{ ref: root, depth: -1 }];
  while (stack.length) {
    const { ref, depth, edge } = stack.pop();
    if (edge) {
      if (seen.has(ref)) continue;
      seen.add(ref);
      replies.push({ edge, depth, ref });
    }
    const children = (model.incoming.get(ref) || [])
      .filter((r) => responses.has(r.kind) && model.byId.has(r.from_contribution))
      .sort(order);
    for (const child of children) {
      stack.push({ ref: child.from_contribution, depth: depth + 1, edge: child });
    }
  }
  return replies;
}

function LinkRow({ model, edge, visit, incoming = false, depth }) {
  const target = incoming ? edge.from_contribution : edge.to_contribution;
  const node = model.byId.get(target);
  const Direction = incoming ? ArrowDownLeft : ArrowUpRight;
  const parent = depth > 0 && model.byId.get(edge.to_contribution);
  return (
    <button
      className="rd-row"
      type="button"
      onClick={() => visit(target)}
      disabled={!node}
      style={depth > 0 ? { marginInlineStart: Math.min(4, depth) * 12 } : undefined}
    >
      <small>
        <Direction size={14} aria-hidden="true" />
        {nameOf(edge.kind)}
        {parent && <span title={parent.title}> · {parent.title}</span>}
      </small>
      <strong>{node?.title || short(target)}</strong>
      <ChevronRight size={16} aria-hidden="true" />
    </button>
  );
}

function Connections({ model, incoming, outgoing, visit }) {
  const groups = [
    ["Depends on", outgoing.filter((r) => r.kind === "depends_on"), false],
    ["Used as a dependency by", incoming.filter((r) => r.kind === "depends_on"), true],
    ["Other outgoing links", outgoing.filter((r) => r.kind !== "depends_on"), false],
    ["Other incoming links", incoming.filter((r) => r.kind !== "depends_on"), true],
  ];
  if (!incoming.length && !outgoing.length)
    return <p className="rd-muted">No relations recorded for this contribution.</p>;
  return groups.map(([label, edges, isIncoming]) =>
    edges.length ? (
      <section className="rd-group" key={label}>
        <h3>
          {label} <span>{num(edges.length)}</span>
        </h3>
        {edges.sort(order).map((edge) => (
          <LinkRow key={keyOf(edge)} model={model} edge={edge} incoming={isIncoming} visit={visit} />
        ))}
      </section>
    ) : null,
  );
}

function SignedFiles({ files, entrypoint }) {
  const [selected, setSelected] = useState(null);
  const file = files.find((f) => f.path === (selected ?? entrypoint)) || files[0];
  return (
    <section className="rd-files" aria-label="Signed files">
      <div>
        <FileCode2 size={16} aria-hidden="true" />
        {files.length > 1 ? (
          <select
            aria-label="Signed file"
            value={file.path}
            onChange={(e) => setSelected(e.target.value)}
            title={file.path}
          >
            {files.map((f) => (
              <option key={f.path} value={f.path}>
                {f.path}
                {f.path === entrypoint ? " · Entry file" : ""}
              </option>
            ))}
          </select>
        ) : (
          <code>{file.path}</code>
        )}
        <CopyButton key={file.path} value={file.content} name={file.path} />
      </div>
      <pre tabIndex={0} aria-label={file.path}>
        <code>{file.content}</code>
      </pre>
    </section>
  );
}

function Body({ detail, status, retry, showRecord, lean, model, visit }) {
  const [source, setSource] = useState(false);
  if (status === "failed")
    return (
      <section className="rd-error" role="alert">
        <AlertCircle size={18} /> This contribution could not be loaded.
        <button className="rd-action" onClick={retry}>
          <RotateCw size={15} /> Try again
        </button>
      </section>
    );
  if (!detail)
    return (
      <div className="rd-loading" role="status" aria-label="Loading contribution">
        <i />
        <i />
        <i />
        <i />
        <i />
      </div>
    );
  if (showRecord) return <Record item={detail} />;
  const item = lean?.byId.get(keyOf(detail));
  const files = detail.files || [];
  return (
    <>
      <div className="rd-byline">
        <span>
          Signed by <code title={detail.signer_public_key}>{short(detail.signer_public_key, 6)}</code>
        </span>
        <button type="button" className="rd-action" onClick={() => setSource((v) => !v)}>
          {source ? <FileText size={15} /> : <FileCode2 size={15} />} {source ? "Read" : "Source"}
        </button>
        <CopyButton value={detail.body} name="source text" />
      </div>
      {item && <ReaderLean {...{ lean, item, model, visit }} kind={detail.kind} />}
      <div className="rd-origin">
        <strong>Author’s submission</strong>
        {!item && (detail.kind === "formalization" || files.some((f) => f.path.endsWith(".lean"))) && (
          <span>{lean ? "No signed Lean specification." : "Lean verification data is unavailable."}</span>
        )}
      </div>
      {source ? (
        <pre className="rd-source">{detail.body}</pre>
      ) : detail.body ? (
        <Prose body={detail.body} />
      ) : (
        <p className="rd-muted">No text was included.</p>
      )}
      {files.length > 0 && <SignedFiles files={files} entrypoint={item?.entrypoint} />}
    </>
  );
}

function Sheet({ model, item, close, open, saved, toggleSaved, endpoint, onGraph, lean, replayBlock }) {
  const ref = keyOf(item);
  const titleId = useId();
  const dialog = useRef(null);
  const scroll = useRef(null);
  const pendingScroll = useRef(0);
  const [tab, setTab] = useState("Text");
  const [trail, setTrail] = useState([]);
  const [retry, setRetry] = useState(0);
  const [request, setRequest] = useState(null);
  const record = request?.ref === ref ? request : null;
  // Feed summaries can omit signed files. Always resolve the exact detail by CID.
  const detail = record?.detail;
  const incoming = model.incoming.get(ref) || [];
  const outgoing = model.outgoing.get(ref) || [];
  const deps = outgoing.filter((r) => r.kind === "depends_on").length;
  const replies = useMemo(() => discussion(model, ref), [model, ref]);

  useLayoutEffect(() => {
    const element = dialog.current;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    element.showModal();
    return () => {
      element.close();
      document.body.style.overflow = previous;
    };
  }, []);

  const pendingText = tab === "Text" && !detail;
  useLayoutEffect(() => {
    scroll.current.scrollTop = pendingScroll.current;
    if (!pendingText) pendingScroll.current = 0;
  }, [ref, tab, pendingText]);

  useEffect(() => {
    const controller = new AbortController();
    setRequest(null);
    (async () => {
      try {
        const response = await fetch(endpoint + "/contributions/" + encodeURIComponent(ref), {
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("Contribution unavailable");
        const result = await response.json();
        if (keyOf(result) !== ref) throw new Error("Contribution reference mismatch");
        if (!controller.signal.aborted) setRequest({ ref, detail: result });
      } catch {
        if (!controller.signal.aborted) setRequest({ ref, status: "failed" });
      }
    })();
    return () => controller.abort();
  }, [ref, endpoint, retry]);

  function visit(next) {
    if (next === ref) return;
    setTrail((previous) => [...previous, { ref, tab, offset: scroll.current.scrollTop, title: item.title }]);
    setTab("Text");
    open(next);
    dialog.current.focus({ preventScroll: true });
  }

  function back() {
    const previous = trail.at(-1);
    pendingScroll.current = previous.offset;
    setTrail((value) => value.slice(0, -1));
    setTab(previous.tab);
    open(previous.ref);
    dialog.current.focus({ preventScroll: true });
  }

  const tabs = [
    ["Text"],
    ["Links", incoming.length + outgoing.length],
    ["Thread", replies.length],
    ["Record"],
  ];
  const isSaved = saved.has(ref);
  const saveLabel = isSaved ? "Remove from saved" : "Save contribution";
  return (
    <dialog
      ref={dialog}
      className="rd-sheet"
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) close();
      }}
    >
      <div className="rd-shell">
        <header className="rd-toolbar">
          {trail.length > 0 ? (
            <button
              className="rd-action"
              type="button"
              onClick={back}
              title={"Back to " + trail.at(-1).title}
            >
              <ArrowLeft size={17} /> Back
            </button>
          ) : (
            <span className="rd-title">Contribution</span>
          )}
          <button
            className="rd-action rd-graph"
            type="button"
            onClick={() => onGraph(ref)}
            aria-label="Show in graph"
          >
            <Network size={17} />
            <span>Show in graph</span>
          </button>
          <button
            type="button"
            className="rd-action"
            onClick={() => toggleSaved(ref)}
            aria-pressed={isSaved}
            title={saveLabel}
            aria-label={saveLabel}
          >
            <Bookmark size={18} fill={isSaved ? "currentColor" : "none"} />
          </button>
          <button
            type="button"
            className="rd-action"
            aria-label="Close contribution"
            title="Close (Esc)"
            onClick={close}
          >
            <X size={19} />
          </button>
        </header>
        <div className="rd-scroll" ref={scroll} tabIndex={0} role="region" aria-label="Contribution details">
          <div className="rd-heading">
            <div className="rd-line">
              <Kind kind={item.kind} />
              <span>Block {num(item.height)}</span>
              <time dateTime={item.created_at}>{date(item.created_at, { year: "numeric" })}</time>
            </div>
            <h2 id={titleId} aria-live="polite">
              {item.title}
            </h2>
            {deps > 0 && (
              <button type="button" className="rd-action rd-deps" onClick={() => setTab("Links")}>
                <GitBranch size={15} /> {deps} direct {deps === 1 ? "dependency" : "dependencies"}{" "}
                <ChevronRight size={14} />
              </button>
            )}
          </div>
          <nav className="rd-nav" aria-label="Inspect contribution">
            {tabs.map(([label, count]) => (
              <button type="button" key={label} onClick={() => setTab(label)} aria-pressed={tab === label}>
                {label}
                {count != null && <span>{num(count)}</span>}
              </button>
            ))}
          </nav>
          <div className="rd-content" key={ref}>
            {replayBlock != null && lean?.byId.has(ref) && (
              <p className="ln-asof" role="note">
                Replaying block {num(replayBlock)}. This record shows the latest Lean evidence through block{" "}
                {num(lean.indexed_height)}.
              </p>
            )}
            {(tab === "Text" || tab === "Record") && (
              <Body
                {...{ detail, lean, model, visit }}
                status={record?.status}
                retry={() => setRetry((n) => n + 1)}
                showRecord={tab === "Record"}
              />
            )}
            {tab === "Links" && <Connections {...{ model, incoming, outgoing, visit }} />}
            {tab === "Thread" &&
              (replies.length ? (
                <section className="rd-group">
                  <h3>Responses</h3>
                  {replies.map(({ edge, depth }) => (
                    <LinkRow
                      key={keyOf(edge)}
                      model={model}
                      edge={edge}
                      incoming
                      depth={depth}
                      visit={visit}
                    />
                  ))}
                </section>
              ) : (
                <p className="rd-muted">No responses have been recorded yet.</p>
              ))}
          </div>
        </div>
      </div>
    </dialog>
  );
}

export default function Reader(props) {
  return props.item ? <Sheet key={props.endpoint} {...props} /> : null;
}
