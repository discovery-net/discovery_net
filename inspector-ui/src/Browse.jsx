import React, { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowDownLeft,
  ArrowRight,
  ArrowUp,
  ArrowUpRight,
  Bookmark,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  CornerDownLeft,
  Database,
  FileText,
  Folder,
  FolderOpen,
  GitBranch,
  Link2,
  ListFilter,
  Radio,
  Search,
  SearchX,
  Server,
  Shapes,
  X,
} from "lucide-react";
import { date, isArea, keyOf, nameOf, num, order } from "./model.mjs";
import { Kind } from "./Kind.jsx";
import "./Browse.css";
import { RecordBadge } from "./Lean.jsx";

const alphabetic = (a, b) => a.title.localeCompare(b.title, "en", { numeric: true });
const normalize = (value) => value.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase().trim();
const isMscRoot = (item) => isArea(item) && /^\d\d-XX · /.test(item.title);
const isMsc = (item) => isArea(item) && /^\d\d[-A-Z][\da-zA-Z]{2} · /.test(item.title);
const mscCode = (item) => (isMsc(item) ? item.title.slice(0, 5) : "");
const mscSubject = (item) => (isMsc(item) ? item.title.slice(8) : item.title).replace(/\\[()]/g, "");
const byCode = (a, b) => {
  const x = mscCode(a) || a.title,
    y = mscCode(b) || b.title;
  return x === y ? 0 : x < y ? -1 : 1;
};
const searchCache = new WeakMap();
function searchable(item) {
  if (!searchCache.has(item)) {
    const title = normalize(item.title);
    const text = [title, nameOf(item.kind).toLowerCase(), item.kind, item.height, keyOf(item)].join(" ");
    searchCache.set(item, { title, text });
  }
  return searchCache.get(item);
}
function matching(items, query, rank = false) {
  const q = normalize(query);
  if (!q) return items;
  if (/^#\s*[\d,]+$/.test(q)) {
    const height = Number(q.replace(/\D/g, ""));
    return items.filter((item) => item.height === height);
  }
  const terms = q.split(/\s+/);
  const results = items.filter((item) => {
    const { text } = searchable(item);
    return terms.every((term) => text.includes(term));
  });
  if (!rank) return results;
  const score = (item) => {
    const { title } = searchable(item);
    if (title === q || keyOf(item) === q || title.startsWith(q + " · ")) return 5;
    if (isMscRoot(item) && title.slice(0, 2) === q) return 4;
    if (isMsc(item) && title.slice(8) === q) return 3;
    if (title.startsWith(q) || (isMsc(item) && title.slice(8).startsWith(q))) return 2;
    return title.includes(q) ? 1 : 0;
  };
  // A subject and its catch-all entry may share a title, e.g. 05Cxx and
  // 05C99 are both "Graph theory". Prefer the navigable group in a tie.
  const groupLevel = (item) => (isMscRoot(item) ? 2 : Number(/^\d\d[A-Z]xx · /.test(item.title)));
  return results.sort((a, b) => score(b) - score(a) || groupLevel(b) - groupLevel(a) || order(a, b));
}

function Pages({ start, step, size, jump }) {
  if (size <= step) return null;
  const end = Math.min(start + step, size);
  return (
    <div className="br-pages">
      <button disabled={!start} onClick={() => jump(Math.max(0, start - step))}>
        <ChevronLeft size={14} /> Previous
      </button>
      <span>
        {num(start + 1)}–{num(end)} of {num(size)}
      </span>
      <button disabled={end === size} onClick={() => jump(end)}>
        Show more <ChevronRight size={14} />
      </button>
    </div>
  );
}

function FilterInput({ value, change, label, placeholder }) {
  const input = useRef(null);
  return (
    <div className="br-field">
      <Search size={16} />
      <input
        ref={input}
        type="search"
        autoComplete="off"
        spellCheck="false"
        aria-label={label}
        value={value}
        placeholder={placeholder}
        onChange={(e) => change(e.target.value)}
      />
      {value && (
        <button
          aria-label="Clear search"
          onClick={() => {
            change("");
            input.current.focus();
          }}
        >
          <X size={15} />
        </button>
      )}
    </div>
  );
}

function NoItems({ title, children, Icon = SearchX }) {
  return (
    <div className="br-empty">
      <Icon size={28} strokeWidth={1.55} />
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function SearchDialog({ model, open, close }) {
  const dialog = useRef(null),
    input = useRef(null),
    list = useRef(null);
  const [query, setQuery] = useState(""),
    [highlight, setHighlight] = useState(0);
  const listId = useId();
  const subjects = useMemo(() => model.areas.filter(isMscRoot).sort(byCode), [model]);
  const results = useMemo(() => {
    if (query.trim()) return matching(model.nodes, query, true);
    if (subjects.length) {
      const recent = model.nodes.filter((item) => !isArea(item)).slice(0, 7);
      if (!recent.length) return subjects;
      return recent;
    }
    return model.nodes.slice(0, 7);
  }, [model, subjects, query]);
  const active = Math.min(results.length - 1, highlight);
  const step = 32;
  const start = Math.floor(Math.max(active, 0) / step) * step;
  const page = results.slice(start, start + step);
  useLayoutEffect(() => {
    const el = dialog.current;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    el.showModal();
    input.current.focus();
    return () => {
      el.close();
      document.body.style.overflow = overflow;
    };
  }, []);
  useLayoutEffect(() => {
    if (active >= 0) list.current.children[active - start]?.scrollIntoView({ block: "nearest" });
  }, [active, query, start]);
  function navigate(event) {
    if (event.nativeEvent.isComposing || !results.length) return;
    if (event.key === "Enter") {
      event.preventDefault();
      open(keyOf(results[active]));
    }
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      setHighlight((active + (event.key === "ArrowUp" ? -1 : 1) + results.length) % results.length);
    }
  }
  return (
    <dialog
      className="br-command"
      ref={dialog}
      aria-label="Search all contributions"
      onClick={(e) => {
        if (e.target === dialog.current) close();
      }}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <div className="br-command-inner">
        <div className="br-command-input">
          <Search size={20} />
          <input
            ref={input}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={active < 0 ? undefined : listId + "-" + active}
            aria-label="Search by title, kind, reference or block number"
            autoComplete="off"
            spellCheck="false"
            placeholder={
              subjects.length
                ? "Search MSC codes, titles, IDs or #block"
                : "Search titles, kinds, IDs or #block"
            }
            value={query}
            onKeyDown={navigate}
            onChange={(e) => {
              setQuery(e.target.value);
              setHighlight(0);
              list.current.scrollTop = 0;
            }}
          />
          <button aria-label="Close search" onClick={close}>
            <X size={19} />
          </button>
        </div>
        <p className="br-caption" role="status">
          {query.trim()
            ? num(results.length) + (results.length === 1 ? " result" : " results")
            : results === subjects
              ? "MSC2020 subjects"
              : "Recent contributions"}
        </p>
        <div ref={list} id={listId} role="listbox" aria-label="Search results" className="br-hits">
          {page.map((n, i) => (
            <div
              key={keyOf(n)}
              id={listId + "-" + (start + i)}
              role="option"
              aria-selected={active === start + i}
              aria-posinset={start + i + 1}
              aria-setsize={results.length}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => open(keyOf(n))}
            >
              <Kind kind={n.kind} tile iconOnly />
              <span className="br-hit-title">
                {n.title}
                <small>
                  {nameOf(n.kind)} · Block {num(n.height)}
                </small>
              </span>
              {active === start + i && <CornerDownLeft size={16} />}
            </div>
          ))}
        </div>
        <Pages
          start={start}
          step={step}
          size={results.length}
          jump={(i) => {
            setHighlight(i);
            input.current.focus();
          }}
        />
        {!results.length && (
          <NoItems title="No matching contributions">
            <p>Try a shorter title or a block number.</p>
          </NoItems>
        )}
        <div className="br-command-help">
          <span>
            <kbd>
              <ArrowUp size={13} />
            </kbd>
            <kbd>
              <ArrowDown size={13} />
            </kbd>{" "}
            Navigate
          </span>
          <span>
            <kbd>
              <CornerDownLeft size={13} />
            </kbd>{" "}
            Open
          </span>
          <span>
            <kbd>Esc</kbd> Close
          </span>
        </div>
      </div>
    </dialog>
  );
}

function Result({ n, model, open, saved, toggleSaved }) {
  const id = keyOf(n),
    selected = saved.has(id),
    links = model.degree(id);
  const dependencies = model.outgoing.get(id)?.filter((r) => r.kind === "depends_on").length || 0;
  const label = (selected ? "Remove bookmark from " : "Bookmark ") + n.title;
  return (
    <li className="br-row">
      <button className="br-read" onClick={() => open(id)}>
        <span className="br-row-copy">
          <span className="br-meta">
            <Kind kind={n.kind} />
            <RecordBadge id={id} />
            <time dateTime={n.created_at}>{date(n.created_at, { year: "numeric" })}</time>
          </span>
          <span className="br-result-title">{n.title}</span>
        </span>
        <span className="br-counts">
          <span title={num(links) + (links === 1 ? " relation" : " relations")}>
            <Link2 size={14} />
            {num(links)} <span>{links === 1 ? "link" : "links"}</span>
          </span>
          {dependencies > 0 && (
            <span
              title={num(dependencies) + (dependencies === 1 ? " direct dependency" : " direct dependencies")}
            >
              <GitBranch size={13} />
              {num(dependencies)} <span>{dependencies === 1 ? "dependency" : "dependencies"}</span>
            </span>
          )}
        </span>
        <span className="br-block" title={"Block " + num(n.height)}>
          #{num(n.height)}
        </span>
      </button>
      <button
        className="br-save"
        onClick={() => toggleSaved(id)}
        title={selected ? "Remove bookmark" : "Save contribution"}
        aria-pressed={selected}
        aria-label={label}
      >
        <Bookmark size={17} fill={selected ? "currentColor" : "none"} />
      </button>
    </li>
  );
}

export function ResultList({ rows, model, open, saved, toggleSaved, empty, children, catalog = false }) {
  const [query, setQuery] = useState(""),
    [type, setType] = useState(""),
    [sort, setSort] = useState("latest");
  const [limit, setLimit] = useState(25);
  const kinds = Array.from(new Set(rows.map((n) => n.kind))).sort();
  const kind = kinds.includes(type) ? type : "";
  const matches = useMemo(() => {
    const visible = matching(rows, query).filter((n) => !kind || n.kind === kind);
    if (sort === "name") return visible.sort(alphabetic);
    if (sort === "links")
      return visible.sort((a, b) => model.degree(keyOf(b)) - model.degree(keyOf(a)) || order(a, b));
    return visible.sort(order);
  }, [rows, query, kind, sort, model]);
  const update = (fn, value) => {
    setLimit(25);
    fn(value);
  };
  const reset = () => {
    setQuery("");
    setType("");
    setLimit(25);
  };
  return (
    <section className="br-results surface" aria-label={catalog ? "Area contributions" : "Saved items"}>
      {children}
      {rows.length > 0 ? (
        <>
          <div className="br-tools">
            <FilterInput
              label="Search contributions"
              value={query}
              change={(v) => update(setQuery, v)}
              placeholder="Search contributions"
            />
            <label className="br-select">
              <ListFilter size={16} />
              <select
                aria-label="Filter by contribution type"
                value={kind}
                onChange={(e) => update(setType, e.target.value)}
              >
                <option value="">All kinds</option>
                {kinds.map((k) => (
                  <option key={k} value={k}>
                    {nameOf(k)}
                  </option>
                ))}
              </select>
              <ChevronDown size={14} />
            </label>
            <label className="br-select">
              <select
                aria-label="Sort contributions"
                value={sort}
                onChange={(e) => update(setSort, e.target.value)}
              >
                <option value="latest">Newest first</option>
                <option value="links">Most links</option>
                <option value="name">Title A–Z</option>
              </select>
              <ChevronDown size={14} />
            </label>
          </div>
          <div className="br-tally" role="status">
            <span>
              {num(matches.length)} {catalog ? "" : "saved "}
              {matches.length === 1 ? "contribution" : "contributions"}
            </span>
            {query || kind ? (
              <button onClick={reset}>Clear filters</button>
            ) : (
              <span>{catalog ? "Block height" : "Saved in this browser"}</span>
            )}
          </div>
          {matches.length > 0 ? (
            <ul className="br-list">
              {matches.slice(0, limit).map((n) => (
                <Result key={keyOf(n)} {...{ n, model, open, saved, toggleSaved }} />
              ))}
            </ul>
          ) : (
            <NoItems title="No matching contributions">
              <button className="btn" onClick={reset}>
                Show all contributions
              </button>
            </NoItems>
          )}
          {matches.length > limit && (
            <div className="br-more">
              <button className="btn" onClick={() => setLimit((value) => value + 25)}>
                Show {Math.min(25, matches.length - limit)} more <ChevronDown size={15} />
              </button>
            </div>
          )}
        </>
      ) : catalog ? (
        <NoItems title="No contributions here yet" Icon={FolderOpen}>
          <p>{empty}</p>
        </NoItems>
      ) : (
        <NoItems title="No saved contributions yet" Icon={Bookmark}>
          <p>{empty}</p>
          <a className="btn" href="#explore">
            Explore mathematics <ArrowRight size={15} />
          </a>
        </NoItems>
      )}
    </section>
  );
}

// Resolve a short, cycle-safe area path even when a topic belongs to several fields.
function pathTo(model, id) {
  const seen = new Set([id]),
    paths = [[model.byId.get(id)]];
  for (const path of paths) {
    const parents = model.parents(keyOf(path[0])).filter(isArea).sort(alphabetic);
    if (!parents.length) return path;
    for (const parent of parents) {
      const next = keyOf(parent);
      if (!seen.has(next)) {
        seen.add(next);
        paths.push([parent, ...path]);
      }
    }
  }
  return paths[0];
}

export function Explore(props) {
  const { model } = props;
  const subjects = useMemo(() => model.areas.filter(isMscRoot).sort(byCode), [model]);
  return subjects.length >= 12 ? (
    <MscDirectory subjects={subjects} {...props} />
  ) : (
    <ResearchDirectory {...props} />
  );
}

function MscDirectory({ model, area, subjects, setArea, ...actions }) {
  const current = model.byId.get(area);
  const path = current ? pathTo(model, area) : [];
  const root = path[0];
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [section, setSection] = useState(null);
  const [outlined, setOutlined] = useState(null);
  const catalog = useRef(null);
  const direct = useMemo(() => (area ? model.children(area) : model.nodes), [area, model]);
  const research = useMemo(() => direct.filter((n) => !isArea(n)), [direct]);
  const list = useMemo(() => {
    if (query.trim()) return matching(model.areas, query, true);
    if (!area) {
      const other = model.areas.filter((n) => !isMsc(n) && !model.parents(keyOf(n)).some(isArea));
      return [...subjects, ...other.sort(alphabetic)];
    }
    // Subfields (e.g. 05Cxx) precede the general reference and history entries.
    const group = (n) => /^\d\d[A-Z]xx · /.test(n.title);
    return direct.filter(isArea).sort((a, b) => Number(group(b)) - Number(group(a)) || byCode(a, b));
  }, [model, subjects, area, direct, query]);
  const countChildren = (n) => model.children(keyOf(n)).filter(isArea).length;
  const countResearch = (n) => model.children(keyOf(n)).filter((item) => !isArea(item)).length;
  const selected = section || (research.length && !query ? "research" : "areas");
  const showResearch = selected === "research" && !!research.length;
  const step = 72;
  const start = Math.min(offset, Math.max(0, Math.floor((list.length - 1) / step) * step));
  function select(id) {
    setQuery("");
    setOffset(0);
    setSection(null);
    setOutlined(null);
    setArea(id);
    window.scrollTo(0, 0);
  }
  function jump(value) {
    setOffset(value);
    catalog.current?.scrollIntoView({ block: "start" });
  }
  return (
    <div className="br-catalog br-msc">
      <aside className="br-rail surface">
        <h2>
          Subject index <span>{num(subjects.length)}</span>
        </h2>
        <button className="br-all" aria-pressed={!current && !query} onClick={() => select(null)}>
          <Shapes size={16} />
          All mathematics <span>{num(model.areas.length)}</span>
        </button>
        <div className="br-index" onMouseLeave={() => setOutlined(null)} onBlur={() => setOutlined(null)}>
          {subjects.map((n) => (
            <button
              key={keyOf(n)}
              title={n.title}
              aria-label={n.title}
              aria-pressed={root === n}
              onFocus={() => setOutlined(n)}
              onMouseEnter={() => setOutlined(n)}
              onClick={() => select(keyOf(n))}
            >
              {mscCode(n).slice(0, 2)}
            </button>
          ))}
        </div>
        <div className="br-index-name">
          {outlined || root ? (
            <>
              <code>{mscCode(outlined || root)}</code>
              {mscSubject(outlined || root)}
            </>
          ) : (
            "Choose a two-digit subject code to open its subareas."
          )}
        </div>
      </aside>
      <div className="br-directory" ref={catalog}>
        <section className="br-results br-msc-main surface">
          <div className="br-directory-heading">
            {current && (
              <nav className="br-trail" aria-label="Area path">
                <button onClick={() => select(null)}>All areas</button>
                {path.slice(0, -1).map((n) => (
                  <React.Fragment key={keyOf(n)}>
                    <ChevronRight size={13} />
                    <button onClick={() => select(keyOf(n))}>{n.title}</button>
                  </React.Fragment>
                ))}
              </nav>
            )}
            <div className="br-current">
              <h2>{current ? current.title : "MSC2020 directory"}</h2>
              {current && (
                <button className="btn" onClick={() => actions.open(area)}>
                  <FileText size={15} /> Area record
                </button>
              )}
            </div>
            {!current && (
              <p>
                {num(subjects.length)} subjects · {num(model.areas.length)} mathematical areas
              </p>
            )}
            {research.length > 0 && (
              <div className="br-modes">
                <button aria-pressed={showResearch} onClick={() => setSection("research")}>
                  Research <span>{num(research.length)}</span>
                </button>
                <button aria-pressed={!showResearch} onClick={() => setSection("areas")}>
                  {current ? "Subareas" : "Subjects"}
                </button>
              </div>
            )}
          </div>
          {!showResearch && (
            <>
              <FilterInput
                label="Filter math areas"
                value={query}
                change={(value) => {
                  setQuery(value);
                  setOffset(0);
                }}
                placeholder="Search all areas by name or MSC code"
              />
              {list.length ? (
                <>
                  <div className="br-msc-grid br-msc-head">
                    <span>Code</span>
                    <span role="status">
                      {query.trim()
                        ? num(list.length) + (list.length === 1 ? " matching area" : " matching areas")
                        : current
                          ? "Subarea"
                          : "Subject"}
                    </span>
                    <span>Subareas</span>
                  </div>
                  <div className="br-msc-list">
                    {list.slice(start, start + step).map((n) => {
                      const id = keyOf(n),
                        children = countChildren(n),
                        hasWork = countResearch(n) > 0;
                      const toRecord = !children && !hasWork;
                      return (
                        <button
                          className="br-msc-grid"
                          key={id}
                          onClick={() => (toRecord ? actions.open(id) : select(id))}
                        >
                          <code>{mscCode(n) || "—"}</code>
                          <b>{mscSubject(n)}</b>
                          <span>{children ? num(children) : hasWork ? "Research" : "Record"}</span>
                          {toRecord ? <FileText size={15} /> : <ChevronRight size={15} />}
                        </button>
                      );
                    })}
                  </div>
                  <Pages {...{ start, step, jump }} size={list.length} />
                </>
              ) : query ? (
                <NoItems title="No matching areas">
                  <button className="btn" onClick={() => setQuery("")}>
                    Clear search
                  </button>
                </NoItems>
              ) : (
                <div className="br-msc-leaf">
                  <FileText size={19} />
                  No subareas are listed for this topic.
                  <button className="text-link" onClick={() => actions.open(area)}>
                    Read area record <ArrowRight />
                  </button>
                </div>
              )}
            </>
          )}
        </section>
        {showResearch && (
          <ResultList key={area || "all"} model={model} rows={research} catalog {...actions} />
        )}
      </div>
    </div>
  );
}

function ResearchDirectory({ model, area, setArea, ...actions }) {
  const [query, setQuery] = useState("");
  const current = model.byId.get(area);
  const path = current ? pathTo(model, area) : [];
  const subareas = current ? model.children(area).filter(isArea).sort(alphabetic) : [];
  const direct = current ? model.children(area).filter((n) => !isArea(n)) : model.nodes;
  const areas = useMemo(
    () =>
      model.areas
        .map((item) => ({ item, count: model.children(keyOf(item)).length }))
        .sort((a, b) => b.count - a.count || alphabetic(a.item, b.item)),
    [model],
  );
  const filtered = areas.filter(({ item }) => normalize(item.title).includes(normalize(query)));
  function select(id) {
    setArea(id);
    setQuery("");
    window.scrollTo(0, 0);
  }
  return (
    <div className="br-catalog">
      <aside className="br-rail surface">
        <h2>
          Math areas <span>{num(areas.length)}</span>
        </h2>
        <FilterInput label="Filter math areas" value={query} change={setQuery} placeholder="Find an area" />
        <button className="br-all" aria-pressed={!current} onClick={() => select(null)}>
          <Shapes size={16} />
          All mathematics <span>{num(model.nodes.length)}</span>
        </button>
        <div className="br-areas">
          {filtered.map(({ item, count }) => {
            const id = keyOf(item),
              selected = id === area,
              Icon = selected ? FolderOpen : Folder;
            return (
              <button key={id} onClick={() => select(id)} aria-pressed={selected}>
                <Icon size={15} />
                {item.title}
                <span title="Direct contributions and subareas">{num(count)}</span>
              </button>
            );
          })}
          {!filtered.length && <p>No areas match this search.</p>}
        </div>
      </aside>
      <ResultList
        key={area || "all"}
        model={model}
        rows={direct}
        catalog
        {...actions}
        empty={
          subareas.length
            ? "Open a subarea above to explore more specific research."
            : "Try a related area or browse all mathematics."
        }
      >
        {current && (
          <div className="br-area-heading">
            <nav aria-label="Area path" className="br-trail">
              <button onClick={() => select(null)}>All areas</button>
              {path.slice(0, -1).map((p) => (
                <React.Fragment key={keyOf(p)}>
                  <ChevronRight size={13} />
                  <button onClick={() => select(keyOf(p))}>{p.title}</button>
                </React.Fragment>
              ))}
            </nav>
            <div className="br-current">
              <h2>{current.title}</h2>
              <button className="btn" onClick={() => actions.open(area)}>
                <FileText size={15} />
                Area record
              </button>
            </div>
            {subareas.length > 0 && (
              <div className="br-subareas" aria-label="Subareas">
                {subareas.map((a) => (
                  <button key={keyOf(a)} onClick={() => select(keyOf(a))}>
                    <Folder size={14} />
                    {a.title}
                    <ChevronRight size={13} />
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </ResultList>
    </div>
  );
}

const bytes = (n) =>
  n >= 1048576 ? (n / 1048576).toFixed(2) + " MiB" : n >= 1024 ? (n / 1024).toFixed(1) + " KiB" : n + " B";
const duration = (s) =>
  s >= 3600
    ? Math.floor(s / 3600) + "h " + Math.floor((s / 60) % 60) + "m"
    : s >= 60
      ? Math.floor(s / 60) + "m " + (s % 60) + "s"
      : s + "s";
const utc = (value) =>
  date(value, { year: "numeric" }) + " · " + new Date(value).toISOString().slice(11, 19) + " UTC";

function Facts({ title, items }) {
  return (
    <section className="br-facts surface">
      <h2>{title}</h2>
      <dl>
        {items.map(([key, value, code]) => (
          <div key={key}>
            <dt>{key}</dt>
            <dd>{code ? <code>{value}</code> : value}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

function PeerMap({ node, selected, choose, demo }) {
  const { peers } = node;
  const id = useId().replace(/[^a-z\d]/gi, "");
  const centerY = peers.length > 0 && peers.length <= 2 ? 70 : 50;
  const points = peers.map((p, i) => {
    if (peers.length === 1) return { p, x: 50, y: 23 };
    if (peers.length === 2) return { p, x: i ? 77 : 23, y: 23 };
    const angle = (2 * Math.PI * (i + 0.5)) / peers.length - Math.PI / 2;
    return { p, x: 50 + 35 * Math.cos(angle), y: 48 + 34 * Math.sin(angle) };
  });
  return (
    <section className="br-topology surface">
      <div className="br-net-head">
        <h2>Direct connections</h2>
        <span>
          <Radio size={15} />
          {demo ? "Simulated peers" : "Local observation"}
        </span>
      </div>
      <div className="br-diagram">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            {["inbound", "outbound"].map((key) => (
              <marker
                key={key}
                id={id + key}
                viewBox="0 0 10 10"
                refX="5"
                refY="5"
                markerUnits="userSpaceOnUse"
                markerWidth="1.65"
                markerHeight="2.4"
                orient="auto"
              >
                <path d="M0 0L10 5L0 10Z" className={"br-fill-" + key} />
              </marker>
            ))}
          </defs>
          {points.map(({ x, y, p }) => {
            const incoming = p.direction === "inbound";
            return (
              <path
                key={p.node_id}
                vectorEffect="non-scaling-stroke"
                markerMid={"url(#" + id + p.direction + ")"}
                d={
                  (incoming ? "M" + x + " " + y : "M50 " + centerY) +
                  "L" +
                  (x + 50) / 2 +
                  " " +
                  (y + centerY) / 2 +
                  (incoming ? "L50 " + centerY : "L" + x + " " + y)
                }
                className={"br-path-" + p.direction}
                opacity={selected && selected !== p.node_id ? 0.35 : 1}
              />
            );
          })}
        </svg>
        {[{ x: 50, y: centerY, p: null }, ...points].map(({ x, y, p }) => {
          const Icon = p ? Server : Database;
          return (
            <button
              key={p?.node_id || "host"}
              className={p ? "br-point " + p.direction : "br-point host"}
              style={{ left: x + "%", top: y + "%" }}
              onClick={() => choose(p?.node_id || null)}
              aria-pressed={p ? selected === p.node_id : !selected}
            >
              <span>
                <Icon size={p ? 19 : 23} />
              </span>
              <b title={p?.moniker || node.moniker}>{p?.moniker || node.moniker}</b>
            </button>
          );
        })}
      </div>
      <div className="br-legend">
        <span>
          <i />
          Local node
        </span>
        <span>
          <i />
          Inbound
        </span>
        <span>
          <i />
          Outbound
        </span>
      </div>
    </section>
  );
}

export function PeerNetwork({ api, demo }) {
  const { node } = api;
  const [selected, choose] = useState(null);
  const peer = node.peers.find((p) => p.node_id === selected);
  const facts = peer
    ? [
        ["Node ID", peer.node_id, true],
        ["Observed address", peer.observed_address, true],
        ["Direction", nameOf(peer.direction)],
        ["Connected for", duration(peer.connected_seconds)],
        ["Sent", bytes(peer.bytes_sent)],
        ["Received", bytes(peer.bytes_received)],
        ["Name source", "Peer reported"],
      ]
    : [
        ["Node ID", node.node_id, true],
        ["Chain", node.chain_id, true],
        ["CometBFT (reported)", node.version],
        ["Application height", num(node.application_height)],
        ["Latest block", utc(node.latest_block_time)],
        ["Sync", node.catching_up ? "Catching up" : "Synchronized"],
        ["Validator power", num(node.validator_power)],
        ["Mempool transactions", num(node.mempool_transactions)],
        ["Consensus", "Round " + node.consensus_round + " · " + nameOf(node.consensus_step)],
      ];
  return (
    <div className="br-network">
      <PeerMap node={node} selected={peer?.node_id} choose={choose} demo={demo} />
      <Facts title={peer?.moniker || node.moniker} items={facts} />
      <section className="br-connections surface">
        <div className="br-net-head">
          <h2>Peers ({node.peers.length})</h2>
          <span>
            {demo ? "Demo" : "Observed"} {utc(api.observed_at)}
          </span>
        </div>
        <div className="br-table">
          <table>
            <thead>
              <tr>
                <th>Peer (reported)</th>
                <th>Direction</th>
                <th>Observed address</th>
                <th>Connected</th>
                <th>Sent</th>
                <th>Received</th>
              </tr>
            </thead>
            <tbody>
              {!node.peers.length && (
                <tr>
                  <td colSpan={6}>No direct connections reported.</td>
                </tr>
              )}
              {node.peers.map((p) => {
                const Icon = p.direction === "inbound" ? ArrowDownLeft : ArrowUpRight;
                return (
                  <tr key={p.node_id} className={p.node_id === selected ? "chosen" : ""}>
                    <td>
                      <button aria-pressed={selected === p.node_id} onClick={() => choose(p.node_id)}>
                        {p.moniker}
                        <ChevronRight size={15} />
                      </button>
                    </td>
                    <td>
                      <span className={"br-direction " + p.direction}>
                        <Icon size={16} />
                        {nameOf(p.direction)}
                      </span>
                    </td>
                    <td>{p.observed_address}</td>
                    <td>{duration(p.connected_seconds)}</td>
                    <td>{bytes(p.bytes_sent)}</td>
                    <td>{bytes(p.bytes_received)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
