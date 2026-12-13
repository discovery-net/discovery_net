import React, { useState, useEffect, useMemo, useRef, useCallback, lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/latin-500.css";
import {
  LayoutGrid,
  Compass,
  Waypoints,
  Network,
  Radio,
  Search,
  Bookmark,
  Moon,
  Sun,
  Layers,
  ArrowRight,
  ChevronDown,
  RefreshCw,
  Box,
  GitFork,
  Shapes,
  Database,
  ShieldCheck,
  Pause,
  Play,
  TriangleAlert,
  FileStack,
  Command,
} from "lucide-react";
import { appendGraph, makeModel, keyOf, date, clock, num } from "./model.mjs";
import { useHistory } from "./History.jsx";
import { Kind } from "./Kind.jsx";
import { colors, dimColors } from "./layout.mjs";
import { Graph, useMap } from "./Graph.jsx";
import "./style.css";
import { Explore, PeerNetwork, SearchDialog, ResultList } from "./Browse.jsx";
import Feed from "./Feed.jsx";
import SubjectChart from "./SubjectChart.jsx";
import { directory, fieldTitle } from "./atlas.mjs";
import { ActivityChart } from "./ActivityChart.jsx";
import mark from "./mark.svg";
import { LeanContext, LeanPanel, RecordBadge } from "./Lean.jsx";
import { verificationView } from "./lean.mjs";
const Reader = lazy(() => import("./Reader.jsx"));
const views = [
  ["overview", "Overview", LayoutGrid, "Network overview"],
  ["feed", "Feed", Radio, "Network feed"],
  ["explore", "Explore", Compass, "Explore mathematics"],
  ["graph", "Graph", Waypoints, "Knowledge graph"],
  ["lean", "Lean", ShieldCheck, "Lean verification"],
  ["network", "Network", Network, "Peer network"],
  ["saved", "Saved", Bookmark, "Saved contributions"],
];
function screen() {
  return views.some((v) => v[0] === location.hash.slice(1)) ? location.hash.slice(1) : "overview";
}
function readSaved(storageKey) {
  try {
    return new Set(JSON.parse(localStorage.getItem(storageKey) || "[]"));
  } catch {
    return new Set();
  }
}
function Shell({ theme, toggleTheme }) {
  const cached = useRef(null);
  const [view, setView] = useState(screen);
  const [dataset, setDataset] = useState(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const [live, setLive] = useState(true),
    [sourceOpen, setSource] = useState(false);
  const [search, setSearch] = useState(false),
    [reading, setReading] = useState(null),
    [focused, setFocus] = useState(null);
  const [area, setArea] = useState(null),
    [trace, setTrace] = useState(null);
  const endpoint = "/api";
  const storageKey = "discovery-saved";
  const [saved, setSaved] = useState(() => readSaved(storageKey));
  const sourceRef = useRef(null),
    pending = useRef(null);
  const graph = dataset?.graph,
    api = dataset?.snapshot,
    node = api?.node;
  const demo = node?.chain_id === "discovery-net-demo";
  const lean = error ? null : dataset?.lean;
  const model = useMemo(() => (graph ? makeModel(graph) : null), [graph]);
  const mapLayout = useMap(graph);
  const catalog = useMemo(() => (model ? directory(model) : null), [model]);
  const replay = useHistory(model, dataset?.height);
  useEffect(() => {
    if (view !== "overview" && view !== "graph") replay.seek(replay.max);
    else replay.stop();
  }, [view]);
  const toggleSaved = (id) =>
    setSaved((old) => {
      const s = new Set(old);
      s.has(id) ? s.delete(id) : s.add(id);
      try {
        localStorage.setItem(storageKey, JSON.stringify([...s]));
      } catch {}
      return s;
    });
  const refresh = useCallback(
    async (silent = false) => {
      if (pending.current) return;
      const ac = new AbortController();
      pending.current = ac;
      const get = async (route) => {
        const r = await fetch(endpoint + route, { signal: ac.signal, cache: "no-store" });
        if (!r.ok) throw new Error("Inspector unavailable. Check the local server and try again.");
        return r.json();
      };
      if (!silent) setBusy(true);
      try {
        const snapshot = await get("/node");
        // Fetch the graph only when the node advances. Local Lean checks
        // can complete without a new block, so poll their small snapshot too.
        const last = cached.current;
        const incremental =
          silent &&
          last?.chainId === snapshot.node.chain_id &&
          last.graph.indexed_height <= snapshot.node.application_height;
        const loadGraph = async () => {
          if (!incremental) return get("/graph");
          const h = last.graph.indexed_height;
          if (h === snapshot.node.application_height) return last.graph;
          return appendGraph(last.graph, await get("/graph?after_height=" + h));
        };
        const [next, checks] = await Promise.all([loadGraph(), get("/lean").catch(() => null)]);
        if (ac.signal.aborted) return;
        const unchanged =
          incremental &&
          next.contributions === last.graph.contributions &&
          next.relations === last.graph.relations;
        cached.current = { chainId: snapshot.node.chain_id, graph: next };
        const results = verificationView(checks, next.indexed_height);
        setDataset((old) => ({
          snapshot,
          graph: unchanged ? old.graph : next,
          height: next.indexed_height,
          lean: results,
          revision: (old?.revision ?? 0) + (unchanged ? 0 : 1),
        }));
        setError("");
      } catch (e) {
        if (!ac.signal.aborted)
          setError("Unable to reach the local inspector. Check the server and try again.");
      } finally {
        if (!ac.signal.aborted) {
          setBusy(false);
          pending.current = null;
        }
      }
    },
    [endpoint],
  );
  useEffect(() => {
    refresh();
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [refresh]);
  useEffect(() => {
    if (!live) return;
    const poll = setInterval(() => {
      if (!document.hidden) refresh(true);
    }, 5000);
    return () => clearInterval(poll);
  }, [live, refresh]);
  useEffect(() => {
    const change = () => {
      setView(screen());
      setTrace(null);
      setReading(null);
      setSearch(false);
      setSource(false);
      window.scrollTo(0, 0);
    };
    const key = (e) => {
      if (document.querySelector("dialog[open]")) return;
      if (
        ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") ||
        (e.key === "/" && !e.target.closest("input,select,textarea,button"))
      ) {
        e.preventDefault();
        setSearch(true);
        setSource(false);
      }
      if (e.key === "Escape") setSource(false);
    };
    const outside = (e) => {
      if (!sourceRef.current?.contains(e.target)) setSource(false);
    };
    window.addEventListener("hashchange", change);
    window.addEventListener("keydown", key);
    document.addEventListener("pointerdown", outside);
    return () => {
      window.removeEventListener("hashchange", change);
      window.removeEventListener("keydown", key);
      document.removeEventListener("pointerdown", outside);
    };
  }, []);
  const go = (v) => {
    if (v === view) {
      window.scrollTo(0, 0);
      return;
    }
    location.hash = v;
  };
  const open = (id) => {
    replay.stop();
    setSearch(false);
    setTrace(null);
    setReading(id);
  };
  const showGraph = (id) => {
    if (id) replay.seek(replay.max);
    setReading(null);
    setFocus(id);
    go("graph");
  };
  const browse = (id) => {
    setArea(id);
    go("explore");
  };
  const data = { model, open, saved, toggleSaved, endpoint, lean };
  const overview = view === "overview",
    full = view === "graph";
  const dest = views.find((v) => v[0] === view);
  const title = dest[3];
  useEffect(() => {
    document.title = title + " · Discovery Net Inspector";
  }, [title]);
  return (
    <LeanContext.Provider value={lean}>
      <a
        className="skip"
        href="#main"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById("main").focus();
        }}
      >
        Skip to content
      </a>
      <header className="mast">
        <div className="frame nav-shell">
          <a className="brand" href="#overview">
            <img src={mark} alt="" width="32" height="32" />
            Discovery Net
          </a>
          <nav aria-label="Inspector">
            {views.slice(0, -1).map(([id, title, Icon]) => (
              <a
                key={id}
                href={"#" + id}
                aria-current={view === id ? "page" : undefined}
                onClick={() => {
                  if (id === "graph") setFocus(null);
                  if (id === "explore") setArea(null);
                }}
              >
                <Icon size={17} />
                {title}
              </a>
            ))}
          </nav>
          <div className="utilities">
            <button
              aria-label="Search all contributions"
              aria-keyshortcuts="Meta+K Control+K /"
              className="search-launch"
              onClick={() => {
                replay.stop();
                setSearch(true);
              }}
            >
              <Search size={17} />
              <span>Search</span>
              <kbd aria-hidden="true">
                <Command size={12} />
                <span className="shortcut-k" />
              </kbd>
            </button>
            <a
              href="#saved"
              className="icon-btn"
              title="Saved contributions"
              aria-label="Saved contributions"
              aria-current={view === "saved" ? "page" : undefined}
            >
              <Bookmark fill={view === "saved" ? "currentColor" : "none"} />
            </a>
            <button
              className="icon-btn"
              aria-label={"Switch to " + (theme === "dark" ? "light" : "dark") + " mode"}
              title="Toggle theme"
              onClick={toggleTheme}
            >
              {theme === "dark" ? <Sun /> : <Moon />}
            </button>
          </div>
        </div>
      </header>
      <main className="frame" id="main" tabIndex="-1">
        <div className="titleline">
          <h1>{title}</h1>
          <div className="data-tools">
            <div className="source" ref={sourceRef}>
              <button
                className="btn source-choose"
                aria-expanded={sourceOpen}
                onClick={() => setSource(!sourceOpen)}
              >
                {demo ? <Box /> : <Database />}
                <span className="chain-name">{node?.chain_id || (demo ? "Demo" : "Local ledger")}</span>
                <span className={"archive-badge" + (!demo && live && !error && api ? " online" : "")}>
                  {error
                    ? "Offline"
                    : !api
                      ? "Connecting"
                      : !live
                        ? "Paused"
                        : demo
                          ? "Demo"
                          : node.catching_up
                            ? "Syncing"
                            : "Live"}
                </span>
                <ChevronDown size={14} />
              </button>
              {sourceOpen && (
                <div className="popover source-list">
                  <h3>{demo ? "Demo node" : "Connected node"}</h3>
                  <div className="node-info">
                    <b>{node?.moniker || "Local node"}</b>
                    <small>{node?.chain_id}</small>
                    <button
                      className="text-link"
                      onClick={() => {
                        setSource(false);
                        go("network");
                      }}
                    >
                      See peer network <ArrowRight />
                    </button>
                  </div>
                  <a className="classic-link" href="/classic/">
                    Open classic Inspector <ArrowRight size={14} />
                  </a>
                </div>
              )}
            </div>
            {api && (
              <button
                className="btn"
                aria-label={live ? "Pause updates" : "Resume updates"}
                title={live ? "Pause updates" : "Resume updates"}
                onClick={() => setLive((x) => !x)}
              >
                {live ? <Pause /> : <Play />}
                <span className="live-caption">{live ? "Pause" : "Resume"}</span>
              </button>
            )}
            <button
              className="btn reload"
              aria-label="Refresh data"
              title="Refresh data"
              disabled={busy}
              onClick={() => refresh()}
            >
              <RefreshCw className={busy ? "spinning" : ""} />
            </button>
          </div>
        </div>
        {error && (
          <div role="alert" className="load-error">
            <TriangleAlert />
            {error}
            <button onClick={() => refresh()} className="btn">
              Retry
            </button>
          </div>
        )}
        {!model && !error && (
          <div className="placeholder" role="status">
            Reading the local ledger…
          </div>
        )}
        {model && (
          <>
            {overview && (
              <>
                <Stats
                  catalog={catalog}
                  model={model}
                  node={node}
                  go={(v) => (v === "explore" ? browse(null) : v === "graph" ? showGraph(null) : go(v))}
                />
                <div className="dashboard">
                  <Graph
                    history={replay}
                    {...{ model, theme, layout: mapLayout, open, trace }}
                    expand={() => showGraph(null)}
                  />
                  <Latest
                    catalog={catalog}
                    theme={theme}
                    browse={browse}
                    history={replay}
                    model={model}
                    open={open}
                    go={go}
                    setTrace={setTrace}
                  />
                  {catalog ? (
                    <SubjectChart {...{ catalog, theme, browse, setTrace }} />
                  ) : (
                    <ActivityChart model={model} open={open} />
                  )}
                  <Areas
                    catalog={catalog}
                    history={replay}
                    model={model}
                    browse={browse}
                    layout={mapLayout}
                    theme={theme}
                    setTrace={setTrace}
                  />
                </div>
              </>
            )}
            {full && (
              <div className="map-full">
                <Graph
                  full
                  history={replay}
                  {...{ model, theme, layout: mapLayout, open, focus: focused, setFocus }}
                  expand={() => go("overview")}
                />
              </div>
            )}
            {view === "lean" && <LeanPanel {...{ lean, model, open, showGraph }} />}
            {view === "feed" && <Feed {...data} revision={dataset.revision} />}
            {view === "explore" && <Explore {...data} area={area} setArea={setArea} />}
            {view === "network" && <PeerNetwork demo={demo} api={api} />}
            {view === "saved" && (
              <ResultList
                {...data}
                rows={model.nodes.filter((n) => saved.has(keyOf(n)))}
                empty="Use the bookmark on a contribution to save it in this browser."
              />
            )}
            {search && <SearchDialog model={model} open={open} close={() => setSearch(false)} />}
            {model.byId.has(reading) && (
              <Suspense
                fallback={
                  <div className="reader-loading" role="status">
                    Opening record…
                  </div>
                }
              >
                <Reader
                  {...data}
                  replayBlock={replay.past ? replay.at : null}
                  item={model.byId.get(reading)}
                  close={() => setReading(null)}
                  onGraph={showGraph}
                />
              </Suspense>
            )}
            <footer className="base-note">
              <span>
                <Database size={14} />
                {demo ? "Demo · Simulated peer activity" : node.moniker}
              </span>
              {catalog && (
                <span className="msc-credit">
                  <a href="https://msc2020.org/" target="_blank" rel="noreferrer">
                    MSC2020
                  </a>{" "}
                  · MR &amp; zbMATH ·{" "}
                  <a
                    href="https://creativecommons.org/licenses/by-nc-sa/4.0/"
                    target="_blank"
                    rel="noreferrer"
                  >
                    CC BY-NC-SA 4.0
                  </a>
                </span>
              )}

              <span>
                Discovery Net Inspector <span>·</span> Read only
              </span>
            </footer>
          </>
        )}
      </main>
    </LeanContext.Provider>
  );
}
function Stats({ model, node, go, catalog }) {
  const items = catalog
    ? [
        ["Math areas", model.areas.length, Shapes, "explore"],
        ["Relations", model.edges.length, GitFork, "graph"],
        [
          catalog.research.length === 1 ? "Research item" : "Research items",
          catalog.research.length,
          FileStack,
          "feed",
        ],
        ["Block height", node.application_height, Layers, "network"],
      ]
    : [
        ["Contributions", model.nodes.length, FileStack, "feed"],
        ["Relations", model.edges.length, GitFork, "graph"],
        ["Math areas", model.areas.length, Shapes, "explore"],
        ["Block height", node.application_height, Layers, "network"],
      ];
  return (
    <div className="stats">
      {items.map(([label, value, Icon, v]) => (
        <button key={label} onClick={() => go(v)}>
          <Icon size={17} />
          {v === "network" ? (
            <>
              Height <b>{num(value)}</b>
            </>
          ) : (
            <>
              <b>{num(value)}</b> {label.toLowerCase()}
            </>
          )}
        </button>
      ))}
    </div>
  );
}
function Latest({ model, open, go, setTrace, history, catalog, theme, browse }) {
  const recent = useMemo(() => {
    if (catalog && !history.past) return catalog.entries.slice(0, 5);
    const filtered = history.past ? model.nodes.filter((n) => n.height <= history.at) : model.nodes;
    return filtered.slice(0, 5).map((node) => ({ node }));
  }, [model, catalog, history.at, history.past]);
  return (
    <section className="surface latest">
      <div className="panel-header">
        <h2>
          {history.past
            ? "As of block " + num(history.at)
            : catalog
              ? "Recent activity"
              : "Recent contributions"}
        </h2>
        <button className="text-link" onClick={() => go("feed")}>
          View all <ArrowRight />
        </button>
      </div>
      <div className="last-list">
        {recent.map(({ node: n, subject, last = n }) => (
          <button
            className="contribution"
            key={keyOf(n)}
            onMouseEnter={() => {
              if (!history.playing) setTrace(keyOf(n));
            }}
            onMouseLeave={() => setTrace(null)}
            onFocus={() => setTrace(keyOf(n))}
            onBlur={() => setTrace(null)}
            onClick={() => (subject ? browse(keyOf(n)) : open(keyOf(n)))}
          >
            <span className="last-meta">
              {subject ? (
                <span className="seed-label">
                  <i style={{ background: (theme === "dark" ? dimColors : colors)[subject.group] }} />
                  MSC {subject.code} <span>·</span> {num(subject.count)} subareas
                </span>
              ) : (
                <Kind kind={n.kind} />
              )}
              {!history.past && <RecordBadge id={keyOf(n)} />}
              <time
                dateTime={last.created_at}
                title={date(last.created_at) + " · " + clock(last.created_at) + " UTC"}
              >
                #{num(last.height)}
              </time>
            </span>
            <span className="last-title">{subject ? n.title.slice(8) : n.title}</span>
          </button>
        ))}
        {!model.nodes.length && <div className="blank">No signed contributions yet.</div>}
      </div>
    </section>
  );
}
function Areas({ model, browse, layout, theme, setTrace, history, catalog }) {
  const list = useMemo(
    () =>
      catalog
        ? catalog.ranked.slice(0, 5).map((s) => [s.root, s.count, s.group])
        : model.areas
            .map((a) => [a, model.children(keyOf(a)).length])
            .sort((a, b) => b[1] - a[1])
            .slice(0, 5),
    [model, catalog],
  );
  return (
    <section className="surface areas">
      <div className="panel-header">
        <h2>{catalog ? "Largest subjects" : "Top math areas"}</h2>
        <button className="text-link" onClick={() => browse(null)}>
          Explore <ArrowRight />
        </button>
      </div>
      <div className="area-list">
        {list.map(([n, count, group]) => (
          <button
            onMouseEnter={() => {
              if (!history.playing) setTrace(keyOf(n));
            }}
            onMouseLeave={() => setTrace(null)}
            onFocus={() => setTrace(keyOf(n))}
            onBlur={() => setTrace(null)}
            onClick={() => browse(keyOf(n))}
            key={keyOf(n)}
            title={
              catalog
                ? fieldTitle(n) + " · " + count + " subareas"
                : count + " direct contributions and subareas"
            }
          >
            <span>{catalog ? fieldTitle(n) : n.title}</span>
            <i>
              <b
                style={{
                  background: (theme === "dark" ? dimColors : colors)[
                    group ?? layout?.fields?.indexOf(keyOf(n))
                  ],
                  width: (100 * count) / Math.max(1, list[0][1]) + "%",
                }}
              />
            </i>
            <strong>{count}</strong>
          </button>
        ))}
      </div>
      {!list.length && <div className="blank">No areas have been published.</div>}
    </section>
  );
}
function App() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("dn-theme") === "dark" ? "dark" : "light";
    } catch {
      return "light";
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("dn-theme", theme);
    } catch {}
  }, [theme]);
  return <Shell theme={theme} toggleTheme={() => setTheme((v) => (v === "light" ? "dark" : "light"))} />;
}
const root = createRoot(document.getElementById("root"));
root.render(<App />);
