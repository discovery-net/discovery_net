import React, { useContext, useState, useLayoutEffect, useEffect, useMemo, useRef, useCallback } from "react";
import { select, zoom, zoomIdentity } from "d3";
import {
  Plus,
  Minus,
  Minimize2,
  Expand,
  Info,
  Scan,
  ChevronDown,
  X,
  SlidersHorizontal,
  MoveUpRight,
} from "lucide-react";
import { colors, dimColors } from "./layout.mjs";
import { num, nameOf } from "./model.mjs";
import { fieldTitle } from "./atlas.mjs";
import { Replay } from "./History.jsx";
import { LeanContext, RecordBadge } from "./Lean.jsx";
import { judgment } from "./lean.mjs";
import { Kind } from "./Kind.jsx";

export function useMap(graph) {
  const [result, setResult] = useState(null);
  useEffect(() => {
    if (!graph) return;
    const worker = new Worker(new URL("./layout.worker.js", import.meta.url), { type: "module" });
    worker.onmessage = (e) => {
      setResult({ graph, data: e.data });
      worker.terminate();
    };
    worker.onerror = () => {
      setResult({ graph, data: { error: true } });
      worker.terminate();
    };
    worker.postMessage(graph);
    return () => worker.terminate();
  }, [graph]);
  return result && result.graph === graph ? result.data : null;
}
function placeText(ctx, p, title, w, h, occupied, small) {
  // Keep the zoom controls clear of labels.
  const maxX = small ? 53 : 54;
  const avoidButtons = p.py > h - 115 && p.px > w - 165;
  const limit = small ? 16 : 27;
  const words = title.split(" ");
  const rows = [""];
  for (const word of words) {
    const i = rows.length - 1;
    if (rows[i] && rows[i].length + word.length >= limit) rows.push(word);
    else rows[i] = (rows[i] + " " + word).trim();
  }
  if (rows.length > 2 || rows.some((line) => line.length > limit)) {
    rows.splice(0, rows.length, title.slice(0, limit - 1).trimEnd() + "…");
  }
  const width = Math.max(...rows.map((row) => ctx.measureText(row).width)) + (small ? 11 : 16),
    height = (small ? 21 : 24) + (rows.length - 1) * 14;
  const gap = p.r + 5;
  for (const [ox, oy] of [
    [-width / 2, gap],
    [-width / 2, -gap - height],
    [gap, -height / 2],
    [-gap - width, -height / 2],
  ]) {
    const x = Math.min(Math.max(p.px + ox, 5), w - width - 5 - (avoidButtons ? maxX : 0)),
      y = p.py + oy;
    if (
      y < 4 ||
      y + height > h - 4 ||
      occupied.some(
        (b) => x < b.x + b.w + 3 && x + width + 3 > b.x && y < b.y + b.h + 3 && y + height + 3 > b.y,
      )
    )
      continue;
    occupied.push({ x, y, w: width, h: height });
    return { x, y, width, height, rows };
  }
}

function scaled(n, w, h, total) {
  if (total > 11) return [pad(w) + n.x * (w - 2 * pad(w)), 24 + n.y * (h - 48)];
  const cols = w < 600 ? 2 : 4,
    row = Math.floor((total - 1 - n.index) / cols);
  const x = (total - 1 - n.index) % cols;
  const rows = Math.ceil(total / cols);
  return [(((row % 2 ? cols - 1 - x : x) + 0.5) / cols) * w, (row + 0.5) * ((h - 34) / rows)];
}
const pad = (w) => (w < 550 ? 24 : 38);
function NetworkMap({
  model,
  layout,
  theme,
  focus,
  highlighted,
  open,
  full,
  setFocus,
  trace,
  at,
  past,
  centered,
  clearCenter,
}) {
  const canvas = useRef(null),
    wrap = useRef(null),
    current = useRef(zoomIdentity),
    points = useRef([]),
    labels = useRef([]);
  const previousTarget = useRef(null);
  const behavior = useRef(null),
    frame = useRef(0),
    highlight = useRef(null),
    paint = useRef(null);
  const [tip, setTip] = useState(null);
  const night = theme === "dark";
  const schedule = useCallback(() => {
    cancelAnimationFrame(frame.current);
    frame.current = requestAnimationFrame(() => paint.current?.());
  }, []);
  const nodeIndex = useMemo(() => new Map(layout.nodes.map((n) => [n.id, n])), [layout]);
  const jump = useCallback(
    (id) => {
      const n = nodeIndex.get(id);
      if (!canvas.current || !behavior.current || !n) return;
      const { clientWidth: w, clientHeight: h } = canvas.current;
      const k = layout.atlas
        ? n.level === 0
          ? 3.25
          : 7.25
        : layout.nodes.length < 24
          ? 1.25
          : w < 540
            ? 2.85
            : 2.15;
      const [x, y] = scaled(n, w, h, layout.nodes.length);
      select(canvas.current).call(
        behavior.current.transform,
        zoomIdentity.translate(w / 2 - k * x, h / 2 - k * y).scale(k),
      );
    },
    [layout, nodeIndex],
  );

  useLayoutEffect(() => {
    const el = canvas.current;
    let active = true;
    const draw = () => {
      if (!active) return;
      const w = el.clientWidth,
        h = el.clientHeight;
      if (!w || !h) return;
      const ratio = Math.min(window.devicePixelRatio || 1, 2.5);
      if (el.width !== Math.round(w * ratio) || el.height !== Math.round(h * ratio)) {
        el.width = Math.round(w * ratio);
        el.height = Math.round(h * ratio);
      }
      const ctx = el.getContext("2d");
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const t = current.current,
        compact = w < 540,
        small = layout.nodes.length < 32;
      const palette = night ? dimColors : colors;
      const requested =
        (highlighted && !highlighted.has(highlight.current) ? null : highlight.current) || trace || focus;
      const directed = requested && nodeIndex.get(requested)?.height <= at ? requested : null;
      const related = new Set();
      const scale =
        (small ? 1.14 : Math.min(1.33, Math.max(0.67, Math.min(w / 865, h / 445)))) *
        Math.min(2, Math.sqrt(t.k));
      const pts = layout.nodes.map((n) => {
        const [x, y] = scaled(n, w, h, layout.nodes.length);
        return {
          ...n,
          px: t.applyX(x),
          py: t.applyY(y),
          r: Math.max(layout.atlas ? 0.57 : 1.3, (small ? Math.max(7, n.radius) : n.radius) * scale),
          c: palette[n.group] || (night ? "#9cabc0" : "#7385aa"),
          present: n.height <= at,
          shown: n.height <= at && (!highlighted || highlighted.has(n.id)),
        };
      });
      points.current = pts;
      ctx.lineCap = "round";
      // Batch related links by colour, leaving genuine cross-field links visible underneath.
      const paths = Array.from({ length: palette.length + 2 }, () => new Path2D());
      const strong = new Path2D();
      for (const [from, to, height] of layout.edges) {
        if (height > at) continue;
        const a = pts[from],
          b = pts[to];
        const near = directed && (directed === a.id || directed === b.id);
        if (near) {
          related.add(a.id);
          related.add(b.id);
        }
        const layer = near
          ? strong
          : paths[a.shown && b.shown ? (a.group === b.group ? a.group + 1 : 0) : palette.length + 1];
        layer.moveTo(a.px, a.py);
        layer.lineTo(b.px, b.py);
      }
      for (let i = 0; i < paths.length; i++) {
        ctx.lineWidth = small ? 1.6 : Math.min(1.2, (compact ? 0.58 : 0.72) * Math.sqrt(t.k));
        ctx.strokeStyle = palette[i - 1] || (night ? "#adc2df" : "#7987a8");
        ctx.globalAlpha =
          (directed ? 0.28 : 1) *
          (i === paths.length - 1 ? 0.05 : small ? 0.58 : i === 0 ? 0.23 : night ? 0.35 : 0.33);
        ctx.stroke(paths[i]);
      }
      ctx.globalAlpha = 0.77;
      ctx.lineWidth = 1.3;
      ctx.strokeStyle = directed ? pts[nodeIndex.get(directed)?.index]?.c || palette[0] : palette[0];
      ctx.stroke(strong);
      const bright = night ? "#151a25" : "#fff";
      for (const p of pts) {
        const current = p.id === directed;
        const lit = current || related.has(p.id);
        const dim = directed ? !lit : !p.shown;
        if (!p.present || p.px < -25 || p.py < -25 || p.px > w + 25 || p.py > h + 25) continue;
        const r = current ? Math.max(8, p.r * 1.2) : p.r;
        ctx.globalAlpha = dim
          ? trace
            ? 0.33
            : 0.17
          : layout.atlas && p.level === 2 && !lit
            ? Math.min(0.95, 0.68 * t.k)
            : 1;
        if (current || p.hub) {
          ctx.beginPath();
          ctx.arc(p.px, p.py, r + 3, 0, Math.PI * 2);
          ctx.fillStyle = bright;
          ctx.fill();
          ctx.lineWidth = current ? 2 : 1.15;
          ctx.strokeStyle = p.c;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(p.px, p.py, r, 0, Math.PI * 2);
        ctx.fillStyle = p.c;
        ctx.fill();
        if (r > 2.1) {
          ctx.strokeStyle = bright;
          ctx.lineWidth = r > 5 ? 1 : 0.6;
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = "560 " + (compact ? 10.5 : 12) + 'px "Inter Variable", sans-serif';
      const collisions = [{ x: w - 53, y: h - 121, w: 53, h: 121 }],
        hitLabels = [];
      // Leave the hit targets for the major subjects free at every zoom level.
      for (const p of pts) {
        if (!p.present || !(p.hub || p.id === directed)) continue;
        collisions.push({ x: p.px - p.r, y: p.py - p.r, w: p.r * 2, h: p.r * 2 });
      }
      const important = pts.filter(
        (p) =>
          (p.shown &&
            (p.hub ||
              small ||
              (layout.atlas
                ? p.level === -1 || (t.k > 1.5 && p.level === 0) || (t.k > 4.5 && p.level === 1)
                : t.k > 1.42 && p.degree > 11 / t.k))) ||
          p.id === focus ||
          p.id === trace,
      );
      important.sort(
        (a, b) =>
          Number(b.id === (directed || centered)) - Number(a.id === (directed || centered)) ||
          Number(b.hub) - Number(a.hub) ||
          b.degree - a.degree,
      );
      for (const p of important) {
        if (
          p.px < 5 ||
          p.py < 5 ||
          p.px > w - 5 ||
          p.py > h - 5 ||
          (directed && p.id !== directed && !related.has(p.id))
        )
          continue;
        if (compact && [4, 6].includes(p.group) && !small && t.k < 1.2 && p.id !== directed) continue;
        const subjectName = fieldTitle(model.byId.get(p.id));
        const titleText = compact && subjectName === "Partial differential equations" ? "PDEs" : subjectName;
        const label = placeText(ctx, p, titleText, w, h, collisions, compact);
        if (!label) continue;
        const { x, y, width, height, rows } = label;
        ctx.beginPath();
        ctx.roundRect(x, y, width, height, 6);
        ctx.fillStyle = night ? "rgba(29,36,49,.96)" : "rgba(255,255,255,.97)";
        ctx.shadowColor = night ? "#0004" : "#1c305018";
        ctx.shadowOffsetY = 1;
        ctx.shadowBlur = 5;
        ctx.fill();
        ctx.shadowColor = "transparent";
        ctx.strokeStyle = night ? "#394357" : "#dde3ee";
        ctx.lineWidth = 0.8;
        ctx.stroke();
        ctx.fillStyle = night ? "#ebf1ff" : "#202b3e";
        rows.forEach((text, i) =>
          ctx.fillText(text, x + width / 2, y + height / 2 + 0.5 + (i - (rows.length - 1) / 2) * 14),
        );
        hitLabels.push({ ...label, p });
        if (hitLabels.length >= (small ? 12 : Math.max(5, Math.min(22, Math.round((w * h) / 20400))))) break;
      }
      labels.current = hitLabels;
    };
    paint.current = draw;
    draw();
    document.fonts.ready.then(() => {
      if (active) schedule();
    });
    const ro = new ResizeObserver(schedule);
    ro.observe(el);
    return () => {
      active = false;
      ro.disconnect();
      cancelAnimationFrame(frame.current);
    };
  }, [layout, model, night, highlighted, focus, nodeIndex, schedule, trace, at, centered]);
  useLayoutEffect(() => {
    const el = canvas.current;
    const limitPan = () => {
      const { clientWidth: w, clientHeight: h } = el;
      return [
        [-w * 0.45, -h * 0.45],
        [w * 1.45, h * 1.45],
      ];
    };
    const z = zoom()
      .scaleExtent([0.6, layout.atlas ? 24 : 9])
      .translateExtent(limitPan())
      .clickDistance(4)
      .filter((e) => !e.button && (e.type !== "wheel" || full || e.ctrlKey || e.metaKey))
      .on("start", () => {
        highlight.current = null;
        setTip(null);
      })
      .on("zoom", (e) => {
        current.current = e.transform;
        schedule();
      });
    behavior.current = z;
    select(el).call(z).on("dblclick.zoom", null);
    const bounds = new ResizeObserver(() => z.translateExtent(limitPan()));
    bounds.observe(el);
    return () => {
      bounds.disconnect();
      select(el).on(".zoom", null);
    };
  }, [full, schedule, layout.atlas]);
  useEffect(() => {
    if (focus || centered) jump(focus || centered);
    else if (previousTarget.current) select(canvas.current).call(behavior.current.transform, zoomIdentity);
    previousTarget.current = focus || centered;
  }, [jump, focus, centered]);
  const hit = (e) => {
    const { left, top } = canvas.current.getBoundingClientRect(),
      x = e.clientX - left,
      y = e.clientY - top;
    const l = labels.current.find((v) => x >= v.x && x <= v.x + v.width && y >= v.y && y <= v.y + v.height);
    if (l) return l.p;
    if (
      tip &&
      tip.height <= at &&
      Math.hypot(tip.px - x, tip.py - y) < Math.max(layout.atlas ? 2 : 9, tip.r + 1)
    )
      return tip;
    let dist = Infinity,
      best = null;
    for (const p of points.current) {
      if (!p.shown || p.height > at) continue;
      const d = Math.hypot(p.px - x, p.py - y);
      const precision = layout.atlas && p.level > 0 && current.current.k < 3;
      if (precision && p.level === 2 && e.type === "pointermove" && current.current.k < 1.4) continue;
      if (d < (precision ? p.r + 0.95 : Math.max(e.pointerType === "touch" ? 13 : 7, p.r + 2)) && d < dist) {
        best = p;
        dist = d;
      }
    }
    return best;
  };
  const hover = (p) => {
    if (highlight.current === (p?.id || null)) return;
    highlight.current = p?.id || null;
    setTip(p);
    schedule();
  };
  const reset = () => {
    clearCenter();
    setFocus?.(null);
    select(canvas.current).call(behavior.current.transform, zoomIdentity);
  };
  const by = (k) => select(canvas.current).call(behavior.current.scaleBy, k);
  return (
    <div className="network-map" ref={wrap}>
      <canvas
        ref={canvas}
        className={tip ? "hot" : ""}
        aria-label="Interactive map of contributions. Browse the same records in Explore or search by title."
        role="img"
        onPointerMove={(e) => {
          if (!e.buttons && e.pointerType !== "touch") hover(hit(e));
        }}
        onPointerLeave={() => hover(null)}
        onClick={(e) => {
          const p = hit(e);
          hover(null);
          if (p) open(p.id);
          else setFocus?.(null);
        }}
      />
      {tip && model.byId.has(tip.id) && tip.height <= at && (!highlighted || highlighted.has(tip.id)) && (
        <div
          className="map-tip"
          style={{
            left: Math.min(Math.max(8, tip.px - 120), wrap.current.clientWidth - 256),
            top: tip.py > 162 ? tip.py - 16 : tip.py + 25,
            transform: tip.py > 162 ? "translateY(-100%)" : "none",
          }}
        >
          <Kind kind={model.byId.get(tip.id).kind} />
          {!past && <RecordBadge id={tip.id} />}
          <strong>{model.byId.get(tip.id).title}</strong>
          <small>
            {tip.degree} relations · Block {num(model.byId.get(tip.id).height)}
          </small>
        </div>
      )}
      <div className="map-zoom">
        <button aria-label="Zoom in" title="Zoom in" onClick={() => by(1.45)}>
          <Plus />
        </button>
        <button aria-label="Zoom out" title="Zoom out" onClick={() => by(1 / 1.45)}>
          <Minus />
        </button>
        <button aria-label="Fit graph" title="Fit graph" onClick={reset}>
          <Scan />
        </button>
      </div>
    </div>
  );
}

export function Graph({
  model,
  layout,
  theme,
  open,
  full = false,
  expand,
  focus = null,
  setFocus,
  trace,
  history,
}) {
  const lean = useContext(LeanContext);
  const [filter, setFilter] = useState(""),
    [showInfo, setInfo] = useState(false);
  const [centered, setCenter] = useState(null);
  useEffect(() => {
    if (!showInfo) return;
    const hide = (e) => {
      if (
        e.key === "Escape" ||
        (e.type === "pointerdown" && !e.target.closest(".graph-explainer,.info-button"))
      )
        setInfo(false);
    };
    window.addEventListener("keydown", hide);
    window.addEventListener("pointerdown", hide);
    return () => {
      window.removeEventListener("keydown", hide);
      window.removeEventListener("pointerdown", hide);
    };
  }, [showInfo]);
  const leanGroups = useMemo(() => {
    const groups = new Map();
    if (!lean?.byId.size || history.past) return groups;
    groups.set("lean:all", { label: "All Lean", ids: new Set(lean.byId.keys()) });
    for (const [id, item] of lean.byId) {
      const [state] = judgment(item, lean.enabled),
        key = "lean:" + state;
      if (!groups.has(key))
        groups.set(key, {
          label: nameOf(state === "unchecked" ? "not_checked" : state === "pending" ? "checking" : state),
          ids: new Set(),
        });
      groups.get(key).ids.add(id);
    }
    return groups;
  }, [lean, history.past]);
  const selected = filter.startsWith("lean:") && !leanGroups.has(filter) ? "" : filter;
  const highlighted = useMemo(
    () =>
      selected
        ? (leanGroups.get(selected)?.ids ??
          new Set((model.byKind.get(selected) || []).map((n) => n.artifact_ref)))
        : null,
    [model, leanGroups, selected],
  );
  const total = model.nodes.filter(
    (n) => n.height <= history.at && (!highlighted || highlighted.has(n.artifact_ref)),
  ).length;
  const links = history.past ? model.edges.filter((e) => e.height <= history.at).length : model.edges.length;
  const current = model.byId.get(focus);
  return (
    <section className={"surface graph-card" + (full ? " is-full" : "")}>
      <div className="panel-header">
        <h2>{full ? "Graph explorer" : "Knowledge graph"}</h2>
        {(full || history.past || selected) && (
          <span className="graph-count">
            {num(total)} {selected ? "highlighted" : "nodes"} · {num(links)} relations
          </span>
        )}
        <div className="panel-tools">
          <label className="kind-select">
            <SlidersHorizontal size={15} />
            <span>{selected ? (leanGroups.get(selected)?.label ?? nameOf(selected)) : "All types"}</span>
            <ChevronDown size={14} />
            <select
              aria-label="Highlight a contribution type"
              value={selected}
              onChange={(e) => {
                setFilter(e.target.value);
                setFocus?.(null);
              }}
            >
              <option value="">All types</option>
              {leanGroups.size > 0 && (
                <optgroup label="Local Lean checks">
                  {[...leanGroups].map(([key, group]) => (
                    <option key={key} value={key}>
                      {group.label} ({group.ids.size})
                    </option>
                  ))}
                </optgroup>
              )}
              {[...model.byKind.keys()].sort().map((k) => (
                <option key={k} value={k}>
                  {nameOf(k)} ({model.byKind.get(k).length})
                </option>
              ))}
            </select>
          </label>
          <button
            className="icon-btn"
            aria-label={full ? "Return to overview" : "Expand graph"}
            title={full ? "Return to overview" : "Expand graph"}
            onClick={expand}
          >
            {full ? <Minimize2 /> : <Expand />}
          </button>
        </div>
      </div>
      {layout?.error ? (
        <div className="blank">The graph could not be drawn. All contributions are available in Explore.</div>
      ) : !layout ? (
        <div className="placeholder graph-wait" role="status">
          Mapping relations…
        </div>
      ) : model.nodes.length ? (
        <NetworkMap
          centered={centered}
          clearCenter={() => setCenter(null)}
          at={history.at}
          past={history.past}
          {...{ model, layout, theme, open, focus, highlighted, full, setFocus, trace }}
        />
      ) : (
        <div className="blank">The ledger has no contributions yet.</div>
      )}
      {!!layout?.fields?.length && (
        <div className="subject-rail" aria-label="Zoom to a subject">
          {layout.fields.map((id, i) => (
            <button
              key={id}
              aria-pressed={id === centered}
              onClick={() => {
                history.stop();
                setFocus?.(null);
                setCenter(id === centered ? null : id);
              }}
            >
              <i style={{ backgroundColor: (theme === "dark" ? dimColors : colors)[i] }} />
              {fieldTitle(model.byId.get(id))}
            </button>
          ))}
        </div>
      )}
      <div className="graph-foot">
        {current ? (
          <>
            <button className="graph-target" onClick={() => open(focus)}>
              <span>{current.title}</span>
              {!history.past && <RecordBadge id={focus} />}
              <MoveUpRight size={15} />
            </button>
            <button
              className="icon-btn"
              aria-label="Clear selection"
              onClick={() => {
                setFocus(null);
                setCenter(null);
              }}
            >
              <X />
            </button>
          </>
        ) : (
          <>
            <Replay model={model} history={history} />
            <button
              className="info-button"
              aria-label="How to read this graph"
              onClick={() => {
                history.stop();
                setInfo((v) => !v);
              }}
              aria-expanded={showInfo}
            >
              <Info size={15} />
              <span>How to read</span>
            </button>
          </>
        )}
        {showInfo && (
          <div className="graph-explainer">
            <button className="icon-btn" onClick={() => setInfo(false)} aria-label="Close graph guide">
              <X />
            </button>
            <strong>Reading the graph</strong>
            <p>
              {layout?.atlas
                ? "Each dot is a signed contribution. Lines show recorded links, including the MSC2020 hierarchy. Zoom in to select individual subareas."
                : "Each dot is a signed contribution. Larger dots have more relations. Lines show recorded links, including citations and objections."}
            </p>
            <p>
              {layout?.atlas
                ? "Colors group nearby MSC codes. Rings mark example subjects in each color group. Select any dot to inspect its exact links."
                : "Colors group work around well-connected subjects. A cross-disciplinary result may belong to several areas. Select a dot to see its exact links."}
            </p>
            <p>
              Replay follows block order. Positions and sizes stay fixed at the final layout. Bar heights
              reflect the number of records committed in each interval.
            </p>
            <div>
              {layout?.fields?.map((id, i) => (
                <button
                  key={id}
                  onClick={() => {
                    setInfo(false);
                    open(id);
                  }}
                >
                  <i style={{ backgroundColor: colors[i] }} />
                  {fieldTitle(model.byId.get(id))}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
