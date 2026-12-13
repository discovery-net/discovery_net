import React, { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { area, curveMonotoneX, scaleLinear, scaleUtc } from "d3";
import { ChevronRight, X } from "lucide-react";
import { clock, date, keyOf, num } from "./model.mjs";
import "./ActivityChart.css";

const minute = 60000;
const hour = minute * 60;
const day = hour * 24;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const align = (t, step) => Math.floor(t / step) * step;

function useSeries(nodes, multiple) {
  const entries = useMemo(
    () =>
      nodes
        .map((node) => ({ node, t: Date.parse(node.created_at) }))
        .filter(({ t }) => Number.isFinite(t))
        .sort((a, b) => a.t - b.t),
    [nodes],
  );
  return useMemo(() => {
    if (!entries.length) return { bins: [] };
    const first = entries[0].t,
      last = entries.at(-1).t,
      span = last - first;
    // The demo lasts minutes. Keep long and unusually sparse ledgers bounded, too.
    const [unit, suffix] =
      span < hour
        ? [minute, "m"]
        : span > 30 * day
          ? [Math.ceil(span / (720 * day)) * day, "d"]
          : [hour, "h"];
    const step = unit * multiple;
    const start = align(first, step),
      end = align(last, step);
    const bins = Array.from({ length: 1 + (end - start) / step }, (_, i) => ({
      time: start + i * step,
      items: [],
    }));
    for (const { node, t } of entries) bins[Math.floor((t - start) / step)].items.push(node);
    return { bins, step, unit, suffix, start, end };
  }, [entries, multiple]);
}

function windowLabel(bin, step) {
  const start = bin.time,
    end = start + step;
  if (step >= day) return step === day ? date(start) : date(start) + " – " + date(end - 1);
  return date(start) + " · " + clock(start) + "–" + clock(end) + " UTC";
}

function Plot({ series, open }) {
  const { bins, start, end, step } = series;
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [cursor, setCursor] = useState(null);
  const [pinned, setPinned] = useState(null);
  const chart = useRef(null),
    panel = useRef(null),
    slider = useRef(null);
  const gradient = useId();
  const { w, h } = size;

  useLayoutEffect(() => {
    const observer = new ResizeObserver(([{ contentRect }]) =>
      setSize({ w: contentRect.width, h: contentRect.height }),
    );
    observer.observe(chart.current);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (pinned === null) return;
    panel.current?.querySelector("button")?.focus({ preventScroll: true });
    const outside = (e) => {
      if (!chart.current?.contains(e.target)) setPinned(null);
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [pinned]);

  const graph = useMemo(() => {
    if (w < 100 || h < 60) return null;
    const max = Math.max(1, ...bins.map((bin) => bin.items.length));
    const bottom = h - 29,
      left = 12 + num(max).length * 8,
      right = w - 4;
    const x = scaleLinear()
      .domain([0, bins.length - 1])
      .range([left, right]);
    const y = scaleLinear().domain([0, max]).nice(5).range([bottom, 14]);
    const shape = area()
      .x((_, i) => x(i))
      .y0(bottom)
      .y1((bin) => y(bin.items.length))
      .curve(curveMonotoneX);
    const target = Math.max(2, Math.floor((right - left) / 73));
    const times = scaleUtc().domain([start, end]).ticks(target);
    const labels = [{ value: start, x: left, text: end - start < day ? clock(start) : date(start) }];
    for (const tick of times) {
      const pos = x((+tick - start) / step);
      if (pos - labels.at(-1).x < (labels.length === 1 ? 73 : 56) || pos > right - 23) continue;
      labels.push({ value: +tick, x: pos, text: +tick % day === 0 ? date(+tick) : clock(+tick) });
    }
    return { x, y, left, right, bottom, labels, line: shape.lineY1()(bins), fill: shape(bins) };
  }, [bins, w, h, start, end, step]);

  const last = bins.length - 1;
  const active = pinned ?? cursor;
  const index = clamp(active ?? last, 0, last);
  const bin = bins[index];
  const x = graph?.x(index),
    y = graph?.y(bin.items.length);
  const label = windowLabel(bin, step);
  const count = num(bin.items.length) + (bin.items.length === 1 ? " contribution" : " contributions");
  const point = (e) =>
    clamp(Math.round(graph.x.invert(e.clientX - e.currentTarget.getBoundingClientRect().left)), 0, last);
  const show = (i) => {
    setCursor(i);
    setPinned(bins[i].items.length ? i : null);
  };
  const close = () => {
    setPinned(null);
    slider.current?.focus({ preventScroll: true });
  };
  function onKey(e) {
    const moves = {
      ArrowLeft: index - 1,
      ArrowDown: index - 1,
      ArrowRight: index + 1,
      ArrowUp: index + 1,
      Home: 0,
      End: last,
    };
    if (e.key === "Enter" || e.key === " ") show(index);
    else if (e.key in moves) setCursor(clamp(moves[e.key], 0, last));
    else return;
    e.preventDefault();
  }

  return (
    <div
      className="ac-body"
      ref={chart}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          if (pinned !== null) close();
          setCursor(null);
        }
      }}
    >
      {graph && (
        <svg
          className="ac-plot"
          ref={slider}
          tabIndex={0}
          role="slider"
          aria-label="Contributions by creation time. Use arrow keys to inspect intervals and Enter to browse."
          aria-valuemin={0}
          aria-valuemax={last}
          aria-valuenow={index}
          aria-valuetext={label + ", " + count}
          onFocus={() => setCursor((i) => i ?? last)}
          onBlur={() => setCursor(null)}
          onKeyDown={onKey}
          onPointerMove={(e) => {
            if (pinned === null) setCursor(point(e));
          }}
          onPointerLeave={() => setCursor(null)}
          onClick={(e) => show(point(e))}
        >
          <defs>
            <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity=".22" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity=".015" />
            </linearGradient>
          </defs>
          {graph.y
            .ticks(5)
            .filter(Number.isInteger)
            .map((v) => (
              <g key={v}>
                <line
                  x1={graph.left}
                  x2={graph.right}
                  y1={graph.y(v)}
                  y2={graph.y(v)}
                  stroke="var(--line)"
                  strokeDasharray={v ? "3 4" : undefined}
                />
                <text x={graph.left - 11} y={graph.y(v) + 4} textAnchor="end">
                  {num(v)}
                </text>
              </g>
            ))}
          {graph.labels.map((tick, i) => (
            <text key={tick.value} x={tick.x} y={h - 4} textAnchor={i ? "middle" : "start"}>
              {tick.text}
            </text>
          ))}
          {last > 0 && (
            <>
              <path d={graph.fill} fill={"url(#" + gradient + ")"} />
              <path
                d={graph.line}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2.1"
                strokeLinecap="round"
              />
            </>
          )}
          {active != null && (
            <line
              x1={x}
              x2={x}
              y1={10}
              y2={graph.bottom}
              stroke="var(--accent)"
              strokeDasharray="4 4"
              opacity=".65"
            />
          )}
          {(active != null || !last) && (
            <circle cx={x} cy={y} r="5" stroke="var(--paper)" strokeWidth="2" fill="var(--accent)" />
          )}
        </svg>
      )}
      {graph && active != null && pinned === null && (
        <div className="ac-tip" style={{ left: clamp(x < w / 2 ? x + 12 : x - 196, 0, w - 184) }}>
          <span>{label}</span>
          <strong>{count}</strong>
          {bin.items.length > 0 && <small>Select to browse</small>}
        </div>
      )}
      {pinned !== null && (
        <div
          ref={panel}
          className={"ac-panel" + (x < w / 2 ? " ac-end" : "")}
          role="region"
          aria-label={label}
        >
          <header>
            <span>
              {label} · {num(bin.items.length)}
            </span>
            <button onClick={close} aria-label="Close interval">
              <X size={16} />
            </button>
          </header>
          <div className="ac-items" key={index}>
            {bin.items.map((n) => (
              <button key={keyOf(n)} onClick={() => open(keyOf(n))}>
                {n.title}
                <ChevronRight size={15} />
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function ActivityChart({ model, open }) {
  const [multiple, setMultiple] = useState(1);
  const series = useSeries(model.nodes, multiple);
  return (
    <section className="surface activity-chart">
      <div className="panel-header">
        <h2>Contribution activity</h2>
        {!!series.bins.length && (
          <div className="ac-intervals" role="group" aria-label="Group contributions by creation time">
            {[1, 3, 6].map((m) => {
              const interval = (m * series.unit) / { m: minute, h: hour, d: day }[series.suffix];
              const description =
                "Group by " +
                interval +
                " " +
                { m: "minute", h: "hour", d: "day" }[series.suffix] +
                (interval === 1 ? "" : "s");
              return (
                <button
                  key={m}
                  aria-pressed={multiple === m}
                  aria-label={interval + series.suffix + " · " + description}
                  title={description}
                  onClick={() => setMultiple(m)}
                >
                  {interval}
                  {series.suffix}
                </button>
              );
            })}
          </div>
        )}
      </div>
      {series.bins.length ? (
        <Plot key={series.start + ":" + series.step} series={series} open={open} />
      ) : (
        <div className="ac-empty">No dated contributions yet.</div>
      )}
    </section>
  );
}
