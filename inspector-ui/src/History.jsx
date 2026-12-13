import React, { useState, useEffect, useMemo } from "react";
import { Pause, Play, SkipForward } from "lucide-react";
import { num } from "./model.mjs";

export function useHistory(model, indexedHeight) {
  const [cursor, setCursor] = useState(null),
    [playing, setPlaying] = useState(false);
  const min = model?.nodes.at(-1)?.height || 0,
    max = indexedHeight ?? model?.height ?? 0;
  const at = cursor === null ? max : Math.min(cursor, max);
  const stop = () => setPlaying(false);
  function seek(height) {
    stop();
    setCursor(height >= max ? null : height);
  }
  function toggle() {
    if (playing) return stop();
    if (at === max) setCursor(min);
    setPlaying(true);
  }
  useEffect(() => {
    if (!playing) return;
    const length = Math.max(5500, Math.min(23000, (max - min) * 42));
    let t0 = performance.now(),
      time = 0,
      id;
    const start = at;
    function advance(t) {
      if (document.hidden) {
        stop();
        return;
      }
      if (t - time > 50) {
        const cursor = start + Math.floor(((t - t0) * (max - min)) / length);
        if (cursor >= max) {
          seek(max);
          return;
        }
        setCursor(cursor);
        time = t;
      }
      id = requestAnimationFrame(advance);
    }
    id = requestAnimationFrame(advance);
    return () => cancelAnimationFrame(id);
  }, [playing, max, min]);
  return { at, min, max, playing, seek, stop, toggle, past: at < max };
}
// Histogram buckets contain committed contributions and relations, grouped by block.
export function Replay({ model, history }) {
  const { at, min, max, playing, past, seek, toggle } = history;
  const bars = useMemo(() => {
    const weights = Array(Math.min(110, Math.max(1, max - min + 1))).fill(0);
    for (const item of [...model.nodes, ...model.edges]) {
      const i = Math.max(
        0,
        Math.min(weights.length - 1, Math.floor(((item.height - min) / (max - min + 1)) * weights.length)),
      );
      weights[i]++;
    }
    const highest = Math.max(1, ...weights);
    return weights.map((n) => (n ? 3 + 19 * (n / highest) : 1));
  }, [model, min, max]);
  const label = playing ? "Pause replay" : past ? "Continue replay" : "Replay history";
  return (
    <div className="replay">
      <button
        className="replay-toggle"
        title={label}
        aria-label={label}
        onClick={toggle}
        disabled={max <= min}
      >
        {playing ? <Pause size={13} fill="currentColor" /> : <Play size={13} fill="currentColor" />}
        <span>{playing ? "Pause" : past ? "Play" : "Replay"}</span>
      </button>
      <label className="replay-seek">
        <svg viewBox="0 0 550 28" preserveAspectRatio="none" aria-hidden="true">
          {bars.map((v, i) => (
            <rect
              x={(i * 550) / bars.length}
              width={Math.min(14, (550 / bars.length) * 0.65)}
              rx={1.6}
              y={14 - v / 2}
              height={v}
              fill={
                i / Math.max(1, bars.length - 1) <= (at - min) / Math.max(1, max - min)
                  ? "var(--bar)"
                  : "var(--line)"
              }
              key={i}
            />
          ))}
        </svg>
        <span className="scrub-handle" style={{ left: ((at - min) / Math.max(1, max - min)) * 100 + "%" }} />
        <input
          type="range"
          min={min}
          max={max}
          disabled={min >= max}
          value={at}
          aria-label="View graph at block"
          aria-valuetext={"Block " + at + " of " + max}
          onChange={(e) => seek(Number(e.target.value))}
        />
      </label>
      <span className="replay-at">
        Block <b>{num(at)}</b>
      </span>
      {past && (
        <button
          className="return-tip"
          aria-label="Jump to latest block"
          title="Jump to latest block"
          onClick={() => seek(max)}
        >
          <SkipForward size={15} />
        </button>
      )}
    </div>
  );
}
