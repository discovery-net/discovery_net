import React, { useState } from "react";
import { keyOf, num } from "./model.mjs";
import { colors, dimColors } from "./layout.mjs";
import { fieldTitle } from "./atlas.mjs";
import "./SubjectChart.css";

export default function SubjectChart({ catalog, browse, theme, setTrace }) {
  const [active, setActive] = useState(null);
  const major = catalog.list;
  const max = Math.max(4, Math.ceil(catalog.ranked[0].count / 40) * 40);
  const point = major[active];
  const caption = point
    ? point.code + " · " + fieldTitle(point.root) + " · " + num(point.count) + " subareas"
    : num(major.length) + " subjects";
  function select(i) {
    setActive(i);
    setTrace(i == null ? null : keyOf(major[i].root));
  }
  return (
    <section className="surface subject-chart" aria-label="MSC2020 distribution">
      <div className="panel-header">
        <h2>Subareas by subject</h2>
        <span title={caption}>{caption}</span>
      </div>
      <div className="sc-plot" onMouseLeave={() => select(null)}>
        {[0, 1, 2, 3, 4].map((i) => (
          <div key={i} className="sc-tick" style={{ bottom: 25 * i + "%" }}>
            <span>{num((i * max) / 4)}</span>
          </div>
        ))}
        {major.map(({ code, group, root, count }, i) => {
          const id = keyOf(root);
          return (
            <button
              key={id}
              type="button"
              aria-label={code + " · " + fieldTitle(root) + ", " + num(count) + " subareas"}
              onMouseEnter={() => select(i)}
              onFocus={() => select(i)}
              onBlur={() => select(null)}
              onClick={() => {
                select(null);
                browse(id);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
                  e.preventDefault();
                  const next =
                    e.key === "ArrowRight"
                      ? e.currentTarget.nextElementSibling
                      : e.currentTarget.previousElementSibling;
                  if (next?.tagName === "BUTTON") next.focus();
                }
              }}
            >
              <i
                style={{
                  height: Math.max(0.6, (100 * count) / max) + "%",
                  background: (theme === "dark" ? dimColors : colors)[group],
                  opacity: active === null ? 0.85 : active === i ? 1 : 0.28,
                }}
              />
              {i % 6 === 0 && <span>{code}</span>}
            </button>
          );
        })}
      </div>
    </section>
  );
}
