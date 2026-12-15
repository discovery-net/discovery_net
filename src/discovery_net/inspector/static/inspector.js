(() => {
  "use strict";

  const REFRESH_INTERVAL_MS = 5000;
  const RESPONSE_RELATIONS = new Set([
    "replies_to",
    "supports",
    "contradicts",
    "verifies",
    "reproduces",
    "formalizes",
    "refines",
  ]);
  const PROBLEM_KINDS = new Set(["problem_statement", "conjecture", "question"]);
  const WORK_KINDS = new Set(["finding", "theorem", "lemma", "proof_attempt", "counterexample", "formalization"]);
  const PRESENTATION_PRIORITY = new Map([
    ["subarea_of", 0],
    ["about", 1],
    ["proves", 1],
    ["refutes", 1],
    ["depends_on", 3],
    ["cites", 4],
    ...[...RESPONSE_RELATIONS].map((kind) => [kind, 2]),
  ]);
  const state = {
    currentView: "feed",
    details: new Map(),
    feedByRef: new Map(),
    exploreRef: null,
    exploreThread: null,
    exploreKind: "",
    exploreNewest: false,
    feedNextBefore: null,
    feedTransactions: [],
    live: true,
    networkFingerprint: null,
    networkGraph: null,
    nextRefresh: Date.now(),
    nodeSnapshot: null,
    refreshing: false,
    selectedPeerRef: "local",
    selectedRef: null,
    viewModel: null,
  };

  const elements = {
    errorMessage: document.getElementById("errorMessage"),
    feedList: document.getElementById("feedList"),
    kindFilter: document.getElementById("kindFilter"),
    knowledgeGraph: document.getElementById("knowledgeGraph"),
    loadOlder: document.getElementById("loadOlder"),
    networkDetail: document.getElementById("networkDetail"),
    peerGraph: document.getElementById("peerGraph"),
  };

  class InspectorAPI {
    async node() {
      return this.get("/api/node");
    }

    async graph(afterHeight = null) {
      const query = afterHeight === null ? "" : `?after_height=${afterHeight}`;
      return this.get(`/api/graph${query}`);
    }

    async feed(before = null) {
      const query = before === null ? "" : `?before=${encodeURIComponent(before)}`;
      return this.get(`/api/feed${query}`);
    }

    async contribution(ref) {
      return this.get(`/api/contributions/${encodeURIComponent(ref)}`);
    }

    async get(path) {
      const response = await fetch(path, { cache: "no-store", signal: AbortSignal.timeout(25000) });
      if (!response.ok) throw new Error(`Inspector request failed with ${response.status}`);
      return response.json();
    }
  }

  class MarkdownRenderer {
    constructor() {
      this.markdown = window.markdownit({
        breaks: false,
        html: false,
        linkify: true,
        typographer: true,
      });
    }

    render(markdown) {
      const container = document.createElement("div");
      container.className = "markdown-body";
      if (markdown.length > 100000) {
        container.textContent = markdown;
        container.classList.add("plain");
        return container;
      }
      const protectedMath = protectMath(markdown);
      const rendered = this.markdown.render(protectedMath.markdown);
      container.replaceChildren(
        window.DOMPurify.sanitize(rendered, {
          ALLOW_ARIA_ATTR: true,
          ALLOW_DATA_ATTR: false,
          FORBID_ATTR: ["style"],
          FORBID_TAGS: ["button", "embed", "form", "iframe", "input", "object", "style"],
          RETURN_DOM_FRAGMENT: true,
          SANITIZE_NAMED_PROPS: true,
          USE_PROFILES: { html: true },
        }),
      );
      restoreMath(container, protectedMath.expressions);
      container.querySelectorAll("a").forEach((link) => {
        link.rel = "noreferrer noopener";
      });
      this.typeset(container);
      return container;
    }

    typeset(container) {
      window.renderMathInElement(container, {
        delimiters: [
          { left: "$$", right: "$$", display: true },
          { left: "\\[", right: "\\]", display: true },
          { left: "\\(", right: "\\)", display: false },
          { left: "$", right: "$", display: false },
        ],
        ignoredTags: ["script", "noscript", "style", "textarea", "pre", "code", "option"],
        maxExpand: 1000,
        maxSize: 20,
        strict: "ignore",
        throwOnError: false,
        trust: false,
      });
    }
  }

  class KnowledgeGraphViewModel {
    constructor(graph) {
      this.graph = graph;
      this.work = graph.contributions.filter((n) => !isArea(n)).sort(compareConsensusAscending);
      this.areas = graph.contributions.filter(isArea).sort(compareConsensusAscending);
      this.contributions = [...graph.contributions].sort(compareConsensusAscending);
      this.relations = [...graph.relations].sort(compareConsensusAscending);
      this.contributionsByRef = new Map(
        this.contributions.map((contribution) => [contribution.artifact_ref, contribution]),
      );
      this.incomingByRef = groupRelations(this.relations, "to_contribution");
      this.outgoingByRef = groupRelations(this.relations, "from_contribution");
      this.presentationParents = this.buildPresentationParents();
    }

    contribution(ref) {
      return this.contributionsByRef.get(ref) ?? null;
    }

    incidentRelations(ref) {
      const relations = [...(this.incomingByRef.get(ref) ?? []), ...(this.outgoingByRef.get(ref) ?? [])];
      return uniqueBy(relations, (relation) => relation.artifact_ref).sort(compareConsensusAscending);
    }

    threadChildren(ref) {
      const seen = new Set();
      return (this.incomingByRef.get(ref) ?? [])
        .filter((relation) => RESPONSE_RELATIONS.has(relation.kind))
        .map((relation) => ({
          contribution: this.contribution(relation.from_contribution),
          relation,
        }))
        .filter(({ contribution }) => contribution !== null)
        .filter(({ contribution }) => {
          if (seen.has(contribution.artifact_ref)) return false;
          seen.add(contribution.artifact_ref);
          return true;
        })
        .sort((left, right) => compareConsensusAscending(left.contribution, right.contribution));
    }

    breadcrumb(ref) {
      const path = [];
      const seen = new Set();
      let cursor = ref;
      while (cursor && !seen.has(cursor)) {
        seen.add(cursor);
        const contribution = this.contribution(cursor);
        if (!contribution) break;
        path.push(contribution);
        cursor = this.presentationParents.get(cursor) ?? null;
      }
      return path.reverse();
    }

    topSubjects() {
      // Siblings share the path to their nearest subject. Resolve each link once.
      const nearest = new Map(this.areas.map((area) => [idOf(area), area]));
      const counts = new Map();
      if (!nearest.size) return [];
      for (const item of this.work) {
        const path = [];
        let ref = idOf(item);
        while (ref && !nearest.has(ref)) {
          path.push(ref);
          ref = this.presentationParents.get(ref);
        }
        const area = nearest.get(ref);
        for (const child of path) nearest.set(child, area);
        if (area) counts.set(area, (counts.get(area) || 0) + 1);
      }
      return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
    }

    graphElements(kind) {
      const contributions = this.contributions.filter(
        (contribution) => kind === "all" || contribution.kind === kind,
      );
      const included = new Set(contributions.map((contribution) => contribution.artifact_ref));
      const nodes = [
        {
          classes: "layout-tree synthetic-root",
          data: {
            artifactRef: null,
            id: "mathematics-root",
            kind: "root",
            label: "Mathematics",
          },
        },
        ...contributions.map((contribution) => ({
          classes: `layout-tree ${kindClass(contribution.kind)}`,
          data: {
            artifactRef: contribution.artifact_ref,
            id: contribution.artifact_ref,
            kind: contribution.kind,
            label: contribution.title,
          },
        })),
      ];
      const layoutEdges = contributions.map((contribution) => {
        const proposedParent = this.presentationParents.get(contribution.artifact_ref);
        const parent = proposedParent && included.has(proposedParent) ? proposedParent : "mathematics-root";
        return {
          classes: "layout-tree layout-edge",
          data: {
            id: `layout:${contribution.artifact_ref}`,
            source: parent,
            target: contribution.artifact_ref,
          },
        };
      });
      const realEdges = this.relations
        .filter((relation) => included.has(relation.from_contribution) && included.has(relation.to_contribution))
        .map((relation) => ({
          classes: `real-edge relation-${relation.kind}`,
          data: {
            artifactRef: relation.artifact_ref,
            id: `relation:${relation.artifact_ref}`,
            kind: relation.kind,
            label: humanize(relation.kind),
            source: relation.from_contribution,
            target: relation.to_contribution,
          },
        }));
      return [...nodes, ...layoutEdges, ...realEdges];
    }

    buildPresentationParents() {
      const parents = new Map();
      // Each child chooses only once, so it is still the root of its tree.
      // Compress the root lookup without changing the actual display edges.
      const roots = new Map();
      function rootOf(ref) {
        while (roots.has(ref)) {
          const parent = roots.get(ref);
          const next = roots.get(parent) ?? parent;
          roots.set(ref, next);
          ref = next;
        }
        return ref;
      }
      this.contributions.forEach((contribution) => {
        const candidates = (this.outgoingByRef.get(contribution.artifact_ref) ?? [])
          .filter(
            (relation) =>
              PRESENTATION_PRIORITY.has(relation.kind) && this.contributionsByRef.has(relation.to_contribution),
          )
          .sort(
            (left, right) =>
              Number(isArea(this.contribution(left.to_contribution))) -
                Number(isArea(this.contribution(right.to_contribution))) ||
              PRESENTATION_PRIORITY.get(left.kind) - PRESENTATION_PRIORITY.get(right.kind) ||
              left.to_contribution.localeCompare(right.to_contribution) ||
              left.artifact_ref.localeCompare(right.artifact_ref),
          );
        for (const candidate of candidates) {
          const root = rootOf(candidate.to_contribution);
          if (root !== contribution.artifact_ref) {
            parents.set(contribution.artifact_ref, candidate.to_contribution);
            roots.set(contribution.artifact_ref, root);
            break;
          }
        }
      });
      return parents;
    }
  }

  class RadialKnowledgeGraph {
    constructor(container, onSelect) {
      this.container = container;
      this.onSelect = onSelect;
      this.graph = null;
    }

    render(viewModel, kind) {
      this.destroy();
      this.graph = window.cytoscape({
        container: this.container,
        elements: viewModel.graphElements(kind),
        minZoom: 0.18,
        maxZoom: 3,
        style: graphStyles(),
      });
      this.graph
        .elements(".layout-tree")
        .layout({
          name: "breadthfirst",
          roots: "#mathematics-root",
          circle: true,
          directed: true,
          avoidOverlap: true,
          nodeDimensionsIncludeLabels: true,
          spacingFactor: 1.35,
          padding: 48,
          animate: false,
        })
        .run();
      this.graph.on("tap", "node", (event) => {
        const ref = event.target.data("artifactRef");
        if (!ref) {
          this.clearSelection();
          return;
        }
        this.highlight(ref);
        this.onSelect(ref);
      });
      this.graph.on("tap", (event) => {
        if (event.target === this.graph) this.clearSelection();
      });
    }

    highlight(ref) {
      if (!this.graph) return;
      const selected = this.graph.getElementById(ref);
      if (selected.empty()) return;
      this.graph.elements().removeClass("faded incident selected");
      this.graph.nodes().not(selected).addClass("faded");
      this.graph.edges(".real-edge").addClass("faded");
      selected.addClass("selected").removeClass("faded");
      const edges = selected.connectedEdges(".real-edge");
      edges.addClass("incident").removeClass("faded");
      edges.connectedNodes().addClass("incident").removeClass("faded");
    }

    clearSelection() {
      this.graph?.elements().removeClass("faded incident selected");
    }

    fit() {
      this.graph?.fit(this.graph.elements(".layout-tree"), 48);
    }

    resize() {
      this.graph?.resize();
    }

    destroy() {
      this.graph?.destroy();
      this.graph = null;
    }
  }

  const $ = (id) => document.getElementById(id);
  const icons = {
    search: "M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0M15.5 15.5l5.5 5.5",
    save: "M6 3h12a1 1 0 0 1 1 1v17l-7-4-7 4V4a1 1 0 0 1 1-1Z",
    moon: "M20.8 13.3A9 9 0 0 1 10.7 3.2a9 9 0 1 0 10.1 10.1Z",
    sun: "M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
    down: "m6 9 6 6 6-6",
    right: "M4 12h16m-6-6 6 6-6 6",
    left: "M20 12H4m6-6-6 6 6 6",
    pause: "M8 5v14M16 5v14",
    play: "M6 4v16l13-8Z",
    close: "m5 5 14 14M5 19 19 5",
    refresh: "M20 4v6h-6M4 20v-6h6M4 9a8.5 8.5 0 0 1 16 1M4 14a8.5 8.5 0 0 0 16 1",
    layers: "m12 3 10 5-10 5L2 8ZM2 12l10 5 10-5M2 16l10 5 10-5",
    file: "M5 3h9l5 5v13H5ZM14 3v6h5M9 13h6m-6 4h4",
    edges:
      "M9 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM21 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM9 19a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM9 6l6 4m-6 8 6-4",
    box: "m12 2 9 5v10l-9 5-9-5V7ZM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5",
    network: "m12 3 4 4-4 4-4-4ZM3 16h6v5H3Zm12 0h6v5h-6ZM6 16v-3h12v3m-6-5v2",
    filter: "M3 7h4m4 0h10M3 17h10m4 0h4M11 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0ZM17 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0Z",
    expand: "M4 10V4h6M14 4h6v6M4 14v6h6m4 0h6v-6M4 4l6 6M20 4l-6 6M4 20l6-6m10 6-6-6",
    collapse: "M10 4v6H4m10-6v6h6M4 14h6v6m4 0v-6h6",
    plus: "M5 12h14M12 5v14",
    minus: "M5 12h14",
    fit: "M4 9V4h5m6 0h5v5M4 15v5h5m6 0h5v-5M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
    shield: "M12 2 3.5 6v5c0 5 3.5 9 8.5 11 5-2 8.5-6 8.5-11V6ZM8 12l3 3 5-6",
    proof: "M19 7V4H5l8 8-8 8h14v-3",
    cross: "M12 2 2 12l10 10 10-10ZM9.5 9.5l5 5m-5 0 5-5",
    theorem: "m12 3 10 17H2ZM7 12h10",
    conjecture: "M8 8a4 4 0 1 1 6 3.5c-1.5.8-2 1.4-2 3.5m0 4v.5",
  };
  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(svg.namespaceURI, "path");
    path.setAttribute("d", icons[name]);
    svg.append(path);
    return svg;
  }
  function el(tag, cls, value) {
    const item = document.createElement(tag);
    if (cls) item.className = cls;
    if (value !== undefined) item.textContent = value;
    return item;
  }
  function control(button, name, title) {
    button.replaceChildren(icon(name));
    button.title = title;
    button.setAttribute("aria-label", title);
  }
  document.querySelectorAll("[data-icon]").forEach((item) => item.prepend(icon(item.dataset.icon)));
  const views = new Map(
    Object.entries({
      overview: "Network overview",
      graph: "Knowledge graph",
      feed: "Contribution feed",
      explore: "Explore mathematics",
      lean: "Lean verification",
      network: "Peer network",
      saved: "Saved contributions",
    }),
  );
  const isArea = (n) => n.kind === "mathematical_area";
  const idOf = (n) => n.artifact_ref;
  const cleanTitle = (n) => (isArea(n) ? n.title.replace(/^[\dA-Za-z-]{2,6}\s*·\s*/, "") : n.title);
  const num = (n) => n.toLocaleString("en-US");
  const saved = new Set();
  const trail = [];
  const api = new InspectorAPI();
  const markdownRenderer = new MarkdownRenderer();
  const knowledgeGraph = new RadialKnowledgeGraph(elements.knowledgeGraph, selectContribution);

  function savedKey() {
    return "inspector:saved:" + state.nodeSnapshot?.node.chain_id;
  }
  function theme(dark) {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    control($("theme"), dark ? "sun" : "moon", dark ? "Use light theme" : "Use dark theme");
  }
  try {
    theme(localStorage.getItem("inspector:theme") === "dark");
  } catch {}
  $("theme").onclick = () => {
    theme(document.documentElement.dataset.theme !== "dark");
    researchMap.recolor();
    try {
      localStorage.setItem("inspector:theme", document.documentElement.dataset.theme);
    } catch {}
  };
  $("liveToggle").onclick = () => {
    state.live = !state.live;
    $("liveToggle").setAttribute("aria-pressed", String(!state.live));
    control($("liveToggle"), state.live ? "pause" : "play", state.live ? "Pause updates" : "Resume updates");
    renderLiveState();
    if (state.live) refresh();
  };
  $("refreshButton").onclick = $("mobileRefresh").onclick = refresh;
  $("loadOlder").onclick = loadOlderActivity;
  function popover(open) {
    $("sourceDetails").hidden = !open;
    $("source").setAttribute("aria-expanded", String(open));
  }
  $("source").onclick = () => popover($("sourceDetails").hidden);
  document.addEventListener("click", (event) => {
    if (!event.target.closest("#source")) popover(false);
  });
  function renderLiveState() {
    $("liveState").classList.toggle("paused", !state.live);
    $("liveLabel").textContent = !$("errorMessage").hidden
      ? "Offline"
      : !state.live
        ? "Paused"
        : !state.nodeSnapshot
          ? "Connecting"
          : state.nodeSnapshot.node.catching_up
            ? "Syncing"
            : "Live";
  }

  async function refresh() {
    if (state.refreshing) return;
    state.refreshing = true;
    $("refreshButton").disabled = $("mobileRefresh").disabled = true;
    try {
      const snapshot = await api.node();
      const last = state.nodeSnapshot?.node;
      const reset =
        !last ||
        last.chain_id !== snapshot.node.chain_id ||
        snapshot.node.application_height < (state.viewModel?.graph.indexed_height ?? 0);
      if (reset) {
        $("reader").close();
        $("searchDialog").close();
        state.viewModel = null;
        chooseArea(null);
        state.selectedRef = null;
        state.details.clear();
        state.feedByRef.clear();
        state.feedTransactions = [];
        state.feedNextBefore = null;
        saved.clear();
        try {
          for (const ref of JSON.parse(
            localStorage.getItem("inspector:saved:" + snapshot.node.chain_id) || "[]",
          )) {
            if (typeof ref === "string") saved.add(ref);
          }
        } catch {}
      }
      state.nodeSnapshot = snapshot;
      const height = state.viewModel?.graph.indexed_height;
      if (height !== snapshot.node.application_height) {
        const graph = height === undefined ? await api.graph() : await api.graph(height);
        if (height === undefined || graph.contributions.length || graph.relations.length) {
          const page = await api.feed();
          applyGraphUpdate(graph);
          applyFeedPage(page, false);
        } else {
          state.viewModel.graph.indexed_height = graph.indexed_height;
          researchMap.setModel(state.viewModel);
        }
      }
      if (state.currentView === "network") renderPeerGraph();
      renderSummary();
      $("errorMessage").hidden = true;
      leanView.update({
        height: state.viewModel.graph.indexed_height,
        chain: snapshot.node.chain_id,
        nodes: state.viewModel.contributions,
        onOpen: selectContribution,
        onChange: updateEvidence,
      });
    } catch (error) {
      $("errorMessage").textContent = "Couldn’t refresh the Inspector. Check the connection and try again.";
      $("errorMessage").hidden = false;
    } finally {
      state.nextRefresh = Date.now() + REFRESH_INTERVAL_MS;
      state.refreshing = false;
      $("refreshButton").disabled = $("mobileRefresh").disabled = false;
      renderLiveState();
    }
  }

  function updateEvidence() {
    if (state.currentView === "lean") leanView.render();
    researchMap.evidenceChanged();
    renderEvidence();
    if ($("reader").open) renderInlineEvidence();
  }

  function renderSummary() {
    const snapshot = state.nodeSnapshot;
    if (!snapshot) return;
    const { node } = snapshot;
    const model = state.viewModel;
    $("chainValue").textContent = $("sourceChain").textContent = node.chain_id;
    $("syncValue").textContent = node.catching_up ? "Catching up" : "Synchronized";
    $("heightValue").textContent = num(node.application_height);
    $("consensusValue").textContent = "Round " + node.consensus_round + " · " + humanize(node.consensus_step);
    $("peerValue").textContent = num(node.peers.length);
    $("peerLabel").textContent = node.peers.length === 1 ? "peer" : "peers";
    $("mempoolValue").textContent = num(node.mempool_transactions) + " transactions in local mempool";
    $("observedAt").textContent = "Observed " + new Date(snapshot.observed_at).toLocaleString();
    if (model) {
      $("areaCount").textContent = num(model.areas.length);
      $("researchCount").textContent = num(model.work.length);
      $("relationCount").textContent = num(model.relations.length);
    }
  }

  function showView() {
    const route = location.hash.slice(1);
    const view = views.has(route) ? route : "overview";
    $("reader").close();
    $("searchDialog").close();
    state.currentView = view;
    document.body.dataset.view = view;
    document.title = views.get(view) + " · Discovery Net Inspector";
    $("pageTitle").textContent = views.get(view);
    $("metrics").hidden = view !== "overview";
    document.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.hidden = !panel.dataset.viewPanel.split(" ").includes(view);
    });
    // The expanded map and Lean reports are reached from Overview.
    const section = view === "graph" || view === "lean" ? "overview" : view;
    document.querySelectorAll("a[data-view]").forEach((a) => {
      if (a.dataset.view === section) {
        a.setAttribute("aria-current", view === section ? "page" : "location");
        if (a.offsetParent && a.closest(".tabs")) a.scrollIntoView({ inline: "nearest", block: "nearest" });
      } else a.removeAttribute("aria-current");
    });
    if (view !== "graph" && view !== "overview") researchMap.stop();
    control(
      $("expand"),
      view === "graph" ? "collapse" : "expand",
      view === "graph" ? "Back to overview" : "Expand graph",
    );
    renderActiveKnowledgeView();
    window.scrollTo(0, 0);
  }
  function renderActiveKnowledgeView() {
    if (!state.viewModel) return;
    switch (state.currentView) {
      case "feed":
        renderFeed();
        break;
      case "explore":
        renderExplore();
        break;
      case "lean":
        leanView.render();
        break;
      case "network":
        renderPeerGraph();
        state.networkGraph?.resize();
        break;
      case "saved":
        renderSaved();
        break;
      default:
        researchMap.draw();
        renderOverview();
    }
  }

  function row(n, onClick = selectContribution) {
    const btn = el("button", "result " + kindClass(n.kind));
    const glyph = el("span", "glyph");
    const art = isArea(n)
      ? "layers"
      : PROBLEM_KINDS.has(n.kind)
        ? "conjecture"
        : n.kind === "counterexample"
          ? "cross"
          : n.kind === "proof_attempt"
            ? "proof"
            : n.kind === "theorem" || n.kind === "lemma"
              ? "theorem"
              : "file";
    glyph.append(icon(art));
    const text = el("span", "row-text");
    const meta = el("span", "meta");
    meta.append(el("span", "kind", humanize(n.kind)), el("span", "block", "Block " + num(n.height)));
    text.append(meta, el("span", "row-title", n.title));
    btn.append(glyph, text);
    btn.onclick = () => onClick(idOf(n));
    return btn;
  }
  function renderOverview() {
    const model = state.viewModel;
    if (!model) return;
    const latest = (model.work.length ? model.work : model.areas).slice(-5).reverse();
    $("recentTitle").textContent = model.work.length ? "Latest research" : "Latest areas";
    $("recentList").replaceChildren(
      ...latest.map((n) => {
        const item = row(n);
        item.onpointerenter = () => researchMap.highlight(idOf(n));
        item.onpointerleave = () => researchMap.highlight(null);
        return item;
      }),
    );
    if (!latest.length) $("recentList").append(emptyState("No contributions yet."));
    const counts = model.topSubjects();
    $("topicList").replaceChildren(
      ...counts.map(([area, total]) => {
        const button = linkButton("", () => {
          chooseArea(idOf(area));
          location.hash = "explore";
        });
        button.append(el("span", null, cleanTitle(area)), el("strong", null, num(total)));
        return button;
      }),
    );
    if (!counts.length) $("topicList").append(emptyState("No research linked to areas yet."));
    renderEvidence();
  }
  function renderEvidence() {
    const target = $("proofSummary");
    const head = el("div", "panel-title");
    const title = el("h2");
    title.append(icon("shield"), "Lean verification");
    const more = el("a", "more", "Open Lean");
    more.href = "#lean";
    more.append(icon("right"));
    head.append(title, more);
    target.replaceChildren(head);
    const summary = leanView.summary();
    if (!summary?.total) {
      target.append(paragraph("Open Lean to inspect source files or import a verifier report."));
      return;
    }
    const totals = el("div", "totals"),
      meter = el("div", "meter");
    const counts = [
      ["verified", "Verified"],
      ["conditional", "Conditional"],
      ["failed", "Failed"],
      ["other", "Other"],
    ];
    if (summary.total <= 64) meter.style.setProperty("--step", 100 / summary.total + "%");
    for (const [key, label] of counts) {
      const count = summary[key];
      const metric = el("div", "result-" + key);
      metric.append(el("strong", null, num(count)), el("span", null, label));
      totals.append(metric);
      if (count) {
        const segment = el("i", "result-" + key);
        segment.style.flex = String(count);
        meter.append(segment);
      }
    }
    target.append(
      totals,
      meter,
      el(
        "p",
        "hint",
        num(summary.total) +
          (summary.imported ? " reports loaded in this browser" : " Lean artifacts · Local verifier results"),
      ),
    );
  }

  // Lean evidence is optional. Neither graph relations nor contribution text imply a verdict.
  const leanView = (() => {
    const statuses = new Map([
      ["verified", "Verified"],
      ["well_formed", "Well-formed"],
      ["conditional", "Conditional"],
      ["failed", "Failed"],
      ["unverifiable", "Unverifiable"],
    ]);
    const roles = ["context", "statement", "proof", "refutation"];
    const outcomes = [
      ["discharged_assumptions", "Discharged"],
      ["undischarged_assumptions", "Open"],
      ["refuted_assumptions", "Refuted"],
    ];
    const candidates = new Set([
      "formalization",
      "theorem",
      "lemma",
      "proof_attempt",
      "counterexample",
      "axiom",
      "conjecture",
      "corollary",
      "definition",
    ]);
    let graph,
      byRef = new Map(),
      live,
      imported,
      request,
      hasRoles = false,
      missing = false;
    let notice = "Looking for local results…",
      issue = "",
      signature,
      ui,
      limit = 50;
    const source = () => imported || live;
    const get = (ref) => source()?.records.get(ref);
    const label = (value) => value[0].toUpperCase() + value.slice(1).replaceAll("_", " ");
    const text = (value) => typeof value === "string" && !!value.trim();
    const strings = (values) => Array.isArray(values) && values.every(text);

    function el(tag, className, value) {
      const node = document.createElement(tag);
      if (className) node.className = "lv-" + className;
      if (value != null) node.textContent = value;
      return node;
    }

    function action(name, handler, style = "button") {
      const button = el("button", style, name);
      button.type = "button";
      button.addEventListener("click", handler);
      return button;
    }

    // Optional /api/lean snapshots carry signed contract fields. CLI output has no height.
    function parse(data, fromFile) {
      const snapshot = !fromFile || data?.items !== undefined;
      if (
        snapshot &&
        (!Array.isArray(data?.items) ||
          typeof data.enabled !== "boolean" ||
          !Number.isSafeInteger(data.indexed_height))
      )
        throw new Error();
      if (
        (data?.indexed_height != null && data.indexed_height !== graph.height) ||
        (data?.chain_id != null && data.chain_id !== graph.chain)
      ) {
        throw new RangeError("Lean data belongs to a different chain or height.");
      }
      const items = snapshot ? data.items : Array.isArray(data) ? data : [data];
      if (!snapshot && !items.length) throw new Error();
      const records = new Map();
      for (const item of items) {
        if (
          !text(item?.artifact_ref) ||
          records.has(item.artifact_ref) ||
          !(roles.includes(item.role) || (!snapshot && item.role === null && item.status === "failed")) ||
          !(statuses.has(item.status) || (snapshot && item.status === null)) ||
          ![item.declaration, item.reason, item.target].every((v) => v === null || text(v)) ||
          !strings(item.axioms) ||
          !outcomes.every(([key]) => strings(item[key])) ||
          (snapshot &&
            (!text(item.toolchain) ||
              !text(item.entrypoint) ||
              !strings(item.dependencies) ||
              !strings(item.assumptions))) ||
          (!snapshot &&
            (item.indexed_height != null ||
              item.chain_id != null ||
              item.dependencies != null ||
              item.assumptions != null ||
              item.toolchain != null ||
              item.entrypoint != null)) ||
          (item.role === "refutation" && !item.target) ||
          (item.status === "verified" &&
            (item.role === "context" || item.undischarged_assumptions.length || item.refuted_assumptions.length))
        )
          throw new Error();
        if (!byRef.has(item.artifact_ref)) throw new RangeError("A Lean record is missing from this graph.");
        records.set(item.artifact_ref, item);
      }
      return { records, enabled: !snapshot || data.enabled, snapshot };
    }

    async function refresh() {
      const controller = new AbortController();
      request = controller;
      const timeout = setTimeout(() => controller.abort(), 10000);
      let result, message, key;
      try {
        const response = await fetch("/api/lean", { cache: "no-store", signal: controller.signal });
        if (request !== controller) return;
        if (response.status === 404) {
          missing = true;
          message = "This server does not publish Lean results.";
        } else if (!response.ok) {
          message = "Could not load Lean results. The next refresh will retry.";
        } else {
          const data = await response.json();
          if (request !== controller) return;
          result = parse(data, false);
          key = JSON.stringify(data);
          message = result.enabled ? "Local verifier" : "Local checks are off";
        }
      } catch (error) {
        message =
          error instanceof RangeError
            ? error.message
            : error instanceof TypeError || controller.signal.aborted
              ? "Lean results are unavailable."
              : "The server returned invalid Lean data.";
      } finally {
        clearTimeout(timeout);
      }
      if (request !== controller) return;
      request = null;
      if (key === signature && message === notice) return;
      [live, signature, notice] = [result, key, message];
      if (!imported) graph.onChange();
    }

    function update(next) {
      const changed =
        !graph ||
        graph.chain !== next.chain ||
        graph.height > next.height ||
        next.nodes.length !== byRef.size ||
        (graph.nodes !== next.nodes &&
          (graph.height !== next.height || next.nodes.some((node) => !byRef.has(node.artifact_ref))));
      const reset = changed || graph.height !== next.height;
      if (graph?.chain !== next.chain) missing = false;
      if (reset) {
        request?.abort();
        request = live = signature = undefined;
        // A heightless CLI report can survive empty blocks with an unchanged contribution index.
        if (imported && (changed || imported.snapshot)) {
          imported = undefined;
          issue = "The graph changed. Import results again for this height.";
        }
        if (!missing) notice = "Looking for local results…";
        if (changed) {
          byRef = new Map(next.nodes.map((node) => [node.artifact_ref, node]));
          hasRoles = next.nodes.length > 0 && next.nodes.every((node) => "lean_role" in node);
        }
      }
      graph = { ...next };
      if (!missing && !request) void refresh();
      if (reset && (changed || !(missing || imported) || issue)) graph.onChange();
    }

    async function loadFile() {
      const file = ui.file.files[0];
      if (!file) return;
      const context = byRef;
      ui.file.value = "";
      ui.load.disabled = true;
      try {
        if (file.size > 5 * 1024 * 1024) throw new RangeError("Choose a JSON file up to 5 MB.");
        const data = JSON.parse(await file.text());
        if (context !== byRef) throw new RangeError("The graph changed. Please select the file again.");
        imported = parse(data, true);
        issue = "";
        resetFilters();
      } catch (error) {
        issue =
          error instanceof RangeError
            ? error.message
            : "Invalid Lean JSON. Use verifier output or a Lean snapshot.";
        if (imported) issue += " The previous import is still shown.";
      } finally {
        ui.load.disabled = false;
        graph.onChange();
      }
    }

    function status(item) {
      if (!source().enabled) return "unchecked";
      return item.status || "pending";
    }

    function summary() {
      const data = source();
      if (!data) return null;
      const totals = {
        total: data.records.size,
        verified: 0,
        conditional: 0,
        failed: 0,
        other: 0,
        imported: !!imported,
      };
      for (const item of data.records.values()) {
        const state = status(item);
        totals[["verified", "conditional", "failed"].includes(state) ? state : "other"]++;
      }
      return totals;
    }

    function badge(ref) {
      const item = get(ref);
      if (!item) return null;
      const state = status(item);
      let value = statuses.get(state) || (state === "pending" ? "Checking" : "Unchecked");
      if (state === "verified" && item.role === "refutation") value = "Refutation verified";
      if (state === "verified" && item.role === "statement") value = "Proved";
      if (state === "well_formed" && item.role === "statement") value = "Unproved statement";
      if (!item.role) value = "No Lean contract";
      if (state === "failed" && item.refuted_assumptions.length) {
        value = item.refuted_assumptions.includes(ref) ? "Refuted" : "Assumption refuted";
      }
      const tag = el("span", "badge", (imported ? "Imported · " : "Lean · ") + value);
      tag.dataset.state = state;
      return tag;
    }

    function link(ref) {
      const node = byRef.get(ref);
      if (!node) return el("code", "", ref + " (outside this graph)");
      const button = action(node.title || ref, () => graph.onOpen(ref), "link");
      button.title = ref;
      return button;
    }

    function fieldList() {
      const fields = el("dl", "fields");
      function entry(key, value) {
        const description = el("dd");
        description.append(value);
        fields.append(el("dt", "", key), description);
      }
      return { fields, entry };
    }

    function specFields(spec, entry) {
      if (spec.declaration) entry("Declaration", el("code", "", spec.declaration));
      if (spec.entrypoint) entry("Entrypoint", el("code", "", spec.entrypoint));
      if (spec.toolchain) entry("Toolchain", el("code", "", spec.toolchain));
      if (spec.target) entry("Target", link(spec.target));
      for (const id of spec.dependencies || []) entry("Dependency", link(id));
    }

    // Render signed files as inert text. Highlight only the file the reader selected.
    function showSource(code, file) {
      code.replaceChildren();
      if (!file.path.endsWith(".lean") || file.content.length > 32000) {
        code.textContent = file.content;
        return;
      }
      const tokens = /--[^\n]*|"(?:[^"\\\n]|\\.)*"|\b(?:import|open|namespace|section|end|variable|def|axiom|theorem|lemma|example|by|let|have|show|exact|simp|rw|apply|induction|constructor|fun|where|with|match|deriving|structure|inductive|instance|class|private|noncomputable)\b/gu;
      let offset = 0;
      for (const match of file.content.matchAll(tokens)) {
        const word = match[0];
        const kind = word.startsWith("--") ? "comment" : word.startsWith('"') ? "string" : "keyword";
        code.append(file.content.slice(offset, match.index), el("span", kind, word));
        offset = match.index + word.length;
      }
      code.append(file.content.slice(offset));
    }

    function signedSource({ files, lean }) {
      const section = el("section", "detail");
      const heading = el("h3", "heading", lean ? "Lean 4 " + lean.role : "Source files");
      heading.append(el("span", "signed", "Signed source"));
      section.append(heading);
      const picker = el("select", "picker");
      picker.setAttribute("aria-label", "Source file");
      for (const file of files) picker.add(new Option(file.path, file.path));
      if (lean) picker.value = lean.entrypoint;
      const code = el("code");
      const pre = el("pre", "source");
      pre.tabIndex = 0;
      pre.append(code);
      const select = () => {
        const file = files[picker.selectedIndex];
        pre.setAttribute("aria-label", file.path);
        showSource(code, file);
        pre.scrollTo(0, 0);
      };
      picker.addEventListener("change", select);
      select();
      section.append(files.length > 1 ? picker : el("code", "filename", files[0].path), pre);
      if (lean) {
        const { fields, entry } = fieldList();
        specFields(lean, entry);
        for (const id of lean.assumptions) entry("Assumption", link(id));
        section.append(fields);
      }
      return section;
    }

    function detail(ref) {
      const item = get(ref);
      const signed = state.details.get(ref)?.lean;
      if (!item) return signed ? el("p", "note", "No verifier report for this contribution.") : null;
      const section = el("section", "detail");
      const heading = el("h3", "heading", "Verifier report");
      heading.append(badge(ref));
      section.append(heading, el("p", "note", provenance()));
      const { fields, entry } = fieldList();
      // A report can describe a contract on legacy servers. Never replace signed fields with it.
      if (!signed) specFields(item, entry);
      const assumptions = new Map((signed ? [] : item.assumptions || []).map((id) => [id, "Declared"]));
      if (source().enabled && item.status) {
        if (item.reason) entry("Reason", item.reason);
        if (item.axioms.length) entry("Axioms", el("code", "", item.axioms.join(", ")));
        for (const [key, outcome] of outcomes) {
          for (const id of item[key]) if (id !== ref) assumptions.set(id, outcome);
        }
      }
      if (fields.childElementCount) section.append(fields);
      if (assumptions.size) {
        const list = el("ul", "assumptions");
        for (const [id, result] of assumptions) {
          const row = el("li");
          row.append(link(id), el("span", "note", result));
          list.append(row);
        }
        section.append(el("h4", "", "Assumptions"), list);
      }
      section.append(
        el("p", "note", "Lean checks formal code. Its mathematical interpretation needs separate review."),
      );
      return section;
    }

    function provenance() {
      if (!imported) return notice + (live ? " · Graph height " + graph.height : "");
      return (
        "Imported JSON · " +
        (imported.snapshot ? "Height " + graph.height : "Height unknown") +
        " · Inspector has not verified these results."
      );
    }

    function resetFilters() {
      ui.search.value = ui.filter.value = "";
      limit = 50;
    }

    function mount(root) {
      const head = el("div", "head");
      const file = el("input");
      file.type = "file";
      file.accept = ".json,application/json";
      file.hidden = true;
      file.addEventListener("change", loadFile);
      const load = action("Import JSON", () => file.click());
      const clear = action("Clear import", () => {
        imported = undefined;
        issue = "";
        resetFilters();
        graph.onChange();
        load.focus();
      });
      const heading = el("h2", "", "Verification records");
      head.append(heading, file, load, clear);
      const origin = el("p", "note");
      origin.setAttribute("role", "status");
      const error = el("p", "error");
      error.setAttribute("role", "alert");
      const help = el("details", "help");
      help.append(
        el("summary", "", "How to import results"),
        el("p", "", "Run the verifier against your local ledger. Replace the path and contribution ID as needed."),
        el("code", "command", "discovery-net verify --ledger-path ./ledger.sqlite ARTIFACT_REF > result.json"),
        el(
          "p",
          "",
          "Choose a result, a JSON array of results, or a matching /api/lean snapshot. Files stay in this tab. Each import replaces the previous one.",
        ),
      );
      const controls = el("div", "controls");
      const search = el("input");
      search.type = "search";
      search.placeholder = "Search titles, declarations or IDs";
      search.setAttribute("aria-label", "Search Lean contributions");
      const filter = el("select");
      search.addEventListener("input", () => {
        limit = 50;
        renderRows();
      });
      filter.addEventListener("change", () => {
        limit = 50;
        renderRows();
      });
      controls.append(search, filter);
      const count = el("p", "note");
      count.setAttribute("role", "status");
      const rows = el("ul", "rows");
      const more = action("Show more", () => {
        limit += 50;
        renderRows();
      });
      ui = { heading, file, load, clear, origin, error, search, filter, count, rows, more, refs: [] };
      root.replaceChildren(head, origin, error, help, controls, count, rows, more);
    }

    function row(ref) {
      const node = byRef.get(ref),
        item = get(ref);
      const li = el("li", "row");
      const main = el("div", "main");
      main.append(link(ref), el("code", "", item?.declaration || item?.entrypoint || ref));
      li.append(main, el("span", "role", label(item ? item.role || "unknown" : node.lean_role || node.kind)));
      if (item) li.append(badge(ref));
      else {
        const command = el("details", "local");
        const id = /^b[a-z2-7]+$/.test(ref) ? ref : "ARTIFACT_REF";
        command.append(
          el("summary", "", "CLI command"),
          el("code", "command", "discovery-net verify --ledger-path ./ledger.sqlite " + id + " > result.json"),
        );
        li.append(command);
      }
      return li;
    }

    function renderRows() {
      const q = ui.search.value.trim().toLowerCase(),
        filter = ui.filter.value;
      const matches = ui.refs.filter((ref) => {
        const node = byRef.get(ref),
          item = get(ref);
        return (
          (!filter || filter === (item ? status(item) : node.lean_role || node.kind)) &&
          (!q ||
            [node.title, ref, node.kind, node.lean_role, item?.role, item?.declaration, item?.entrypoint, item?.target]
              .join(" ")
              .toLowerCase()
              .includes(q))
        );
      });
      ui.count.textContent =
        matches.length && matches.length === ui.refs.length && ui.breakdown
          ? ui.breakdown
          : matches.length
            ? matches.length + " of " + ui.refs.length + (source() ? " Lean records" : hasRoles ? " signed Lean contributions" : " candidate contributions")
            : ui.refs.length
              ? "No matches. Try a different search or filter."
              : source()
                ? "No Lean records at this height."
                : hasRoles ? "No signed Lean contributions at this height." : "No candidate contributions at this height.";
      ui.rows.replaceChildren(...matches.slice(0, limit).map(row));
      ui.more.hidden = matches.length <= limit;
    }

    function render() {
      const root = document.getElementById("leanView");
      if (!ui || !root.contains(ui.rows)) mount(root);
      if (!graph) {
        ui.origin.textContent = "Waiting for graph data…";
        ui.load.hidden = ui.clear.hidden = ui.more.hidden = true;
        return;
      }
      const data = source();
      ui.load.hidden = false;
      ui.clear.hidden = !imported;
      ui.origin.textContent = data ? provenance() : hasRoles
        ? "Open a contribution to read its signed source. Import a verifier report to see results."
        : provenance() + " These candidates are selected by kind. Their Lean status is unknown.";
      ui.error.textContent = issue;
      ui.error.hidden = !issue;
      if (ui.graph === byRef && ui.data === data) return;
      ui.graph = byRef;
      ui.data = data;
      ui.heading.textContent = imported
        ? "Imported results"
        : data
          ? "Verification records"
          : hasRoles ? "Signed Lean contributions" : "Check contributions locally";
      ui.search.placeholder = data ? "Search titles, declarations or IDs" : "Search titles or IDs";
      ui.refs = data
        ? [...data.records.keys()]
        : [...byRef.values()]
            .filter((n) => hasRoles ? n.lean_role : candidates.has(n.kind))
            .sort((a, b) => b.height - a.height)
            .map((n) => n.artifact_ref);
      const counts = new Map();
      for (const ref of ui.refs) {
        const key = data ? status(get(ref)) : byRef.get(ref).lean_role || byRef.get(ref).kind;
        counts.set(key, (counts.get(key) || 0) + 1);
      }
      if (data && counts.size) {
        const totals = [...counts].map(([key, count]) => count + " " + key.replaceAll("_", " "));
        ui.heading.textContent += " · " + data.records.size;
        ui.breakdown = totals.join(" · ");
      } else ui.breakdown = "";
      const previous = ui.filter.value;
      const all = data ? "All statuses" : hasRoles ? "All roles" : "All kinds";
      ui.filter.setAttribute("aria-label", data ? "Filter by check status" : hasRoles ? "Filter by Lean role" : "Filter by kind");
      ui.filter.replaceChildren(new Option(all, ""));
      for (const [key, count] of counts) {
        ui.filter.add(new Option((statuses.get(key) || label(key)) + " (" + count + ")", key));
      }
      if (counts.has(previous)) ui.filter.value = previous;
      renderRows();
    }

    function verdict(ref) {
      const item = get(ref);
      return item ? status(item) : null;
    }
    return { update, render, badge, detail, signedSource, summary, verdict };
  })();

  // Atlas uses a single parent for spacing only. Draw the ledger's
  // actual relations separately, including cross-links and multiple parents.
  const researchMap = (() => {
    const canvas = $("map"),
      ctx = canvas.getContext("2d");
    const slider = $("block"),
      tooltip = $("mapTip");
    const nightColors = {
      area: "#78aeff",
      problem: "#ffc571",
      result: "#47e6d0",
      proof: "#c0a4ff",
      counter: "#fb8294",
      discussion: "#f5e5a2",
    };
    const dayColors = {
      area: "#2757cc",
      problem: "#dc4c1a",
      result: "#058067",
      proof: "#7244cd",
      counter: "#c7324f",
      discussion: "#9b6e15",
    };
    let colors = dayColors;
    const labels = {
      area: "Area",
      problem: "Problem",
      result: "Result",
      proof: "Proof",
      counter: "Counterexample",
      discussion: "Discussion",
    };
    const category = (n) =>
      isArea(n)
        ? "area"
        : PROBLEM_KINDS.has(n.kind)
          ? "problem"
          : n.kind === "counterexample"
            ? "counter"
            : ["proof_attempt", "formalization"].includes(n.kind)
              ? "proof"
              : WORK_KINDS.has(n.kind)
                ? "result"
                : "discussion";
    let model,
      scope = "areas",
      positions = [],
      lines = [],
      histogram = [];
    let scale = 1,
      dx = 0,
      dy = 0,
      hovered,
      timer,
      frame,
      hits = [];
    const pointers = new Map();
    const nightOutcomes = {
      verified: ["#47e6c3", "Verified"],
      failed: ["#ff879e", "Failed"],
      conditional: ["#ffcb76", "Conditional"],
      well_formed: ["#a99dfa", "Well-formed"],
      pending: ["#a7b9d8", "Checking"],
      unchecked: ["#a7b9d8", "Unchecked"],
      unverifiable: ["#dda0b8", "Unverifiable"],
      context: ["#7f9ac3", "Context"],
    };
    const dayOutcomes = Object.fromEntries(
      Object.entries(nightOutcomes).map(([key, [, label]]) => [
        key,
        [
          { verified: "#078060", failed: "#cc3d21", conditional: "#a56302", well_formed: "#7544d4" }[key] ||
            "#657798",
          label,
        ],
      ]),
    );
    let outcomes = dayOutcomes;
    function recolor() {
      colors = night() ? nightColors : dayColors;
      outcomes = night() ? nightOutcomes : dayOutcomes;
      if (model) layout();
    }
    recolor();
    let drag,
      pinch,
      transitionAt = -Infinity,
      previous = new Map();
    const motion = matchMedia("(prefers-reduced-motion: no-preference)");

    // A primary parent controls placement. Only recorded relations are drawn.
    // Atlas includes the taxonomy and every contribution visible at this block.
    let nodes, roots, packed, unit, sizeKey, totalWork, highlights;
    function layout() {
      if (!model) return;
      hideTip();
      const cutoff = Number(slider.value);
      const filter = $("kindFilter").value;
      const atlas = scope === "areas";
      const items = (atlas ? model.contributions : model.work).filter(
        (n) =>
          n.height <= cutoff &&
          (atlas || filter === "all" || n.kind === filter) &&
          (scope !== "proofs" || leanView.verdict(idOf(n))),
      );
      const active = new Set(items.map(idOf));
      const parentOf = new Map();
      for (const r of model.relations) {
        if (r.height <= cutoff && model.presentationParents.get(r.from_contribution) === r.to_contribution)
          parentOf.set(r.from_contribution, r.to_contribution);
      }
      // Adding to this Set while visiting walks each visible ancestor once.
      for (const ref of active) {
        const parent = parentOf.get(ref);
        if (parent && model.contribution(parent)?.height <= cutoff) active.add(parent);
      }
      nodes = new Map();
      roots = [];
      totalWork = 0;
      for (const ref of active) {
        const n = model.contribution(ref);
        const cat = category(n);
        const work = cat === "area" ? 0 : 1;
        totalWork += work;
        nodes.set(ref, {
          ref,
          n,
          cat,
          work,
          depth: 0,
          count: 0,
          children: [],
          descendants: 0,
          weight: 1,
          check: scope === "proofs" ? leanView.verdict(ref) : null,
        });
      }
      // Reserve the accent ink for a legible number of the newest records.
      highlights = totalWork > 120 ? 25 : totalWork;
      let recent = 0;
      for (let i = model.work.length - 1; i >= 0 && recent < highlights; i--) {
        const p = nodes.get(idOf(model.work[i]));
        if (p && p.n.height <= cutoff) {
          p.recent = true;
          recent++;
        }
      }
      lines = [];
      for (const r of model.relations) {
        const a = nodes.get(r.from_contribution),
          b = nodes.get(r.to_contribution);
        if (!a || !b || r.height > cutoff) continue;
        lines.push({ a, b, kind: r.kind });
      }
      for (const p of nodes.values()) {
        const parent = nodes.get(parentOf.get(p.ref));
        if (parent) {
          p.parent = parent;
          parent.children.push(p);
        } else roots.push(p);
      }
      const queue = roots.slice();
      for (let i = 0; i < queue.length; i++) {
        const p = queue[i];
        p.root = p.parent?.root ?? p;
        p.depth = p.parent ? p.parent.depth + 1 : 0;
        p.count = p.children.length;
        for (const child of p.children) queue.push(child);
      }
      for (let i = queue.length - 1; i >= 0; i--) {
        const p = queue[i];
        if (p.parent) {
          p.parent.descendants += 1 + p.descendants;
          p.parent.work += p.work;
          if (p.recent) p.parent.recent = true;
          p.parent.weight += p.weight;
        }
        p.priority =
          (!p.depth ? 1000 : 0) +
          (p.cat === "problem" ? 160 : 0) +
          Math.sqrt(p.descendants) * 5 +
          Math.log2(p.work + 1) * 12;
        if (p.cat !== "area") p.priority += 10;
      }
      packed = queue.length > 105 || roots.length > 12;
      if (!packed) branchLayout(queue);
      else if (roots.some((p) => p.cat === "area" && p.weight > queue.length * 0.38)) {
        separateSubjects(queue);
      }
      sizeKey = "";
      cached = "";
      previous = new Map(!packed ? positions.map((p) => [p.ref, p]) : []);
      transitionAt = !packed && motion.matches ? performance.now() : -Infinity;
      positions = queue.sort((a, b) => b.priority - a.priority);
      $("mapEmpty").hidden = positions.length > 0;
      $("mapEmpty").textContent = !model.contributions.length
        ? "Waiting for the first contribution."
        : !items.length && cutoff < Number(slider.max)
          ? "No matching work yet at block " + num(cutoff) + "."
          : "No contributions match this filter.";
      const proofMode = scope === "proofs";
      const cats = new Set(positions.map((p) => (proofMode ? p.check || "context" : p.cat)));
      const keys = proofMode ? outcomes : colors;
      const legend = $("legend");
      legend.replaceChildren();
      function entry(label, color) {
        const item = el("span", null, label);
        if (color) {
          const swatch = el("i");
          swatch.style.backgroundColor = color;
          item.prepend(swatch);
        }
        legend.append(item);
      }
      if (atlas) {
        if (nodes.size > totalWork)
          entry(num(nodes.size - totalWork) + (nodes.size - totalWork === 1 ? " area" : " areas"), "#3262dc");
        entry(
          num(totalWork) + (totalWork === 1 ? " contribution" : " contributions"),
          highlights === totalWork ? "#e25324" : null,
        );
        if (highlights < totalWork) entry("Newest " + num(highlights), "#e25324");
      } else {
        if (proofMode)
          legend.append(el("strong", null, leanView.summary()?.imported ? "Imported" : "Current checks"));
        for (const [key, value] of Object.entries(keys))
          if (cats.has(key)) entry(proofMode ? value[1] : labels[key], proofMode ? value[0] : value);
      }
      updateBlockLabel();
      draw();
    }

    function updateBlockLabel() {
      const cutoff = Number(slider.value);
      $("end").textContent = "Block " + num(cutoff);
      $("end").disabled = cutoff === Number(slider.max);
      slider.setAttribute("aria-valuetext", $("end").textContent);
    }

    // Small trees leave space for actual titles. Consecutive levels alternate
    // angles slightly to keep a single chain from folding into a single edge.
    function branchLayout(order) {
      if (!order.length) return;
      const single = roots.length === 1;
      const depth = order.at(-1).depth;
      function divide(group, start, arc) {
        const total = group.reduce((s, p) => s + Math.pow(p.weight, 0.72), 0);
        for (const p of group) {
          p.arc = (arc * Math.pow(p.weight, 0.72)) / total;
          p.angle = start + p.arc / 2;
          start += p.arc;
        }
      }
      if (single && roots[0].count > 3) {
        const group = roots[0].children;
        group.sort((a, b) => b.weight - a.weight);
        group.splice(Math.floor(group.length / 2) + 1, 0, group.shift());
      }
      const full = Math.PI * 2;
      divide(roots, -Math.PI, full);
      for (const p of order) {
        const center = single && !p.depth;
        divide(p.children, center ? -0.91 : p.angle - p.arc / 2, center ? full : p.arc);
        const d = p.depth + (single ? 0 : 1),
          levels = depth + (single ? 0 : 1);
        p.rho = center ? 0 : levels <= 1 ? 0.71 : (d + (p.count ? 0.32 : 0.65)) / (levels + 0.65);
        const parent = p.parent;
        if (parent?.depth && parent.count >= 5 && parent.arc >= 1.3 && !p.count) {
          const offset = (p.angle - parent.angle) / parent.arc;
          const theta = parent.angle + offset * 4.8;
          const radius = 0.25 + Math.abs(offset) * 0.18;
          p.x = parent.x + Math.cos(theta) * radius;
          p.y = parent.y + Math.sin(theta) * radius * 1.74;
        } else {
          const twist = order.length < 14 && depth > 2 ? d * 0.34 : 0;
          const angle = p.angle + twist + (d ? (d % 2 ? 0.065 : -0.1) : 0);
          const rho = p.count >= 5 ? p.rho * 0.93 : p.rho;
          p.x = Math.cos(angle) * rho;
          p.y = Math.sin(angle) * rho;
        }
      }
      if (single)
        for (const p of order) {
          if (p.depth && Math.abs(p.x) < 0.41 && p.y > 0 && p.y < 0.67) p.y += 0.155 * (1 - p.y / 0.67);
        }
      if (order.length <= 10) {
        // Position a small forest by leaf order. Alternate levels on a
        // single chain to leave the title and record type their own space.
        const leaves = order.filter((p) => !p.count).length;
        let index = 0;
        function walk(p) {
          for (const child of p.children) walk(child);
          p.slot = p.count ? (p.children[0].slot + p.children.at(-1).slot) / 2 : index++;
          p.x = depth ? 1.89 * (p.depth / depth - 0.5) : 0;
          p.y = leaves > 1 ? 1.75 * (p.slot / (leaves - 1) - 0.5) : 0;
          if (leaves < 4 && depth > 1)
            p.y += Math.sin((Math.PI * p.depth) / depth) * 0.49 * Math.cos(Math.PI * p.depth);
        }
        roots.forEach(walk);
      }
      if (order.length < 12) {
        const left = Math.min(...order.map((p) => p.x)),
          right = Math.max(...order.map((p) => p.x));
        const top = Math.min(...order.map((p) => p.y)),
          bottom = Math.max(...order.map((p) => p.y));
        for (const p of order) {
          p.x = (p.x - (left + right) / 2) * Math.min(2, 1.42 / (right - left));
          p.y = (p.y - (top + bottom) / 2) * Math.min(2, 1.35 / (bottom - top));
        }
      }
    }

    // Older ledgers may have just one Mathematics root. Give large
    // branches their own space. Keep the real parent, link set and
    // descendant totals intact for the reader, counts and inspection.
    function separateSubjects(queue) {
      const limit = Math.max(28, Math.ceil(queue.length / 16));
      const minimum = Math.max(5, Math.ceil(queue.length / 350));
      const groups = new Set(roots);
      for (const p of queue) {
        if (p.cat !== "area" || p.weight < limit) continue;
        for (const child of p.children) {
          if (child.weight >= minimum && (child.cat === "area" || child.weight > limit)) {
            groups.add(child);
          }
        }
      }
      if (groups.size === roots.length) return;
      roots = [...groups];
      for (const p of queue) {
        p.root = groups.has(p) ? p : p.parent.root;
        p.depth = p === p.root ? 0 : 1 + p.parent.depth;
        p.children = p.children.filter((child) => !groups.has(child));
        p.weight = 1;
      }
      for (let i = queue.length - 1; i >= 0; i--) {
        const p = queue[i];
        if (p.depth) p.parent.weight += p.weight;
        p.priority =
          (p.depth ? 0 : 900) +
          (p.cat === "area" ? 350 : 0) +
          Math.sqrt(p.weight) * 9 +
          Math.log2(1 + p.work) +
          (p.recent ? 10 : 0);
      }
      roots.sort((a, b) => b.weight - a.weight);
    }

    // Pack variable-sized subject islands once per layout / viewport. For many
    // disconnected roots, recursive bisection keeps work bounded by tree size.
    function atlasLayout(w, h) {
      const gap = w < 580 ? 15 : 30,
        rx = (w - 2 * gap) * 0.48,
        ry = (h - 2 * gap) * 0.475;
      unit = Math.sqrt((rx * ry * 2.87) / positions.length / Math.PI) * 0.93;
      const islands = roots.map((p, i) => {
        const theta = i * 2.39996,
          t = Math.sqrt((i + 0.9) / roots.length);
        p.colorIndex = Math.floor((i * 8) / roots.length);
        return { p, x: rx * t * Math.cos(theta), y: ry * t * Math.sin(theta), r: Math.sqrt(p.weight) * unit };
      });
      if (islands.length <= 125) {
        for (let step = 0; step < 95; step++) {
          for (let i = 0; i < islands.length; i++) {
            const a = islands[i];
            for (let j = i + 1; j < islands.length; j++) {
              const b = islands[j],
                x = a.x - b.x,
                y = a.y - b.y,
                s = a.r + b.r;
              if (x * x + y * y >= s * s) continue;
              const dist = Math.max(0.001, Math.sqrt(x * x + y * y));
              const k = ((s - dist) * 0.62) / (dist * s);
              a.x += x * k * b.r;
              a.y += y * k * b.r;
              b.x -= x * k * a.r;
              b.y -= y * k * a.r;
            }
            const r = Math.hypot(a.x / rx, a.y / ry);
            if (r > 1) {
              a.x *= 1 - 0.18 * (r - 1);
              a.y *= 1 - 0.18 * (r - 1);
            }
          }
        }
      } else {
        const sum = [0];
        for (const a of islands) sum.push(sum.at(-1) + a.p.weight);
        function split(i, j, x, y, u, v) {
          if (j === i + 1) {
            Object.assign(islands[i], {
              x: x + u * (0.5 + 0.15 * Math.sin(17.2 * i)),
              y: y + v * (0.5 + 0.15 * Math.cos(3.2 * i)),
              r: Math.min(u, v) / 2,
            });
            return;
          }
          const half = (sum[i] + sum[j]) / 2;
          let k = i + 1;
          while (k < j - 1 && sum[k] < half) k++;
          const f = (sum[k] - sum[i]) / (sum[j] - sum[i]);
          if (u > v) {
            split(i, k, x, y, u * f, v);
            split(k, j, x + u * f, y, u * (1 - f), v);
          } else {
            split(i, k, x, y, u, v * f);
            split(k, j, x, y + v * f, u, v * (1 - f));
          }
        }
        split(0, islands.length, 0, 0, w, h);
      }
      let l = Infinity,
        r = -Infinity,
        t = Infinity,
        b = -Infinity;
      for (const p of islands) {
        l = Math.min(l, p.x - p.r);
        r = Math.max(r, p.x + p.r);
        t = Math.min(t, p.y - p.r);
        b = Math.max(b, p.y + p.r);
      }
      const sx = (w - 2 * gap) / (r - l),
        sy = (h - 2 * gap) / (b - t);
      for (const [i, { p: root, x, y, r: radius }] of islands.entries()) {
        root.x = gap + (x - l) * sx - w / 2;
        root.y = gap + (y - t) * sy - h / 2;
        root.extent = (radius * (sx + sy)) / 2;
        if (root.weight === 1) continue;
        // A golden-angle spiral gives every descendant an individual location.
        // Consecutive angular slots belong to the same branch of the tree.
        const cells = [];
        const phase = i * 3.335;
        for (let k = 0; k < root.weight - 1; k++) {
          const angle = k * 2.39996 + phase + 0.014 * Math.sin(32.15 * k);
          const u = Math.sqrt((k + 0.8) / (root.weight - 1));
          const d =
            unit * 0.17 * Math.sin(72.42 * k) +
            radius *
              u *
              (0.91 +
                0.125 * Math.sin(3 * angle + phase) +
                0.09 * Math.cos(5 * angle + phase * 2) +
                0.05 * Math.cos(11 * angle));
          cells.push({
            angle: (angle % (Math.PI * 2)) + 0.37 * u,
            x: d * Math.cos(angle) * sx,
            y: d * Math.sin(angle) * sy,
          });
        }
        cells.sort((a, b) => a.angle - b.angle);
        const stack = [{ p: root, start: 0 }];
        while (stack.length) {
          const { p, start } = stack.pop();
          let k = start;
          for (const child of p.children) {
            // Pick the local midpoint without scanning long single-child chains.
            let index = k + Math.floor((child.weight - 1) / 2);
            if (child.weight > 2 && child.weight <= 80) {
              const mid = cells[index];
              let score = Infinity;
              for (let j = k; j < k + child.weight; j++) {
                const { x, y } = cells[j];
                const cost = Math.hypot(x, y) + Math.hypot(x - mid.x * 0.5, y - mid.y * 0.5) * 1.35;
                if (cost < score) {
                  index = j;
                  score = cost;
                }
              }
            }
            const middle = cells[index];
            cells[index] = cells[k];
            child.x = root.x + middle.x;
            child.y = root.y + middle.y;
            if (child.count) stack.push({ p: child, start: k + 1 });
            k += child.weight;
          }
        }
      }
    }
    function size(canvas) {
      const { clientWidth: w, clientHeight: h } = canvas;
      // Supersample small labels at 1x while capping memory on large displays.
      const dpr = Math.min(2, Math.max(1, Math.sqrt(8_000_000 / Math.max(1, w * h))));
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
      }
      canvas.getContext("2d").setTransform(dpr, 0, 0, dpr, 0, 0);
      return [w, h];
    }
    function dot(x, y, r, fill, stroke, width = 1) {
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      if (fill) {
        ctx.fillStyle = fill;
        ctx.fill();
      }
      if (stroke) {
        ctx.strokeStyle = stroke;
        ctx.lineWidth = width;
        ctx.stroke();
      }
    }
    // Search for space between links, using progressively longer callouts.
    // Dense maps leave lower-ranked names to hover, keyboard focus and zoom.
    function researchLabels(w, h, cx, cy, obstacles, pigment) {
      const small = w < 525,
        dense = hits.length > 500;
      const occupied = [];
      const limit = Math.ceil((small ? 4 : 7) * Math.min(scale, 3));
      let shown = 0;
      ctx.textBaseline = "middle";
      const named = hits.slice(0, 90);
      for (const p of named) {
        if (shown >= limit) break;
        if (dense && p.depth && scale < 2) continue;
        const anchor = !p.depth;
        const text = shortSubject(p.n, small)
          .split(";")[0]
          .split(/(?<=\?) /)[0];
        const max = Math.min(small ? 132 : 186, w * (small ? 0.45 : 0.41));
        const size = anchor ? (small ? 12 : 16) : small ? 11 : 13;
        ctx.font = (anchor ? 655 : 535) + " " + size + "px system-ui";
        const parts = [""];
        for (const word of text.split(" ")) {
          const candidate = (parts.at(-1) + " " + word).trim();
          if (ctx.measureText(candidate).width <= max) parts[parts.length - 1] = candidate;
          else parts.push(word);
          if (parts.length > 2) break;
        }
        if (
          parts.length > 2 ||
          !parts[0] ||
          (parts.length === 2 && p.cat !== "problem" && !anchor && scale < 1.3 && hits.length > 12)
        )
          continue;
        const width = Math.max(...parts.map((line) => ctx.measureText(line).width));
        if (width > max) continue;
        const height = parts.length * 16;
        const extent = p.radius + (p.count || p.cat === "problem" ? 10 : 6);
        const sign = p.u > cx ? 1 : -1;
        const vertical = anchor ? 1 : p.v > cy ? 1 : -1;
        let best;
        const dirs = [
          [0, vertical],
          [0, -vertical],
          [sign, 0],
          [-sign, 0],
        ];
        if (!anchor && small && p.cat !== "problem" && p.count < 3) continue;
        for (const dist of [0, 16, 34, 56, 78, 100, 110, 124, 137, 150, 180]) {
          for (const [i, j] of dirs) {
            const x = i
              ? p.u + i * (extent + width / 2 + dist * 0.74)
              : Math.max(width / 2 + 16, Math.min(w - width / 2 - 16, p.u));
            const y = p.v + j * (extent + height / 2 + dist);
            const rect = {
              x: x - width / 2 - 6,
              y: y - height / 2 - 4,
              r: x + width / 2 + 6,
              b: y + height / 2 + 4,
            };
            if (rect.x < 7 || rect.r > w - 7 || rect.y < 1 || rect.b > h - 1) continue;
            if (occupied.some((q) => rect.r >= q.x && rect.x <= q.r && rect.y <= q.b && rect.b >= q.y)) continue;
            if (
              !dense &&
              hits.some(
                (q) =>
                  q !== p &&
                  q.u > rect.x - q.radius + 2 &&
                  q.u < rect.r + q.radius - 2 &&
                  q.v > rect.y - q.radius + 2 &&
                  q.v < rect.b + q.radius - 2,
              )
            )
              continue;
            let cost = dist + (i ? 12 : 0) + (j && j !== vertical ? 6 : 0);
            if (!dist && i && (p.cat === "problem" || anchor)) cost += 45;
            if (dist) {
              if (i && dist > 34) continue;
              // A leader must never appear to point at a different contribution.
              const ex = i ? x - i * (width / 2 + 5) : Math.max(x - width / 2, Math.min(x + width / 2, p.u)),
                ey = y - j * (height / 2 + 4);
              const vx = ex - p.u,
                vy = ey - p.v;
              if (
                occupied.some(
                  (q) => !i && ex > q.x && ex < q.r && Math.max(p.v, ey) > q.y && Math.min(p.v, ey) < q.b,
                )
              )
                continue;
              if (
                named.some((q) => {
                  const t = ((q.u - p.u) * vx + (q.v - p.v) * vy) / (vx * vx + vy * vy);
                  return (
                    q !== p &&
                    t > 0 &&
                    t < 1.1 &&
                    Math.hypot(q.u - p.u - t * vx, q.v - p.v - t * vy) < q.radius + 7
                  );
                })
              )
                cost += 80;
              cost += small ? dist * 0.35 : 0;
            }
            if (anchor) cost += dist * 12 + (i ? 80 : j < 0 ? 12 : 0);
            if (p.cat === "problem" && p.count >= 4 && j > 0) cost += 95;
            for (const pt of obstacles) {
              if (pt.x >= rect.x && pt.x <= rect.r && pt.y >= rect.y && pt.y <= rect.b)
                cost += anchor ? 1 : small ? 11 : pt.cost;
            }
            if (anchor && small && dist > 0) cost += 140;
            if (!best || cost < best.cost) best = { cost, rect, x, y, dist, i, j };
          }
        }
        if (!best || (best.cost > 85 && !anchor && p.cat !== "problem")) continue;
        const { rect, x, y, dist, i, j } = best;
        occupied.push(rect);
        p.label = rect;
        const color = pigment(p);
        ctx.globalAlpha = hovered && hovered !== p ? 0.62 : 1;
        if (dist) {
          const ex = i ? x - i * (width / 2 + 5) : Math.max(x - width / 2, Math.min(x + width / 2, p.u)),
            ey = y - j * (height / 2 + 4);
          const theta = Math.atan2(ey - p.v, ex - p.u);
          ctx.beginPath();
          ctx.moveTo(p.u + Math.cos(theta) * extent, p.v + Math.sin(theta) * extent);
          ctx.lineTo(ex, ey);
          ctx.lineWidth = 0.8;
          ctx.strokeStyle = color;
          ctx.stroke();
          dot(ex, ey, 1.5, color);
          occupied.push({
            x: Math.min(ex, p.u) - 2,
            r: Math.max(ex, p.u) + 2,
            y: Math.min(ey, p.v) - 2,
            b: Math.max(ey, p.v) + 2,
          });
        }
        ctx.lineJoin = "round";
        ctx.lineWidth = 4;
        ctx.strokeStyle = paper();
        ctx.fillStyle = night() ? "#e5edff" : p.cat === "problem" && scope !== "proofs" ? "#af3515" : "#142239";
        ctx.textAlign = "center";
        parts.forEach((line, k) => {
          const baseline = y - height / 2 + 8 + k * 16;
          ctx.strokeText(line, x, baseline);
          ctx.fillText(line, x, baseline);
        });
        ctx.textAlign = "start";
        ctx.globalAlpha = 1;
        shown++;
      }
    }

    // The reader and tooltips always retain the full, authored titles.
    function shortSubject(n, small) {
      const title = cleanTitle(n).split(";")[0];
      if (!isArea(n)) return title;
      return title
        .replace(/^Partial differential equations.*/, small ? "PDEs" : "Partial diff. equations")
        .replace(/^Ordinary differential equations.*/, small ? "ODEs" : "Ordinary diff. equations")
        .replace(/^Manifolds and cell complexes.*/, "Manifolds")
        .replace(/^Several complex variables.*/, "Complex variables")
        .replace(/^Dynamical systems and ergodic theory.*/, "Dynamical systems")
        .replace(/^Mechanics of deformable solids.*/, "Solid mechanics")
        .replace(/^Group theory and generalizations.*/, "Group theory")
        .replace(/^Theory of computation.*/, "Theory of computation")
        .replace(/^Probability theory.*/, "Probability")
        .replace(/^General and overarching topics.*/, "General topics")
        .replace(/^Mathematical logic and foundations.*/, "Mathematical logic");
    }

    function compactLabels(w, h, ink) {
      const small = w < 570;
      const gap = small ? 14 : 17;
      const boxes = [];
      ctx.textBaseline = "middle";
      ctx.textAlign = "center";
      for (const p of hits) {
        const fs = small ? 11.5 : positions.length <= 6 ? 14 : 12.5;
        const lineWidth = small ? Math.min(130, w * 0.39) : Math.min(225, w / (positions.length > 7 ? 5.7 : 4.2));
        let title = shortSubject(p.n, small);
        const type = isArea(p.n) ? p.n.title.match(/^[A-Za-z0-9-]+(?=\s*·)/)?.[0] || "Area" : humanize(p.n.kind);
        const font = "600 " + fs + 'px "IBM Plex Sans",system-ui';
        ctx.font = font;
        const chunks = [""];
        for (const word of title.split(/\s+/)) {
          const line = (chunks.at(-1) + " " + word).trim();
          if (ctx.measureText(line).width <= lineWidth) chunks[chunks.length - 1] = line;
          else if (chunks.at(-1)) chunks.push(word);
          else chunks[0] = word;
          if (chunks.length > 3) break;
        }
        const maxLines = small ? 2 : 3;
        if (chunks.length > maxLines) {
          chunks.length = maxLines;
          chunks[maxLines - 1] += "…";
        }
        for (const [i, line] of chunks.entries()) {
          if (ctx.measureText(line).width <= lineWidth) continue;
          let clip = line.slice(0, 35);
          while (clip && ctx.measureText(clip + "…").width > lineWidth) clip = clip.slice(0, -1);
          chunks[i] = clip + "…";
        }
        const detail = !small || positions.length < 6;
        const height = gap * (chunks.length + (detail ? 1 : 0));
        const width = Math.max(...chunks.map((s) => ctx.measureText(s).width), detail ? type.length * 6.4 : 0);
        const pad = p.radius + 11;
        const dirs = small
          ? [
              [0, p.v > h / 2 ? 1 : -1],
              [0, p.v > h / 2 ? -1 : 1],
              [p.u > w / 2 ? -1 : 1, 0],
              [p.u > w / 2 ? 1 : -1, 0],
            ]
          : [
              [0, p.depth % 2 ? -1 : 1],
              [0, p.depth % 2 ? 1 : -1],
              [1, 0],
              [-1, 0],
            ];
        for (const [ix, iy] of dirs) {
          const x = Math.max(width / 2 + 8, Math.min(w - width / 2 - 8, p.u + ix * (width / 2 + pad)));
          const y = p.v + iy * (pad + height / 2);
          const rect = {
            x: x - width / 2 - 3,
            r: x + width / 2 + 3,
            y: y - height / 2 - 3,
            b: y + height / 2 + 3,
          };
          if (
            rect.y < 2 ||
            rect.b > h - 2 ||
            boxes.some((q) => q.r > rect.x && q.x < rect.r && q.y < rect.b && q.b > rect.y)
          )
            continue;
          if (
            hits.some(
              (q) =>
                q.u + q.radius > rect.x &&
                q.u - q.radius < rect.r &&
                q.v + q.radius > rect.y &&
                q.v - q.radius < rect.b,
            )
          )
            continue;
          p.label = rect;
          boxes.push(rect);
          ctx.lineJoin = "round";
          ctx.lineWidth = 5;
          ctx.strokeStyle = paper();
          let baseline = y - height / 2 + gap / 2;
          if (detail) {
            ctx.font = "500 " + (small ? 9 : 10.5) + 'px "IBM Plex Mono",monospace';
            ctx.fillStyle = p.color;
            ctx.strokeText(type, x, baseline);
            ctx.fillText(type, x, baseline);
            baseline += gap;
          }
          ctx.fillStyle = ink;
          ctx.font = font;
          for (const line of chunks) {
            ctx.strokeText(line, x, baseline);
            ctx.fillText(line, x, baseline);
            baseline += gap;
          }
          break;
        }
      }
      ctx.textAlign = "start";
    }
    const palette = ["#193cb6", "#2d67d6", "#142f7a", "#16569b", "#534ab2", "#267899", "#158484", "#0972b7"];
    const nightPalette = ["#91b2ff", "#6cb2ff", "#8396f9", "#72c7e8", "#b9a5f1", "#70e3e4", "#78d5b9", "#7babef"];
    function night() {
      return document.documentElement.dataset.theme === "dark";
    }
    function paper() {
      return night() ? "#0c1523" : "#f7f8f5";
    }
    function atlasLabels(w, h, ink) {
      const mobile = w < 580;
      const font = mobile ? 11 : w < 800 ? 12 : 13.5;
      const placed = [];
      const limit = Math.min(22, Math.ceil((mobile ? 5 : w < 850 ? 8 : 11) * Math.sqrt(scale)));
      const detail = scale >= 1.65;
      const candidates = hits.filter((p) => !p.depth || (detail && (p.count || p.cat !== "area" || scale > 5)));
      const nearby = candidates.slice(0, 75);
      const preferSubjects = nearby.filter((p) => !p.depth && p.cat === "area").length >= 5;
      ctx.textBaseline = "middle";
      for (const p of candidates.slice(0, 120)) {
        if (placed.length >= limit) break;
        if (p.u < 4 || p.u > w - 4 || p.v < 4 || p.v > h - 4) continue;
        const hot = p.recent && p === candidates[0] && totalWork <= 120;
        const name = shortSubject(p.n, mobile);
        ctx.font = "600 " + (font + (hot ? 1.5 : 0)) + 'px "IBM Plex Sans",system-ui';
        const max = Math.min(w * 0.38, 196);
        let title = name.slice(0, 45);
        while (title.length && ctx.measureText(title).width > max - 10) title = title.slice(0, -1);
        if (title.length < name.length) {
          if (!hot && !detail && (p.cat === "area" || preferSubjects)) continue;
          title = title.trimEnd() + "…";
        }
        const tw = ctx.measureText(title).width,
          th = font + 7;
        const separation = Math.min(175, w / (mobile ? 3.7 : 6), h / 3.25);
        if (placed.some((q) => Math.hypot(q.u - p.u, q.v - p.v) < separation)) continue;
        let best = Infinity,
          point;
        for (let i = 0; i < 20; i++) {
          const angle = (i * Math.PI) / 10,
            sign = Math.cos(angle) < 0 ? -1 : 1;
          const reach = Math.min(mobile ? 44 : 72, (p.extent || 15) * 0.74 + 10);
          const a = p.u + Math.cos(angle) * reach,
            b = p.v + Math.sin(angle) * reach;
          const left = sign === 1 ? a + 5 : a - tw - 5;
          if (left < 6 || left + tw > w - 6 || b < th * 0.65 || b > h - th * 0.65) continue;
          if (
            placed.some(
              (q) => left + tw + 15 >= q.left && q.left + q.tw + 15 >= left && Math.abs(q.b - b) < th + 14,
            )
          )
            continue;
          let score = (1 - Math.abs(Math.sin(angle))) * 0.19;
          for (const other of nearby) {
            const d = Math.hypot(other.u - Math.max(left, Math.min(left + tw, other.u)), other.v - b);
            score += d < 11 ? 80 : Math.max(0, 1.06 - d / Math.max(10, (other.extent || 16) * scale)) ** 2;
          }
          if (score < best) {
            best = score;
            point = { a, b, left };
          }
        }
        if (!point) continue;
        const { a, b, left } = point;
        placed.push({ left, b, tw, u: p.u, v: p.v });
        const color = hot ? (night() ? "#ffad7e" : "#c93e10") : ink;
        ctx.beginPath();
        const angle = Math.atan2(b - p.v, a - p.u);
        ctx.moveTo(p.u + Math.cos(angle) * (p.radius + 2), p.v + Math.sin(angle) * (p.radius + 2));
        ctx.lineTo(a, b);
        ctx.lineWidth = 0.9;
        ctx.strokeStyle = color;
        ctx.stroke();
        dot(a, b, 1.7, color);
        ctx.lineJoin = "round";
        ctx.lineWidth = 5;
        ctx.strokeStyle = paper();
        ctx.fillStyle = color;
        ctx.textAlign = "left";
        ctx.strokeText(title, left, b);
        ctx.fillText(title, left, b);
        p.label = { x: left - 4, r: left + tw + 4, y: b - th / 2, b: b + th / 2 };
      }
    }
    // Keep a single viewport-sized raster. Pointer movement on large graphs
    // then costs one blit plus the selected node's incident links.
    const base = document.createElement("canvas");
    let cached = "";
    let viewportWidth = 0,
      viewportHeight = 0;
    function focusPoint(p) {
      const color = night() ? "#fdf3cd" : "#112447";
      ctx.lineWidth = 1.3;
      ctx.strokeStyle = color;
      const neighbors = [];
      for (const edge of model.incidentRelations(p.ref)) {
        if (edge.height > Number(slider.value)) continue;
        const other = nodes.get(edge.from_contribution === p.ref ? edge.to_contribution : edge.from_contribution);
        if (!other) continue;
        neighbors.push(other);
      }
      ctx.beginPath();
      for (const n of neighbors) {
        ctx.moveTo(p.u, p.v);
        ctx.lineTo(n.u, n.v);
      }
      ctx.globalAlpha = Math.max(0.09, Math.min(0.82, 10 / Math.sqrt(neighbors.length + 1)));
      ctx.stroke();
      ctx.globalAlpha = 1;
      if (neighbors.length < 85) for (const n of neighbors) dot(n.u, n.v, Math.max(n.radius, 3), n.color, paper());
      const radius = Math.max(5, p.radius + 1);
      dot(p.u, p.v, radius + 4, paper(), color, 1.4);
      dot(p.u, p.v, radius, p.color);
    }

    function paint() {
      const [w, h] = size(canvas);
      if (!w || !h || !model) return;
      // Offsets are in screen pixels. Keep a centered record in view
      // when changing between the embedded and full-width layouts.
      if (viewportWidth && (viewportWidth !== w || viewportHeight !== h)) {
        const center = (dx || dy) && packed && sizeKey && nearest(viewportWidth / 2, viewportHeight / 2);
        if (center) {
          atlasLayout(w, h);
          sizeKey = w + "x" + h;
          dx = -center.x * scale;
          dy = -center.y * scale;
        } else {
          dx *= w / viewportWidth;
          dy *= h / viewportHeight;
        }
        hideTip();
      }
      viewportWidth = w;
      viewportHeight = h;
      const key = [w, h, canvas.width, canvas.height, scale, dx, dy].join("/");
      ctx.clearRect(0, 0, w, h);
      if (packed && cached === key) {
        ctx.globalAlpha = hovered ? 0.54 : 1;
        ctx.drawImage(base, 0, 0, w, h);
        ctx.globalAlpha = 1;
        if (hovered) focusPoint(hovered);
        return;
      }
      cached = "";
      const small = w < 525,
        atlas = scope === "areas",
        dark = night();
      const cx = w / 2 + dx,
        cy = h / 2 + dy;
      const rx = w * (small ? 0.389 : 0.407) * scale,
        ry = h * (small ? 0.355 : 0.382) * scale;
      const obstacles = [];
      const progress = Math.min(1, (performance.now() - transitionAt) / 390);
      const remaining = (1 - progress) ** 3;
      if (packed && sizeKey !== w + "x" + h) {
        atlasLayout(w, h);
        sizeKey = w + "x" + h;
      }
      const ink = dark ? "#edf2ff" : "#182439",
        accent = dark ? "#ff935d" : "#de4814";
      const paletteForTheme = dark ? nightPalette : palette;
      const pigment = (p) =>
        scope === "proofs"
          ? outcomes[p.check || "context"][0]
          : atlas
            ? p.cat !== "area" && (p.recent || scale >= 3 || p === hovered)
              ? accent
              : packed
                ? paletteForTheme[p.root.colorIndex]
                : colors.area
            : colors[p.cat];
      const intensity = packed ? Math.min(1.66, Math.max(0.5, unit * 0.316)) * Math.min(2, Math.sqrt(scale)) : 1;
      // Sparse registration marks provide a stationary reference while panning.
      ctx.lineWidth = 0.6;
      ctx.strokeStyle = dark ? "#26364b" : "#c6cecb";
      ctx.beginPath();
      for (let x = 25.5; x < w; x += 76)
        for (let y = 22.5; y < h; y += 76) {
          ctx.moveTo(x - 2, y);
          ctx.lineTo(x + 2, y);
          ctx.moveTo(x, y - 2);
          ctx.lineTo(x, y + 2);
        }
      ctx.stroke();
      const active = new Set([hovered]);
      for (const p of positions) {
        p.label = null;
        const last = previous.get(p.ref);
        p.u = cx + (p.x + ((last?.x ?? p.x * 0.78) - p.x) * remaining) * (packed ? scale : rx);
        p.v = cy + (p.y + ((last?.y ?? p.y * 0.78) - p.y) * remaining) * (packed ? scale : ry);
        if (!packed && positions.length <= 10 && small) {
          p.u = cx + p.y * rx * 0.89;
          p.v = cy + p.x * ry * 1.09;
        }
        p.color = pigment(p);
        const r = !p.depth ? 9 : p.cat === "problem" ? 7 : p.count ? 5.3 : 4.7;
        p.radius = packed
          ? Math.min(
              11,
              (!p.depth ? (p.count ? 3.9 : 2.35) : p.cat !== "area" && p.recent ? 2.66 : p.count ? 1.76 : 1.08) *
                intensity,
            )
          : r * Math.min(1.75, Math.sqrt(scale)) * (small ? 0.83 : 1) * (positions.length < 9 ? 1.35 : 1);
      }
      const dense = positions.length > 650 || (packed && lines.length > positions.length * 2);
      // Batch by ink so even the full classification takes only a few stroke
      // calls. Detailed cross-links reappear as the reader zooms or inspects.
      const batches = new Map();
      function group(color, alpha, width) {
        const key = color + "/" + alpha + "/" + width;
        if (!batches.has(key)) batches.set(key, { color, alpha, width, path: new Path2D() });
        return batches.get(key).path;
      }
      for (const { a, b, kind } of lines) {
        const hot = hovered && (a === hovered || b === hovered);
        if (hot) {
          active.add(a);
          active.add(b);
        }
        const cross = kind !== "subarea_of" && kind !== "about";
        const branch = a.parent === b;
        if (
          dense &&
          !hot &&
          !branch &&
          ((a.root !== b.root && (scale < 3 || positions.length > 10000)) || scale < 2)
        )
          continue;
        if (
          Math.max(a.u, b.u) < -50 ||
          Math.min(a.u, b.u) > w + 50 ||
          Math.max(a.v, b.v) < -50 ||
          Math.min(a.v, b.v) > h + 50
        )
          continue;
        const x = b.u - a.u,
          y = b.v - a.v;
        const bend = cross ? -0.18 : packed ? (b.depth ? 0.055 : 0.085) : 0.13;
        const alpha = hot
          ? 1
          : hovered && hovered.root !== a.root
            ? 0.11
            : packed
              ? b.depth
                ? 0.36
                : 0.5
              : cross
                ? 0.77
                : 0.56;
        const width = hot ? 1.95 : packed ? Math.min(1.4, (b.depth ? 0.69 : 0.82) * intensity) : 1.22;
        const connector = !hot && a.root !== b.root;
        const path = group(hot ? ink : a.color, connector ? 0.23 : alpha, connector ? 0.85 : width);
        path.moveTo(a.u, a.v);
        path.quadraticCurveTo((a.u + b.u) / 2 - y * bend, (a.v + b.v) / 2 + x * bend, b.u, b.v);
        if (!packed && obstacles.length < 1300)
          for (let t = 0.1; t < 1; t += 0.1) {
            const off = 2 * t * (1 - t) * bend;
            obstacles.push({ x: a.u + t * x - off * y, y: a.v + t * y + off * x, cost: 20 });
          }
      }
      for (const batch of batches.values()) {
        ctx.lineWidth = batch.width;
        ctx.strokeStyle = batch.color;
        ctx.globalAlpha = batch.alpha;
        ctx.stroke(batch.path);
      }
      batches.clear();
      hits = [];
      for (const p of positions) {
        if (p.u < -16 || p.u > w + 16 || p.v < -16 || p.v > h + 16) continue;
        hits.push(p);
        const muted = hovered && !active.has(p) && (!packed || p.root !== hovered.root);
        p.alpha = muted ? 0.31 : 1;
        if (packed && p.depth && p !== hovered) {
          const path = group(p.color, p.alpha, 0);
          path.moveTo(p.u + p.radius, p.v);
          path.arc(p.u, p.v, p.radius, 0, Math.PI * 2);
        }
      }
      for (const batch of batches.values()) {
        ctx.globalAlpha = batch.alpha;
        ctx.fillStyle = batch.color;
        ctx.fill(batch.path);
      }
      for (const p of hits) {
        if (packed && p.depth && p !== hovered) continue;
        ctx.globalAlpha = p.alpha;
        const hot = p === hovered;
        const r = hot ? Math.max(p.radius, 5) : p.radius;
        const core = (!p.depth && (p.count || !packed)) || p.cat === "problem" || hot;
        dot(p.u, p.v, r + (core ? 2 : 1), paper());
        dot(p.u, p.v, r, p.color);
        if (core) dot(p.u, p.v, r * 0.42, paper());
        if (hot || (!packed && core) || (packed && p.recent && atlas && totalWork <= 120)) {
          dot(p.u, p.v, r + 3, null, atlas && packed && p.recent ? accent : p.color, 1.3);
        }
      }
      ctx.globalAlpha = 1;
      if (progress === 1) {
        previous.clear();
        if (packed && atlas && totalWork > 120) {
          for (const p of hits)
            if (p.cat !== "area" && p.recent) {
              dot(p.u, p.v, Math.max(3.2, p.radius), accent, paper(), 1.2);
            }
        }
        if (!packed && positions.length <= 10) compactLabels(w, h, ink);
        else if (packed) atlasLabels(w, h, ink);
        else researchLabels(w, h, cx, cy, obstacles, pigment);
      } else draw();
      if (packed && !hovered && !drag && !timer) {
        if (base.width !== canvas.width || base.height !== canvas.height) {
          base.width = canvas.width;
          base.height = canvas.height;
        }
        const target = base.getContext("2d");
        target.clearRect(0, 0, base.width, base.height);
        target.drawImage(canvas, 0, 0);
        cached = key;
      }
      drawActivity();
    }
    function drawActivity() {
      const dark = night();
      const [tw, th] = size($("activity"));
      const tc = $("activity").getContext("2d");
      tc.clearRect(0, 0, tw, th);
      const bins = Math.min(histogram.length, Math.max(1, Math.floor(tw / 5)));
      const levels = new Array(bins).fill(0);
      histogram.forEach((v, i) => {
        levels[Math.floor((i * bins) / histogram.length)] += v;
      });
      const peak = Math.max(...levels, 1);
      levels.forEach((v, i) => {
        const height = 2 + ((th - 4) * Math.log1p(v)) / Math.log1p(peak);
        tc.fillStyle =
          (i + 0.5) / bins <= slider.value / slider.max
            ? dark
              ? "#8eafff"
              : "#506fda"
            : dark
              ? "#374667"
              : "#c8d2e2";
        tc.fillRect((i * tw) / bins, (th - height) / 2, Math.max(2, Math.min(5, tw / bins - 2)), height);
      });
    }
    function highlight(ref) {
      if (ref) {
        const p = hits.find((p) => p.ref === ref);
        if (!p) return;
        hovered = p;
      } else hideTip();
      draw();
    }
    function draw() {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(paint);
    }
    function fit() {
      scale = 1;
      dx = dy = 0;
      hideTip();
      draw();
    }
    function zoom(factor, x = 0, y = 0) {
      const next = Math.min(22, Math.max(0.55, scale * factor));
      dx = x + ((dx - x) * next) / scale;
      dy = y + ((dy - y) * next) / scale;
      scale = next;
      hideTip();
      draw();
    }
    function locate(ref) {
      if (!model?.contribution(ref)) return;
      stop();
      slider.value = slider.max;
      $("kindFilter").value = "all";
      $("kindFilter").classList.remove("filtered");
      choose(isArea(model.contribution(ref)) ? "areas" : "research");
      const p = positions.find((item) => item.ref === ref);
      if (!p) return;
      transitionAt = -Infinity;
      scale = scope === "areas" ? 3.2 : 1.55;
      paint();
      dx = canvas.clientWidth / 2 - p.u;
      dy = canvas.clientHeight / 2 - p.v;
      paint();
      describe(p);
      draw();
      canvas.focus({ preventScroll: true });
    }
    function hideTip() {
      hovered = null;
      tooltip.hidden = true;
      canvas.style.cursor = "grab";
    }
    function describe(p) {
      hovered = p;
      tooltip.replaceChildren(
        el("strong", null, p.n.title),
        el(
          "span",
          null,
          isArea(p.n) && scope === "areas"
            ? num(p.descendants - p.work) +
                " subareas · " +
                num(p.work) +
                (p.work === 1 ? " contribution" : " contributions")
            : humanize(p.n.kind) + " · Block " + num(p.n.height),
        ),
      );
      const badge = leanView.badge(p.ref);
      if (badge) tooltip.append(badge);
      tooltip.hidden = false;
      const w = tooltip.offsetWidth,
        h = tooltip.offsetHeight;
      tooltip.style.left = Math.max(6, Math.min(canvas.clientWidth - w - 6, p.u - w / 2)) + "px";
      tooltip.style.top = (p.v > h + 25 ? p.v - h - 18 : p.v + 18) + "px";
      canvas.style.cursor = "pointer";
    }
    function nearest(x, y) {
      let best = 15,
        item;
      for (const p of hits) {
        const box = p.label;
        if (box && x >= box.x && x <= box.r && y >= box.y && y <= box.b) return p;
        const du = x - p.u,
          dv = y - p.v;
        if (Math.abs(du) >= best || Math.abs(dv) >= best) continue;
        const dist = Math.hypot(du, dv);
        if (dist < best) {
          best = dist;
          item = p;
        }
      }
      return item;
    }
    canvas.onpointerdown = (e) => {
      canvas.setPointerCapture(e.pointerId);
      pointers.set(e.pointerId, e);
      drag = {
        x: e.clientX,
        y: e.clientY,
        dx,
        dy,
        target: nearest(e.offsetX, e.offsetY),
        moved: pointers.size > 1,
      };
      hideTip();
    };
    canvas.onpointermove = (e) => {
      if (pointers.has(e.pointerId)) {
        pointers.set(e.pointerId, e);
        if (pointers.size === 2) {
          const [a, b] = pointers.values();
          const distance = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY);
          if (pinch) zoom(distance / pinch);
          pinch = distance;
        } else if (drag) {
          const x = e.clientX - drag.x,
            y = e.clientY - drag.y;
          if (drag.moved || Math.hypot(x, y) > 4) {
            drag.moved = true;
            dx = drag.dx + x;
            dy = drag.dy + y;
            draw();
          }
        }
      } else if (e.pointerType !== "touch") {
        const p = nearest(e.offsetX, e.offsetY);
        if ((p || null) === hovered) return;
        if (p) describe(p);
        else hideTip();
        draw();
      }
    };
    canvas.onpointerleave = () => {
      hideTip();
      draw();
    };
    canvas.onpointercancel = canvas.onpointerup = (e) => {
      pointers.delete(e.pointerId);
      if (e.type === "pointerup" && drag && !drag.moved) {
        const p = drag.target;
        if (p) selectContribution(p.ref);
      }
      drag = pinch = null;
      draw();
    };
    canvas.onwheel = (e) => {
      if (!e.ctrlKey && state.currentView !== "graph") return;
      e.preventDefault();
      zoom(
        Math.exp(Math.max(-0.5, Math.min(0.5, -e.deltaY * 0.005))),
        e.offsetX - canvas.clientWidth / 2,
        e.offsetY - canvas.clientHeight / 2,
      );
    };
    canvas.onkeydown = (e) => {
      if (e.key === "Enter" && hovered) {
        e.preventDefault();
        selectContribution(hovered.ref);
      } else if (["+", "=", "-"].includes(e.key)) zoom(e.key === "-" ? 0.8 : 1.25);
      else if (e.key === "Escape") fit();
      else if (e.key.startsWith("Arrow") && hits.length) {
        e.preventDefault();
        const dir = ["ArrowDown", "ArrowRight"].includes(e.key) ? 1 : -1;
        describe(hits[(hits.indexOf(hovered) + dir + hits.length) % hits.length]);
        draw();
      }
    };
    $("in").onclick = () => zoom(1.4);
    $("out").onclick = () => zoom(1 / 1.4);
    $("fitGraph").onclick = fit;
    $("expand").onclick = () => {
      location.hash = state.currentView === "graph" ? "overview" : "graph";
    };
    function choose(value) {
      scope = value;
      for (const id of ["areas", "research", "proofs"]) $(id).setAttribute("aria-pressed", String(id === value));
      $("kindFilter").parentElement.hidden = scope === "areas";
      fit();
      layout();
    }
    $("proofs").onclick = () => choose("proofs");
    $("areas").onclick = () => choose("areas");
    $("research").onclick = () => choose("research");
    $("kindFilter").onchange = () => {
      $("kindFilter").classList.toggle("filtered", $("kindFilter").value !== "all");
      fit();
      layout();
    };
    function stop() {
      clearInterval(timer);
      timer = null;
      $("play").replaceChildren(icon("play"), "Replay");
    }
    slider.oninput = () => {
      stop();
      layout();
    };
    $("end").onclick = () => {
      stop();
      slider.value = slider.max;
      layout();
    };
    $("play").onclick = () => {
      if (!model) return;
      if (timer) return stop();
      const heights = new Set((scope === "areas" ? model.contributions : model.work).map((n) => n.height));
      for (const relation of model.relations) heights.add(relation.height);
      const frames = [...heights].sort((a, b) => a - b);
      frames.push(Number(slider.max));
      if (slider.value === slider.max) slider.value = 0;
      const step = () => {
        slider.value = frames.find((h) => h > Number(slider.value)) ?? slider.max;
        layout();
        if (slider.value === slider.max) stop();
      };
      $("play").replaceChildren(icon("pause"), "Pause");
      timer = setInterval(step, 650);
      step();
    };
    function setModel(next) {
      const heightOnly = model === next;
      const first = !model || model.graph.indexed_height > next.graph.indexed_height;
      model = next;
      const h = model.graph.indexed_height;
      const live = first || slider.value === slider.max;
      slider.max = Math.max(1, h);
      if (live) slider.value = h;
      $("play").disabled = !model.contributions.length;
      histogram = new Array(Math.min(180, Math.max(1, h))).fill(0);
      for (const n of model.contributions) histogram[Math.floor(((n.height - 1) * histogram.length) / h)]++;
      if (heightOnly) {
        updateBlockLabel();
        drawActivity();
        return;
      }
      if (first || (scope === "research" && !model.work.length))
        choose(model.areas.length || !model.work.length ? "areas" : "research");
      else layout();
      if (first && motion.matches && positions.length)
        canvas.animate(
          [
            { opacity: 0, transform: "scale(.985)" },
            { opacity: 1, transform: "scale(1)" },
          ],
          { duration: 430, easing: "cubic-bezier(.2,.68,.28,1)" },
        );
    }
    new ResizeObserver(draw).observe(canvas);
    function evidenceChanged() {
      $("proofs").hidden = !leanView.summary()?.total;
      if (scope === "proofs") {
        if ($("proofs").hidden) choose("research");
        else layout();
      }
    }
    return { setModel, draw, stop, evidenceChanged, highlight, locate, recolor };
  })();

  function renderSaved() {
    const nodes = [...saved]
      .map((ref) => state.viewModel.contribution(ref))
      .filter(Boolean)
      .reverse();
    $("savedView").replaceChildren(...nodes.map((n) => row(n)));
    if (!nodes.length)
      $("savedView").append(emptyState("Use the bookmark in a contribution to save it on this device."));
  }

  function renderSearch() {
    const value = $("query").value.toLowerCase().trim();
    const list = state.viewModel?.contributions ?? [];
    const matches = list
      .filter((n) => !value || n.title.toLowerCase().includes(value) || idOf(n).includes(value))
      .reverse();
    $("results").replaceChildren(...matches.slice(0, 50).map((n) => row(n)));
    if (!matches.length) $("results").append(emptyState("No contributions found."));
    if (value && matches.length > 50)
      $("results").append(
        paragraph("Showing 50 of " + num(matches.length) + " matches. Refine your search to see more."),
      );
    $("results").scrollTop = 0;
  }
  $("find").onclick = () => {
    $("query").value = "";
    renderSearch();
    $("searchDialog").showModal();
  };
  $("query").oninput = renderSearch;
  $("query").onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      $("results").querySelector("button")?.click();
    }
    if (e.key === "ArrowDown") $("results").querySelector("button")?.focus();
  };
  $("closeSearch").onclick = () => $("searchDialog").close();
  $("closeReader").onclick = () => $("reader").close();
  $("locate").onclick = () => {
    const ref = state.selectedRef;
    $("reader").close();
    if (state.currentView === "graph") researchMap.locate(ref);
    else {
      window.addEventListener("hashchange", () => researchMap.locate(ref), { once: true });
      location.hash = "graph";
    }
  };
  for (const dialog of document.querySelectorAll("dialog")) {
    dialog.addEventListener("click", (e) => {
      const box = dialog.getBoundingClientRect();
      if (
        e.target === dialog &&
        (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom)
      )
        dialog.close();
    });
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") popover(false);
    if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      if (!$("reader").open && !$("searchDialog").open) $("find").click();
    }
  });
  $("back").onclick = () => {
    const ref = trail.pop();
    if (ref) selectContribution(ref, true);
  };
  function bookmark() {
    const marked = saved.has(state.selectedRef);
    control($("bookmark"), "save", marked ? "Remove bookmark" : "Save contribution");
    $("bookmark").setAttribute("aria-pressed", String(marked));
  }
  $("bookmark").onclick = () => {
    if (saved.has(state.selectedRef)) saved.delete(state.selectedRef);
    else saved.add(state.selectedRef);
    try {
      localStorage.setItem(savedKey(), JSON.stringify([...saved]));
    } catch {}
    bookmark();
    if (state.currentView === "saved") renderSaved();
  };
  $("reader").onclose = () => {
    knowledgeGraph.destroy();
    trail.length = 0;
    state.selectedRef = null;
  };
  $("neighborhood").ontoggle = () => {
    if (!$("neighborhood").open) return;
    const model = state.viewModel,
      ref = state.selectedRef;
    if (!model || !ref) return;
    const edges = model.incidentRelations(ref);
    const slice = edges.slice(0, 40);
    const refs = new Set([ref]);
    for (const r of slice) {
      refs.add(r.from_contribution);
      refs.add(r.to_contribution);
    }
    knowledgeGraph.render(
      new KnowledgeGraphViewModel({
        contributions: [...refs].map((id) => model.contribution(id)).filter(Boolean),
        relations: slice,
      }),
      "all",
    );
    knowledgeGraph.highlight(ref);
    $("treeNote").textContent =
      (edges.length > 40 ? "Showing 40 of " + num(edges.length) + " relations. " : "") +
      "The Mathematics root groups this view. Arrows show committed relations.";
  };
  async function readContribution(ref) {
    const chain = state.nodeSnapshot.node.chain_id;
    const detail = await api.contribution(ref);
    if (chain !== state.nodeSnapshot.node.chain_id) return;
    if (detail.artifact_ref !== ref) throw new Error("Mismatched contribution");
    // Only detail responses carry full source. Bound the cache as files may be large.
    if (state.details.size >= 64) state.details.delete(state.details.keys().next().value);
    state.details.set(ref, detail);
  }

  async function selectContribution(ref, back = false) {
    const model = state.viewModel;
    if (!model?.contribution(ref)) return;
    $("searchDialog").close();
    researchMap.stop();
    if ($("reader").open && !back && ref !== state.selectedRef) trail.push(state.selectedRef);
    state.selectedRef = ref;
    $("back").disabled = !trail.length;
    $("neighborhood").open = false;
    $("neighborhood").hidden = true;
    knowledgeGraph.destroy();
    bookmark();
    if (!$("reader").open) $("reader").showModal();
    $("reader").querySelector(".reader-content").scrollTop = 0;
    $("details").replaceChildren(emptyState("Loading contribution…"));
    if (!state.details.has(ref)) {
      try {
        await readContribution(ref);
        if (!state.details.has(ref)) return;
      } catch {
        if (state.selectedRef === ref)
          $("details").replaceChildren(
            emptyState("Couldn’t load this contribution."),
            linkButton("Retry", () => selectContribution(ref)),
          );
        return;
      }
    }
    if (ref !== state.selectedRef) return;
    const n = state.details.get(ref);
    const header = detailHeading(n.title, humanize(n.kind) + " · Block " + num(n.height), "");
    if (isArea(n)) {
      const branch = linkButton("Browse area", () => {
        chooseArea(ref);
        $("reader").close();
        if (location.hash === "#explore") renderExplore();
        else location.hash = "explore";
      });
      header.append(branch);
    }
    const signature = el("details", "signature");
    signature.append(
      el("summary", null, "Signature and provenance"),
      detailGrid([
        ["Artifact reference", n.artifact_ref, true],
        ["Signer public key", n.signer_public_key, true],
        [
          "Committed",
          "Block " + n.height + " · Transaction " + n.transaction_index + " · Artifact " + artifactIndex(n, 0),
        ],
        ["Created", new Date(n.created_at).toLocaleString()],
        ["Signature", n.signature, true],
      ]),
    );
    const evidence = el("div");
    evidence.id = "inlineEvidence";
    $("details").replaceChildren(
      header,
      ...(n.body ? [markdownRenderer.render(n.body)] : []),
      ...(n.files?.length ? [leanView.signedSource(n)] : []),
      evidence,
      signature,
      relatedArtifacts(model.incidentRelations(ref), ref, model),
      renderThread(ref, model),
    );
    renderInlineEvidence();
    $("neighborhood").hidden = false;
  }
  function renderInlineEvidence() {
    const target = $("inlineEvidence");
    if (!target) return;
    const detail = leanView.detail(state.selectedRef);
    target.replaceChildren(...(detail ? [detail] : []));
  }

  async function loadOlderActivity() {
    if (!state.feedNextBefore) return;
    elements.loadOlder.disabled = true;
    try {
      const cursor = state.feedNextBefore;
      const current = state.viewModel;
      const page = await api.feed(cursor);
      if (current === state.viewModel && cursor === state.feedNextBefore) applyFeedPage(page, true);
    } catch (error) {
      elements.errorMessage.textContent = error instanceof Error ? error.message : "Older activity unavailable";
      elements.errorMessage.hidden = false;
    } finally {
      elements.loadOlder.disabled = false;
    }
  }

  function applyGraphUpdate(graph) {
    const current = state.viewModel?.graph;
    const merged = current
      ? {
          indexed_height: graph.indexed_height,
          contributions: uniqueBy(
            [...current.contributions, ...graph.contributions],
            (contribution) => contribution.artifact_ref,
          ),
          relations: uniqueBy([...current.relations, ...graph.relations], (relation) => relation.artifact_ref),
        }
      : graph;
    state.viewModel = new KnowledgeGraphViewModel(merged);
    if (state.selectedRef && !state.viewModel.contribution(state.selectedRef)) {
      state.selectedRef = null;
    }
    renderKindFilter();
    researchMap.setModel(state.viewModel);
    renderSummary();
    // Both Feed and Explore need the feed window for their body previews.
    if (state.currentView !== "explore" && state.currentView !== "feed") renderActiveKnowledgeView();
  }

  function applyFeedPage(page, append) {
    const oldest = page.transactions.at(-1);
    const newWindow =
      !append &&
      oldest &&
      !state.feedTransactions.some(
        (tx) => tx.height === oldest.height && tx.transaction_index === oldest.transaction_index,
      );
    state.feedTransactions = uniqueBy(
      append
        ? [...state.feedTransactions, ...page.transactions]
        : newWindow
          ? page.transactions
          : [...page.transactions, ...state.feedTransactions],
      (transaction) => `${transaction.height}:${transaction.transaction_index}`,
    ).sort((left, right) => right.height - left.height || right.transaction_index - left.transaction_index);
    if (newWindow) state.feedByRef.clear();
    for (const tx of page.transactions)
      for (const item of tx.contributions) state.feedByRef.set(item.artifact_ref, item);
    if (append || newWindow) state.feedNextBefore = page.next_before;
    elements.loadOlder.hidden = state.feedNextBefore === null;
    if (state.currentView === "feed") renderFeed();
    if (state.currentView === "explore") renderExplore();
  }

  function renderKindFilter() {
    const viewModel = state.viewModel;
    if (!viewModel) return;
    const selected = elements.kindFilter.value;
    const kinds = [...new Set(viewModel.work.map((value) => value.kind))].sort();
    elements.kindFilter.replaceChildren(
      option("all", "All types"),
      ...kinds.map((kind) => option(kind, humanize(kind))),
    );
    elements.kindFilter.value = kinds.includes(selected) ? selected : "all";
  }

  function renderFeed() {
    const viewModel = state.viewModel;
    if (!viewModel) return;
    const groups = state.feedTransactions;
    if (groups.length === 0) {
      elements.feedList.replaceChildren(emptyState("No committed artifacts yet."));
      return;
    }
    elements.feedList.replaceChildren(
      ...groups.map((group) => {
        const article = document.createElement("article");
        article.className = "feed-card";
        const heading = document.createElement("header");
        const position = document.createElement("span");
        position.className = "consensus-position";
        position.textContent = `Block ${group.height} · transaction ${group.transaction_index}`;
        const count = document.createElement("span");
        count.className = "artifact-count";
        const artifactCount = group.contributions.length + group.relations.length;
        count.textContent = `${artifactCount} atomic artifact${artifactCount === 1 ? "" : "s"}`;
        heading.append(position, count);
        const content = document.createElement("div");
        content.className = "feed-card-content";
        function populate() {
          const items = group.contributions;
          let visible = 0;
          const more = linkButton("Show more contributions", expand);
          function expand() {
            more.remove();
            for (const n of items.slice(visible, visible + 12)) content.append(feedContribution(n));
            visible += 12;
            if (items.length > visible) content.append(more);
          }
          expand();
          if (group.relations.length) {
            const relations = el("details", "relation-fold");
            relations.append(el("summary", null, num(group.relations.length) + " relations"));
            relations.ontoggle = () => {
              if (relations.open && !relations.querySelector("ul"))
                relations.append(relationContext(group.relations, viewModel));
            };
            content.append(relations);
          }
        }
        if (artifactCount > 24) {
          const reveal = linkButton("Show transaction", () => {
            reveal.remove();
            populate();
          });
          content.append(reveal);
        } else populate();
        article.append(heading, content);
        return article;
      }),
    );
  }

  function feedContribution(contribution) {
    const article = document.createElement("article");
    article.className = "feed-contribution";
    const kind = document.createElement("span");
    kind.className = `kind-badge ${kindClass(contribution.kind)}`;
    kind.textContent = humanize(contribution.kind);
    const title = linkButton(contribution.title, () => selectContribution(contribution.artifact_ref));
    title.className = "title-button";
    const body = markdownRenderer.render(contribution.body);
    body.classList.add("feed-body");
    const signer = document.createElement("small");
    signer.className = "signer-line mono";
    signer.textContent = `Signed ${shortRef(contribution.signer_public_key)}`;
    article.append(kind, title, body, signer);
    return article;
  }

  function relationContext(relations, viewModel) {
    const container = document.createElement("div");
    container.className = "atomic-relations";
    const heading = document.createElement("strong");
    heading.textContent = "Relations committed atomically";
    const list = document.createElement("ul");
    relations.forEach((relation) => {
      const item = document.createElement("li");
      const source = viewModel.contribution(relation.from_contribution);
      const target = viewModel.contribution(relation.to_contribution);
      item.textContent = `${source?.title ?? shortRef(relation.from_contribution)} ${humanize(relation.kind).toLowerCase()} ${target?.title ?? shortRef(relation.to_contribution)}`;
      list.append(item);
    });
    container.append(heading, list);
    return container;
  }

  function chooseArea(ref) {
    state.exploreRef = ref;
    state.exploreThread = null;
    state.exploreKind = "";
  }

  function exploreKind(kind) {
    return kind === "problem_statement" ? "Problem" : humanize(kind);
  }

  // Visit the placement tree once. Counts include work in subareas. Thread
  // membership is a browsing aid, never evidence of verification or agreement.
  function exploreIndex(model, area) {
    const branches = new Map();
    const inScope = new Set();
    for (const n of model.contributions) {
      const parent = model.presentationParents.get(idOf(n));
      if (!branches.has(parent)) branches.set(parent, []);
      branches.get(parent).push(n);
    }
    const counts = new Map();
    const areas = [];
    const threads = new Map();
    const roots = new Map();
    const order = [];
    const stack = [...(branches.get(undefined) ?? [])].reverse();
    while (stack.length) {
      const n = stack.pop();
      const ref = idOf(n);
      order.push(ref);
      if (area && (n === area || inScope.has(model.presentationParents.get(ref)))) inScope.add(ref);
      if (isArea(n)) areas.push(n);
      else {
        const root = roots.get(model.presentationParents.get(ref)) ?? n;
        roots.set(ref, root);
        if (!area || inScope.has(ref)) {
          if (!threads.has(root)) threads.set(root, []);
          threads.get(root).push(n);
        }
      }
      const children = branches.get(ref) ?? [];
      for (let i = children.length - 1; i >= 0; --i) stack.push(children[i]);
    }
    for (const ref of order.reverse()) {
      const count = (counts.get(ref) ?? 0) + Number(roots.has(ref));
      counts.set(ref, count);
      const parent = model.presentationParents.get(ref);
      counts.set(parent, (counts.get(parent) ?? 0) + count);
    }
    return { areas, branches, counts, threads, inScope };
  }

  function exploreMenu(cls, label, onChange) {
    const select = el("select", cls);
    select.setAttribute("aria-label", label);
    select.onchange = () => onChange(select.value);
    return select;
  }

  function exploreGuide(model, index, area, work) {
    const guide = el("aside", "guide");
    const areaRows = el("div", "areaRows");
    const pickArea = (ref) => {
      chooseArea(ref || null);
      renderExplore();
    };
    const areaPicker = el("select", "area-picker");
    areaPicker.setAttribute("aria-label", "Research area");
    const search = el("input", "area-search");
    search.type = "search";
    search.placeholder = "Find an area";
    search.setAttribute("aria-label", "Find a research area");
    guide.append(el("h2", null, "Research areas"));
    if (index.areas.length > 25) guide.append(search);
    guide.append(areaRows, areaPicker);
    if (area && work.length) {
      const read = el("button", "area-info", "Read area description");
      read.onclick = () => selectContribution(idOf(area));
      guide.append(read);
    }

    // A seeded taxonomy can contain thousands of subjects. Expand active
    // branches, drill down on selection, and search across the entire taxonomy.
    function showAreas() {
      const query = search.value.trim().toLowerCase();
      const path = area ? model.breadcrumb(idOf(area)).filter(isArea) : [];
      const choices = query
        ? index.areas.filter((n) => n.title.toLowerCase().includes(query))
        : area
          ? [...path, ...(index.branches.get(idOf(area)) ?? []).filter(isArea)]
          : index.areas
              .filter((n) => index.counts.get(idOf(n)) || !model.presentationParents.has(idOf(n)))
              .sort((a, b) => Number(!index.counts.get(idOf(a))) - Number(!index.counts.get(idOf(b))));
      areaRows.replaceChildren();
      areaPicker.replaceChildren();
      function add(n) {
        const ref = n ? idOf(n) : "";
        const name = n ? cleanTitle(n) : "All areas";
        const count = num(n ? index.counts.get(ref) : model.work.length);
        const button = el("button");
        button.title = n?.title ?? name;
        button.onclick = () => pickArea(ref);
        button.setAttribute("aria-pressed", String(n === area));
        if (n && model.presentationParents.has(ref)) {
          button.className = "sub";
          const branch = el("i", null, "└");
          branch.setAttribute("aria-hidden", "true");
          button.append(branch);
        } else button.append(icon(n ? "down" : "layers"));
        button.append(el("strong", null, name), el("span", null, count));
        areaRows.append(button);
        areaPicker.add(option(ref, name + " (" + count + ")"));
      }
      add(null);
      if (query) {
        areaPicker.options[0].textContent = choices.length ? "Choose area (" + num(choices.length) + ")" : "No matching areas";
        areaPicker.options[0].disabled = true;
      }
      let offset = 0;
      const more = el("button", "show-more", "Show more areas");
      function append() {
        more.remove();
        areaPicker.querySelector('[value="more"]')?.remove();
        for (const n of choices.slice(offset, offset + 60)) add(n);
        offset += 60;
        if (offset < choices.length) {
          areaRows.append(more);
          areaPicker.add(option("more", "Show more areas"));
        }
        areaPicker.value = query ? "" : state.exploreRef ?? "";
      }
      more.onclick = append;
      areaPicker.onchange = () => areaPicker.value === "more" ? append() : pickArea(areaPicker.value);
      append();
      search.onkeydown = (event) => {
        if (event.key === "Enter" && query && choices.length) pickArea(idOf(choices[0]));
      };
      if (query && !choices.length) areaRows.append(emptyState("No matching areas."));
    }
    search.oninput = showAreas;
    showAreas();

    if (work.length) {
      const kinds = new Map();
      for (const n of work) kinds.set(n.kind, (kinds.get(n.kind) || 0) + 1);
      const pickKind = (kind) => {
        state.exploreKind = kind;
        renderExplore();
      };
      const rows = el("div", "kindRows");
      rows.append(el("h2", null, "Contribution type"));
      const picker = exploreMenu("kind-picker", "Contribution type", pickKind);
      picker.add(option("", "All types"));
      for (const [kind, count] of kinds) {
        const button = el("button");
        button.dataset.kind = kind;
        button.setAttribute("aria-pressed", String(state.exploreKind === kind));
        button.append(el("i"), exploreKind(kind), el("span", null, num(count)));
        button.onclick = () => pickKind(state.exploreKind === kind ? "" : kind);
        rows.append(button);
        picker.add(option(kind, exploreKind(kind) + " (" + num(count) + ")"));
      }
      picker.value = state.exploreKind;
      guide.append(rows, picker);
    }
    return guide;
  }

  // Show a connected sample of up to six items and only their recorded links.
  function threadPlot(model, nodes) {
    function svg(tag, attrs) {
      const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
      for (const [attr, value] of Object.entries(attrs)) item.setAttribute(attr, value);
      return item;
    }
    const plot = el("div", "plot");
    const graph = svg("svg", {
      viewBox: "0 0 450 190",
      role: "group",
      "aria-label": "Links among " + nodes.length + " contributions in this thread",
    });
    const positions = new Map();
    nodes.forEach((n, i) => {
      const x = 58 + (334 * i) / (nodes.length - 1);
      positions.set(idOf(n), [x, i === 0 ? 88 : i % 2 ? 49 : 137]);
    });
    for (const n of nodes) {
      const [x, y] = positions.get(idOf(n));
      for (const edge of model.outgoingByRef.get(idOf(n)) ?? []) {
        const other = positions.get(edge.to_contribution);
        if (!other || edge.to_contribution === idOf(n)) continue;
        const [tx, ty] = other;
        const mid = (x + tx) / 2;
        const bend = y === ty ? 96 : y;
        const d = `M${x} ${y} C${mid} ${bend} ${mid} ${y === ty ? bend : ty} ${tx} ${ty}`;
        const path = svg("path", { d, fill: "none" });
        if (edge.kind === "depends_on") path.setAttribute("stroke-dasharray", "3 4");
        graph.append(path);
      }
    }
    nodes.forEach((n, i) => {
      const [x, y] = positions.get(idOf(n));
      const group = svg("g", {
        transform: "translate(" + x + " " + y + ")",
        role: "button",
        tabindex: "0",
        "aria-label": "Read " + n.title,
        "data-kind": n.kind,
      });
      const title = svg("title", {});
      title.textContent = n.title;
      const label = svg("text", { y: i % 2 ? -18 : 29, "text-anchor": "middle" });
      const repeat = nodes.some((other) => other !== n && other.kind === n.kind);
      const caption = repeat && n.kind === "proof_attempt" ? "Attempt" : exploreKind(n.kind);
      label.textContent = repeat && caption.length <= 8 && n.height < 10000 ? caption + " · " + n.height : caption;
      if (i === 0) group.append(svg("circle", { class: "halo", r: 17 }));
      const hit = svg("rect", { x: -26, y: -27, width: 52, height: 54, fill: "transparent", stroke: "none" });
      group.append(title, hit, svg("circle", { r: i ? 8 : 10 }), label);
      group.onclick = () => selectContribution(idOf(n));
      group.onkeydown = (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectContribution(idOf(n));
        }
      };
      graph.append(group);
    });
    plot.append(graph);
    return plot;
  }

  function previewText(n, limit) {
    const ref = idOf(n);
    const record = state.details.get(ref) ?? state.feedByRef.get(ref);
    const body = record?.body?.trim().split(/\n\s*\n/, 1)[0] ?? "";
    if (body && body.length <= limit) return body;
    if (body) {
      const excerpt = body.slice(0, limit);
      const cut = excerpt.lastIndexOf(" ");
      const text = cut > 0 ? excerpt.slice(0, cut) : excerpt;
      if (!/\\[([]|\$/.test(text)) return text + "…";
    }
    if (n.lean_role) return "Lean 4 " + n.lean_role + " · Signed source";
    const outgoing = state.viewModel.outgoingByRef.get(ref) ?? [];
    const edge = outgoing.find((r) => r.kind !== "about") ?? outgoing[0];
    if (!edge) return "";
    const target = state.viewModel.contribution(edge.to_contribution);
    return target ? humanize(edge.kind) + " “" + cleanTitle(target) + "”" : "";
  }

  function threadStatement(model, head, thread) {
    const band = el("section", "statement");
    const intro = el("div", "intro");
    const path = el("nav", "trail");
    path.setAttribute("aria-label", "Research areas");
    for (const n of model.breadcrumb(idOf(head)).filter(isArea).slice(-3)) {
      const link = el("button", null, cleanTitle(n));
      link.title = n.title;
      link.onclick = () => selectContribution(idOf(n));
      if (path.childElementCount) path.append(separator());
      path.append(link);
    }
    if (path.childElementCount) intro.append(path);
    const ref = idOf(head);
    const action = isArea(head) ? "Read area description" : PROBLEM_KINDS.has(head.kind) ? "Read statement" : "Read contribution";
    const read = el("button", null, action);
    read.append(icon("right"));
    read.onclick = () => selectContribution(ref);
    const summary = el("p");
    function fill() {
      summary.textContent = previewText(head, 320);
      markdownRenderer.typeset(summary);
    }
    fill();
    intro.append(el("h2", null, cleanTitle(head)), summary, read);
    band.append(intro);
    if (thread.length > 1) band.append(threadPlot(model, thread.slice(0, 6)));
    // Only the selected statement may need an extra read outside the feed window.
    if (!state.feedByRef.has(ref) && !state.details.has(ref)) {
      readContribution(ref).then(() => {
        if (summary.isConnected && state.details.has(ref)) fill();
      }).catch(() => {}); // The statement can still be opened to retry.
    }
    return band;
  }

  function threadRow(n) {
    const button = el("button", "step");
    button.dataset.kind = n.kind;
    button.onclick = () => selectContribution(idOf(n));
    const marker = el("span", "marker");
    marker.append(el("i"), exploreKind(n.kind));
    const words = el("span", "words");
    words.append(el("strong", null, n.title));
    const text = previewText(n, 125);
    if (text) {
      const preview = el("p", null, text);
      markdownRenderer.typeset(preview);
      words.append(preview);
    }
    button.append(marker, words, el("span", "block", "Block " + num(n.height)), icon("right"));
    return button;
  }

  function threadList(focus, title, rows) {
    const header = el("div", "rowhead");
    const heading = el("h2", null, title);
    heading.append(el("span", null, num(rows.length)));
    header.append(heading);
    const list = el("div", "progression");
    const more = el("button", "secondary load", "Show more");
    const sort = el("button");
    let offset = 0;
    function append() {
      const items = rows.slice(offset, offset + 40);
      for (const n of items) list.append(threadRow(n));
      offset += items.length;
      more.hidden = offset >= rows.length;
    }
    function order() {
      sort.replaceChildren(icon("down"), state.exploreNewest ? "Newest first" : "Oldest first");
      list.replaceChildren();
      offset = 0;
      append();
    }
    if (rows.length > 1) header.append(sort);
    if (state.exploreNewest) rows.reverse();
    sort.onclick = () => {
      state.exploreNewest = !state.exploreNewest;
      rows.reverse();
      order();
    };
    more.onclick = append;
    order();
    focus.append(header, list, more);
  }

  function renderExplore() {
    const model = state.viewModel;
    const panel = document.querySelector(".catalog");
    if (!model.contributions.length) {
      panel.replaceChildren(emptyState("No contributions yet."));
      return;
    }
    const area = model.contribution(state.exploreRef);
    const index = exploreIndex(model, area);
    const work = area ? model.work.filter((n) => index.inScope.has(idOf(n))) : model.work;
    const guide = exploreGuide(model, index, area, work);
    const focus = el("article", "focus");
    const threads = [...index.threads]
      .filter(([root, items]) => items.length > 1 || PROBLEM_KINDS.has(root.kind))
      .sort((a, b) => b[1].length - a[1].length);
    const selected = state.exploreThread ?? threads[0]?.[0].artifact_ref;
    const current = !state.exploreKind && threads.find(([root]) => idOf(root) === selected);
    if (threads.length && (threads.length > 1 || threads[0][1].length < work.length)) {
      const picker = exploreMenu("problem-picker", "Research thread", (value) => {
        state.exploreKind = "";
        state.exploreThread = value;
        renderExplore();
      });
      picker.add(option("", "All research (" + num(work.length) + ")"));
      for (const [root, items] of threads)
        picker.add(option(idOf(root), root.title + " (" + num(items.length) + ")"));
      picker.value = current ? idOf(current[0]) : "";
      focus.append(picker);
    }
    if (current) focus.append(threadStatement(model, ...current));
    const rows = current
      ? current[1].slice(1).sort(compareConsensusAscending)
      : work.filter((n) => !state.exploreKind || n.kind === state.exploreKind);
    if (rows.length) threadList(focus, current ? "Research thread" : "Research", rows);
    else if (!current) {
      const children = (index.branches.get(state.exploreRef ?? undefined) ?? []).filter(isArea);
      if (area) focus.append(threadStatement(model, area, []));
      if (children.length) threadList(focus, "Research areas", children);
      else focus.append(emptyState("No research linked to this area yet."));
    }
    panel.replaceChildren(guide, focus);
  }

  function renderPeerGraph() {
    const node = state.nodeSnapshot?.node;
    if (!node) return;
    const fingerprint = JSON.stringify([
      node.node_id,
      node.moniker,
      ...node.peers.map((p) => [p.node_id, p.moniker, p.direction]),
    ]);
    if (fingerprint === state.networkFingerprint) {
      renderNetworkDetails();
      return;
    }
    state.networkFingerprint = fingerprint;
    state.networkGraph?.destroy();
    const select = (id) => {
      state.selectedPeerRef = id;
      state.networkGraph.nodes().removeClass("selected");
      state.networkGraph.getElementById(id).addClass("selected");
      renderNetworkDetails();
    };
    $("peerList").replaceChildren(
      ...[{ node_id: "local", moniker: node.moniker }, ...node.peers].map((peer) => {
        const button = linkButton(peer.moniker, () => select(peer.node_id));
        button.prepend(icon(peer.node_id === "local" ? "box" : "network"));
        return button;
      }),
    );
    const graphElements = [
      {
        data: { id: "local", label: node.moniker, scope: "local" },
        classes: "network-local",
      },
      ...node.peers.map((peer) => ({
        data: { id: peer.node_id, label: peer.moniker, scope: "peer" },
        classes: "network-peer",
      })),
      ...node.peers.map((peer) => ({
        data: {
          id: `peer:${peer.node_id}`,
          label: humanize(peer.direction),
          source: peer.direction === "outbound" ? "local" : peer.node_id,
          target: peer.direction === "outbound" ? peer.node_id : "local",
        },
        classes: peer.direction,
      })),
    ];
    state.networkGraph = window.cytoscape({
      container: elements.peerGraph,
      elements: graphElements,
      minZoom: 0.35,
      maxZoom: 2.5,
      style: networkStyles(),
      layout: { name: "circle", radius: Math.max(92, node.peers.length * 36), padding: 52, avoidOverlap: true },
    });
    state.networkGraph.on("tap", "node", (event) => select(event.target.id()));
    select(state.selectedPeerRef);
  }

  function renderNetworkDetails() {
    const node = state.nodeSnapshot?.node;
    if (!node) return;
    if (state.selectedPeerRef === "local") {
      elements.networkDetail.replaceChildren(
        detailHeading(node.moniker, "Local CometBFT node", "Local observation"),
        detailGrid([
          ["Authenticated node ID", node.node_id, true],
          ["Chain", node.chain_id],
          ["CometBFT", node.version],
          ["Application height", node.application_height.toLocaleString()],
          ["Validator power", node.validator_power.toLocaleString()],
          ["Latest block", new Date(node.latest_block_time).toLocaleString()],
        ]),
      );
      return;
    }
    const peer = node.peers.find((value) => value.node_id === state.selectedPeerRef);
    if (!peer) {
      state.selectedPeerRef = "local";
      renderNetworkDetails();
      return;
    }
    elements.networkDetail.replaceChildren(
      detailHeading(peer.moniker, "Directly connected CometBFT peer", "Observed + peer-reported"),
      paragraph("The node ID and socket address are locally observed. The moniker is reported by the peer."),
      detailGrid([
        ["Authenticated node ID", peer.node_id, true],
        ["Observed address", peer.observed_address, true],
        ["Direction", humanize(peer.direction)],
        ["Connected", formatDuration(peer.connected_seconds)],
        ["Sent", formatBytes(peer.bytes_sent)],
        ["Received", formatBytes(peer.bytes_received)],
      ]),
    );
  }

  function relatedArtifacts(relations, currentRef, viewModel) {
    const section = document.createElement("section");
    section.className = "related-section";
    const heading = document.createElement("h3");
    heading.textContent = `Relations (${relations.length})`;
    const list = document.createElement("div");
    list.className = "relation-list";
    relations.forEach((relation) => {
      const outgoing = relation.from_contribution === currentRef;
      const otherRef = outgoing ? relation.to_contribution : relation.from_contribution;
      const other = viewModel.contribution(otherRef);
      const button = linkButton(
        `${outgoing ? "→" : "←"} ${humanize(relation.kind)} · ${other?.title ?? shortRef(otherRef)}`,
        () => selectContribution(otherRef),
      );
      list.append(button);
    });
    if (relations.length === 0) list.append(emptyState("No committed relations."));
    section.append(heading, list);
    return section;
  }

  function renderThread(rootRef, viewModel) {
    const section = document.createElement("section");
    section.className = "thread-section";
    const heading = document.createElement("h3");
    heading.textContent = "Discussion thread";
    const tree = document.createElement("div");
    tree.className = "thread-tree";
    const seen = new Set([rootRef]);
    appendThreadChildren(tree, rootRef, viewModel, seen);
    if (tree.childElementCount === 0) tree.append(emptyState("No responses have been committed."));
    section.append(heading, tree);
    return section;
  }

  function appendThreadChildren(container, parentRef, viewModel, seen, depth = 0) {
    if (depth >= 12 || seen.size > 80) return;
    viewModel.threadChildren(parentRef).forEach(({ contribution, relation }) => {
      if (seen.has(contribution.artifact_ref) || seen.size > 80) return;
      seen.add(contribution.artifact_ref);
      const branch = document.createElement("article");
      branch.className = "thread-branch";
      const relationLabel = document.createElement("span");
      relationLabel.className = `thread-relation relation-${relation.kind}`;
      relationLabel.textContent = humanize(relation.kind);
      const title = linkButton(contribution.title, () => selectContribution(contribution.artifact_ref));
      title.className = "thread-title";
      const children = document.createElement("div");
      children.className = "thread-children";
      appendThreadChildren(children, contribution.artifact_ref, viewModel, seen, depth + 1);
      branch.append(relationLabel, title);
      const detail = state.details.get(contribution.artifact_ref) ?? state.feedByRef.get(contribution.artifact_ref);
      if (detail) {
        const body = markdownRenderer.render(detail.body);
        body.classList.add("thread-body");
        branch.append(body);
      }
      if (children.childElementCount > 0) branch.append(children);
      container.append(branch);
    });
  }

  function detailHeading(title, subtitle, source) {
    const header = document.createElement("header");
    header.className = "detail-heading";
    const text = document.createElement("div");
    const heading = document.createElement("h2");
    heading.textContent = title;
    const description = document.createElement("p");
    description.textContent = subtitle;
    const provenance = document.createElement("span");
    provenance.className = "provenance";
    provenance.textContent = source;
    text.append(heading, description);
    header.append(text, provenance);
    return header;
  }

  function detailGrid(rows) {
    const list = document.createElement("dl");
    list.className = "detail-grid";
    rows.forEach(([label, value, mono = false]) => {
      const row = document.createElement("div");
      const term = document.createElement("dt");
      term.textContent = label;
      const description = document.createElement("dd");
      if (mono) description.className = "mono";
      description.textContent = String(value);
      row.append(term, description);
      list.append(row);
    });
    return list;
  }

  function graphStyles() {
    const dark = document.documentElement.dataset.theme === "dark";
    const palette = dark
      ? { surface: "#181b21", text: "#f2f4f7", muted: "#9fa8b7", border: "#3a414d" }
      : { surface: "#ffffff", text: "#17191d", muted: "#69707c", border: "#cfd5de" };
    return [
      {
        selector: "node",
        style: {
          label: "data(label)",
          color: palette.text,
          "background-color": palette.surface,
          "border-color": palette.border,
          "border-width": 1.5,
          shape: "round-rectangle",
          width: 112,
          height: 46,
          "font-size": 10,
          "font-weight": 600,
          "text-wrap": "ellipsis",
          "text-max-width": 96,
          "text-valign": "center",
          "text-halign": "center",
        },
      },
      {
        selector: ".synthetic-root",
        style: { "background-color": palette.text, color: palette.surface, width: 96 },
      },
      { selector: ".kind-area", style: { "border-color": "#7650bd", "border-width": 3 } },
      { selector: ".kind-problem", style: { "border-color": "#b36b14", "border-width": 3 } },
      { selector: ".kind-work", style: { "border-color": "#4169d8", "border-width": 3 } },
      { selector: ".kind-discourse", style: { "border-color": "#2c9464", "border-width": 3 } },
      {
        selector: ".layout-edge",
        style: {
          width: 1,
          "line-color": palette.border,
          "target-arrow-shape": "none",
          "curve-style": "straight",
          opacity: 0.62,
          events: "no",
        },
      },
      {
        selector: ".real-edge",
        style: {
          width: 1.6,
          "line-color": palette.muted,
          "target-arrow-color": palette.muted,
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.8,
          "curve-style": "bezier",
          opacity: 0.16,
        },
      },
      { selector: ".relation-contradicts", style: { "line-color": "#c44750", "target-arrow-color": "#c44750" } },
      {
        selector: ".relation-supports, .relation-verifies",
        style: { "line-color": "#2c9464", "target-arrow-color": "#2c9464" },
      },
      { selector: ".selected", style: { "border-color": "#3157d5", "border-width": 5 } },
      { selector: ".incident", style: { opacity: 1, "z-index": 10 } },
      { selector: ".faded", style: { opacity: 0.13 } },
    ];
  }

  function networkStyles() {
    return [
      {
        selector: "node",
        style: {
          label: "data(label)",
          width: 158,
          height: 54,
          shape: "round-rectangle",
          "background-color": "#152d4a",
          "border-color": "#4adbc7",
          "border-width": 1.2,
          color: "#eff6ff",
          "font-family": "system-ui",
          "font-size": 13,
          "font-weight": 550,
          "text-wrap": "ellipsis",
          "text-max-width": 142,
          "text-valign": "center",
          "text-halign": "center",
        },
      },
      { selector: ".network-local", style: { "background-color": "#233d6b", "border-color": "#90b6ff" } },
      {
        selector: "edge",
        style: {
          label: "data(label)",
          width: 1.6,
          color: "#c3d6f6",
          "font-size": 12,
          "line-color": "#80acff",
          "target-arrow-color": "#80acff",
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "text-background-color": "#0d192f",
          "text-background-opacity": 1,
          "text-background-padding": 5,
        },
      },
      {
        selector: ".inbound",
        style: { "line-style": "dashed", "line-color": "#4adbc7", "target-arrow-color": "#4adbc7" },
      },
      { selector: ".selected", style: { "border-width": 2.4, "border-color": "#f2f7ff" } },
    ];
  }

  function groupRelations(relations, field) {
    const grouped = new Map();
    relations.forEach((relation) => {
      const key = relation[field];
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(relation);
    });
    return grouped;
  }

  function compareConsensusAscending(left, right) {
    return (
      left.height - right.height ||
      left.transaction_index - right.transaction_index ||
      artifactIndex(left, 0) - artifactIndex(right, 0) ||
      left.artifact_ref.localeCompare(right.artifact_ref)
    );
  }

  function artifactIndex(artifact, fallback) {
    return Number.isInteger(artifact.artifact_index) ? artifact.artifact_index : fallback;
  }

  function uniqueBy(values, key) {
    const seen = new Set();
    return values.filter((value) => {
      const identity = key(value);
      if (seen.has(identity)) return false;
      seen.add(identity);
      return true;
    });
  }

  function kindClass(kind) {
    if (kind === "counterexample") return "kind-counter";
    if (kind === "proof_attempt" || kind === "formalization") return "kind-proof";
    if (kind === "mathematical_area") return "kind-area";
    if (PROBLEM_KINDS.has(kind)) return "kind-problem";
    if (WORK_KINDS.has(kind)) return "kind-work";
    return "kind-discourse";
  }

  function linkButton(label, onClick) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "link-button";
    button.textContent = label;
    button.addEventListener("click", onClick);
    return button;
  }

  function option(value, label) {
    const element = document.createElement("option");
    element.value = value;
    element.textContent = label;
    return element;
  }

  function separator() {
    const element = document.createElement("span");
    element.className = "breadcrumb-separator";
    element.setAttribute("aria-hidden", "true");
    element.textContent = "/";
    return element;
  }

  function emptyState(message) {
    const element = document.createElement("div");
    element.className = "empty-state";
    element.textContent = message;
    return element;
  }

  function paragraph(value) {
    const element = document.createElement("p");
    element.className = "detail-lead";
    element.textContent = value;
    return element;
  }

  function humanize(value) {
    return String(value)
      .replaceAll("_", " ")
      .replace(/^./, (c) => c.toUpperCase());
  }

  function shortRef(value) {
    return value.length > 22 ? `${value.slice(0, 11)}…${value.slice(-7)}` : value;
  }

  function formatBytes(value) {
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
    return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
  }

  function formatDuration(value) {
    const hours = Math.floor(value / 3600);
    const minutes = Math.floor((value % 3600) / 60);
    return hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m`;
  }

  function protectMath(markdown) {
    const expressions = [];
    const pattern = /(?<!\\)(\\\[[\s\S]*?\\\]|\\\([\s\S]*?\\\)|\$\$[\s\S]*?\$\$|\$(?!\$)(?:\\.|[^$\\\n])+\$)/g;
    return {
      markdown: markdown.replace(pattern, (expression) => {
        const placeholder = `\uE000MATH${expressions.length}\uE001`;
        expressions.push([placeholder, expression]);
        return placeholder;
      }),
      expressions,
    };
  }

  function restoreMath(container, expressions) {
    const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      node.data = node.data.replace(/\uE000MATH(\d+)\uE001/g, (match, index) => expressions[index]?.[1] ?? match);
    }
  }

  function tick() {
    renderLiveState();
    if (!document.hidden && state.live && Date.now() >= state.nextRefresh) refresh();
  }

  window.addEventListener("hashchange", showView);
  showView();
  refresh();
  window.setInterval(tick, 1000);
})();
