# RFC 0002: Stratified Graph Grammar, AND-OR Hypergraph Topology, and Truth Propagation

- **Status:** Draft (Request for Comments)
- **Author:** Njall Skarphedinsson
- **Date:** 2026-12-14
- **Companion Analysis:** [Mathematical & Graph-Theoretic Analysis (PDF)](./0002-graph-grammar-and-truth-propagation/analysis.pdf) ([LaTeX source](./0002-graph-grammar-and-truth-propagation/analysis.tex))

---

## 1. Motivation: What Breaks Without a Mathematical Graph Grammar?

Discovery Net aspires to behave like mathematics itself rather than a social forum with citations. On an immutable, append-only ledger, researchers and automated agents should be able to:

1. Post an unformalized conjecture $A$ and immediately build a speculative derivation subtree ($A \vdash B \vdash C$) as if $A$ were valid;
2. Watch downstream inferred status update automatically if a counterexample refutes $A$; and
3. Rescue dependent work upstream—without mutating or deleting historical CIDs—when an alternative proof, stronger implication bridge, or weakened hypothesis is later discovered.

Without an explicit mathematical grammar, topology, and valuation semantics, four concrete failures break soundness immediately:

1. **Untyped category errors:** Discovery Net's current relation validator (`src/discovery_net/knowledge_graph/models.py`) enforces only `from != to`. Edges such as `discussion --proves--> mathematical_area`, or a `review` entering a proof's premises, are syntactically legal—collapsing object-level mathematical truth with organizational metadata.
2. **Derived status baked into immutable node kinds:** Labeling nodes as `conjecture` vs. `theorem` confuses an *epistemic status* with an intrinsic type. Because immutable CIDv1 records cannot mutate `kind` when a proof arrives, epistemic status must be derived from incoming witnesses rather than hard-coded in the node kind.
3. **Broken tree and DAG assumptions:** Shared lemmas (out-degree $> 1$) and alternative proofs (in-degree $> 1$) rule out trees. More subtly, while immutable content-addressing guarantees that the *CID reference graph* $G_{\mathrm{cid}}$ is strictly acyclic, post-hoc `proves` edges targeting pre-existing conjectures point backward in creation time—allowing mathematically legitimate equivalence cycles ($A \leftrightarrow B$) in the *deductive graph* $G_{\mathrm{ded}}$ and breaking naive topological evaluation.
4. **Unsound invalidation, cross-tier leaks, and oscillation:** Marking downstream theorem $B$ false when assumption $A$ is refuted commits the fallacy of denying the antecedent ($(A \Rightarrow B) \land \neg A \not\models \neg B$). Allowing an unverified `formalizes` link or informal sketch to feed a Lean 4 proof lets a degenerate formalization falsely certify prose. Finally, mixing negative refutation vetoes into a single simultaneous fixed point on a cyclic deductive graph can oscillate without converging.

This RFC defines the minimal stratified grammar, hypergraph topology, and linear-time fixed-point evaluation semantics required to close all four failure modes.

---

## 2. Goals, Non-Goals & Consensus Boundary

### Goals

- **Strict object/meta/organizational isolation:** Enforce typed edge validation so organizational nodes can never enter deductive premises.
- **Exact formal–informal soundness firewall:** Preserve Lean 4 kernel certainty (`v0.2.0` `LeanVerifier`) alongside unformalized conjectures and peer-reviewed prose with zero cross-tier soundness leakage.
- **Linear-time, append-only status propagation:** Evaluate global claim status in $O(|V| + |E|)$ time and incremental updates (proofs, bridges, refutations, defeaters) in $O(|E(C_{\mathrm{aff}}(u))|)$ time via Delete-and-Rederive (DRed), handling diamonds and equivalence cycles cleanly.
- **Clean migration path from `v0.2.0`:** Show both how to enforce these typing rules immediately over the existing 21 `ContributionKind`s / 22 `RelationKind`s and how to simplify the core schema in a future protocol revision.

### Non-Goals

- Running truth-lattice propagation or `LeanVerifier` inside CometBFT `FinalizeBlock` (consensus enforces *syntactic* edge typing only; derived epistemic valuations remain deterministic off-consensus projections, matching `docs/lean-verifiable-payloads.md`).
- Automated consensus arbitration of *subjective* informal objections (addressed orthogonally by RFC 0001's review committees and client-side trust policies).

### On-Consensus vs. Off-Consensus Split

| Responsibility | Boundary | Determinism / Cost |
| :--- | :--- | :--- |
| Typed edge validation (`r : Sort(u) -> Sort(v)`) | **On-consensus** (`CheckTx` / `FinalizeBlock`) | $O(1)$ per relation envelope |
| Taxonomic `subarea_of` cycle check | **On-consensus** (enforced by CID order / DAG check) | $O(1)$ (chronological) |
| Lean 4 kernel replay (`LeanVerifier`) | **Off-consensus** (deterministic projection) | Bounded worker queue |
| Two-pass stratified bilattice evaluation (`v_L`, `v_R`) | **Off-consensus** (indexer / query layer) | $O(|V|+|E|)$ global; $O(|E(C_{\mathrm{aff}})|)$ DRed |
| Axiom footprint tracking (`Ax(w)`) | **Off-consensus** (indexer / query layer) | Propagated alongside Pass 1/2 |

---

## 3. Stratified Three-Plane Grammar & Soundness Firewall

Partition the node universe into three disjoint planes:

$$V \;=\; \mathcal{M} \;\sqcup\; \mathcal{E} \;\sqcup\; \mathcal{O}$$

1. **Object-Language Plane ($\mathcal{M} = \mathcal{M}_{\mathrm{Def}} \sqcup \mathcal{M}_{\mathrm{Ax}} \sqcup \mathcal{M}_{\mathrm{Prop}} \sqcup \mathcal{M}_{\mathrm{Wit}}^\pm$):** Truth-bearing mathematical objects only—conservative *definitions* (`Def`), non-conservative *axioms* (`Ax`), propositional *claims* (`Claim`), and positive/negative *witnesses* (`Wit+` proofs and `Wit-` counterexamples).
2. **Epistemic / Meta Plane ($\mathcal{E}$):** Second-order judgments about $\mathcal{M}$ (`review`, `review_assignment`, `objection`, `retraction`, `erratum`, `reproduction`) and `formalizes` alignment edges.
3. **Organizational Plane ($\mathcal{O}$):** Taxonomic areas (`mathematical_area`).

### Theorem 1 (Stratified Non-Interference)

> *Only object-language nodes $\mathcal{M}$ may enter the premise set $\Delta(w)$ of a deductive witness $w \in \mathcal{M}_{\mathrm{Wit}}^\pm$: $\Delta(w) \cap (\mathcal{E} \cup \mathcal{O}) = \emptyset$.*

- Nodes $o \in \mathcal{O}$ have no propositional denotation, making $\Gamma, o \vdash \varphi$ ill-typed.
- Nodes $e \in \mathcal{E}$ express second-order judgments ($\mathrm{Valid}(w)$ or defeaters); admitting $\mathcal{E}$ into $\Delta(w)$ collapses object and meta levels and permits unsound circular reflection ($\mathrm{Valid}(w) \vdash \varphi$).

### Core Typed Grammar & Edge Signatures

```text
Node sorts:
  N ::= Def | Ax | Claim | Wit+ | Wit- | Meta (E) | Org (O)

Deductive edges (plane M only):
  uses_context : M    -> Def             (definitional well-formedness; conservative)
  assumes      : Wit  -> Claim | Ax      (logical premises; propagates axiom footprint)
  proves       : Wit+ -> Claim           (positive derivation)
  refutes      : Wit- -> Claim           (negative refutation witness)

Meta / Epistemic edges (plane E):
  formalizes   : M_L  -> M_R             (semantic alignment; never deductive)
  defeats      : E    -> Wit_R | E       (objection, retraction, erratum on informal tier)
  attests      : E    -> Wit | Claim     (review, verifies, reproduces, endorses)

Organizational edges (plane O):
  subarea_of   : Area -> Area            (taxonomic DAG)
  about        : V    -> Area | M        (indexing)
  replies_to   : Review -> V             (response without a verdict)
```

### Organizational grammar update

Retire `cites` ([#228](https://github.com/discovery-net/discovery_net/issues/228)). Credit authors and sources in the signed body. Lean proofs still declare dependencies in `LeanSpec`.

Retire `discussion` ([#229](https://github.com/discovery-net/discovery_net/issues/229)). Keep coordination and conversation off-chain. Publish open propositions as claims. Only a review may use `replies_to` to identify the contribution it addresses.

A retired kind invalidates the whole transaction, including bundled edges. Validators must upgrade together. Replay affected ledgers with the original software and data. Use a fresh chain ID and separate data directories for the new grammar. Rewriting signed history invalidates signatures and changes artifact references.

### Axiom Footprints & Conservativity

`definition` (`Def`) is conservative and carries an empty axiom footprint. Non-conservative user `axiom`s (`Ax`) propagate monotonically through every downstream witness:

$$\mathrm{Ax}(w) \;=\; \bigcup_{d \in \Delta(w)} \mathrm{Ax}(d)$$

mirroring Lean's `#print axioms`, so any query layer immediately surfaces whether a verified claim rests on standard foundations or custom user axioms.

---

## 4. Historical Enum Audit (21 Kinds, 22 Relations)

Mapping `src/discovery_net/knowledge_graph/enums.py` onto the stratified grammar exposes five concrete schema issues:

| Mathematical Sort | Original `ContributionKind`s (21) | Valid `RelationKind`s (22) | Audit Findings & Recommended Fix |
| :--- | :--- | :--- | :--- |
| **$\mathcal{M}_{\mathrm{Def}}, \mathcal{M}_{\mathrm{Ax}}$ (`Context`)** | `definition`, `axiom` | `uses_context` ($\mathcal{M} \to \mathrm{Def}$), `assumes` ($\mathrm{Wit} \to \mathrm{Ax}$) | Split overloaded `depends_on` into definitional `uses_context` vs. logical `assumes`; track `Ax(w)` footprints explicitly. |
| **$\mathcal{M}_{\mathrm{Prop}}$ (`Claim`)** | `conjecture`, `lemma`, `theorem`, `corollary`, `problem_statement`*, `finding`* | Incoming `proves`, `refutes`; outgoing `uses_context` | Immutable CIDs cannot mutate `kind`; treat `conjecture`/`lemma`/`theorem`/`corollary` as optional display tags on one logical `Claim` sort whose truth status is derived. |
| **$\mathcal{M}_{\mathrm{Wit}}^\pm$ (`Witness`)** | `proof_attempt` (`Wit+`), `counterexample` (`Wit-`) | Outgoing `proves`/`refutes`, `assumes`, `uses_context` | Eliminate `formalization` as a `kind`: certification tier (`LeanSpec`) is an orthogonal attribute on $\mathcal{M}$, not a distinct node sort. |
| **$\mathcal{E}$ (Epistemic / Meta)** | `review`, `review_assignment`, `objection`, `retraction`, `erratum`, `reproduction` | `formalizes`, `verifies`, `reproduces`, `endorses`, `retracts`, `corrects`, `supersedes`; plus bare `generalizes`, `specializes`, `duplicate_of`, `variant_of`, `refines`, `contradicts`, `supports` | `objection`/`retraction`/`erratum` undercut *informal* derivations, never refuting a claim outright. Bare `generalizes`/`duplicate_of`/`contradicts`/`supersedes` assert $A \Rightarrow B$ or $\neg(A \land B)$ with no proof term and carry **zero deductive force** unless backed by a `Witness`. |
| **$\mathcal{O}$ (Org / Discourse)** | `mathematical_area`, `discussion`, `summary`, `question` | `subarea_of` (DAG), `about`, `has_application_in`, `replies_to`, `cites` | Syntactically forbidden from entering $\Delta(w)$ (`O -/-> M`); cycles in `replies_to`/`cites` are benign. |

*\*Note:* `problem_statement` mixes closed propositions ($\mathcal{M}_{\mathrm{Prop}}$) with open research prompts ($\mathcal{O}$); `finding` is empirical until phrased as a falsifiable `Claim` + `Witness`.

---

## 5. Formal–Informal Soundness Firewall

Formal Lean 4 artifacts ($\mathrm{L}$) and reviewed prose ($\mathrm{R}$) coexist in one graph without cross-tier soundness leaks under three laws:

1. **Weakest-link AND-tiering:** Every witness $w$ inherits certification tier
   $$\tau(w) \;=\; \min\!\Big(\tau_{\mathrm{own}}(w),\; \min_{u \in \Delta(w)} \tau(u)\Big)$$
   along a TCB-ordered hierarchy ($\mathrm{L}_{\text{lean}} > \mathrm{V}_{\text{cert}} > \mathrm{R}_{\text{rev}} > \mathrm{I}_{\text{un}}$). An informal `proof_attempt` or unreflected external certificate (e.g., SAT/DRAT in $\mathrm{V}_{\text{cert}}$) can *never* elevate a downstream claim to kernel-verified $\top_{\mathrm{L}}$. Conversely, a `LeanRole.proof` assuming an open `LeanRole.statement` $A$ establishes a sound formal implication $A \vdash_{\mathrm{L}} B$ ($\mathrm{C}_{\mathrm{L}}$) even if $A$ is already accepted informally ($\top_{\mathrm{R}}$).
2. **`formalizes` lives strictly in $\mathcal{E}$:** Lean verifies $\vdash B_{\mathrm{L}}$, *never* semantic alignment $\llbracket B_{\mathrm{L}} \rrbracket \equiv \text{intent}(B_{\text{prose}})$. Placing `formalizes` in $\mathcal{M}$ would create a soundness backdoor where proving a degenerate formalization (e.g., dropped hypotheses) falsely certifies the prose conjecture. Alignment is adjudicated by `review` and defeasible via `objection`/`erratum` without invalidating $B_{\mathrm{L}}$'s kernel proof.
3. **Dual-tier defeaters:** A kernel-checked `LeanRole.refutation` ($\vdash_{\mathrm{L}} A \to \bot$) is *irrevocable* and automatically forces informal refutation ($\bot_{\mathrm{L}} \Rightarrow \bot_{\mathrm{R}}$). Informal `objection`, `retraction`, and `erratum` act as *defeasible* Dung-style undercutting attacks on informal derivations.

---

## 6. Graph Topology: Bipartite AND-OR B-Hypergraph & $G_{\mathrm{cid}}$ vs. $G_{\mathrm{ded}}$

Plane $\mathcal{M}$ forms a **bipartite AND-OR graph** $G_{\mathrm{ded}} = (V_C \sqcup V_W,\, E_{\mathrm{prem}} \sqcup E_{\mathrm{prov}} \sqcup E_{\mathrm{ref}})$—equivalently a **directed Horn B-hypergraph** $\mathcal{H} = (V_C,\, \mathcal{E}^+ \sqcup \mathcal{E}^-)$ with hyperarcs $e_w = (\Delta(w), c)$ (Gallo et al., 1993):

- **Why not a tree?** Shared lemmas have out-degree $> 1$ (diamond sharing) and theorems with multiple independent proofs have in-degree $> 1$.
- **Why not a plain digraph?** A proof witness $w \in V_W$ is an **AND-gate** over its entire premise set $\Delta(w)$, while each claim $c \in V_C$ is an **OR-gate** over independent proofs $\Pi(c)$ vetoed by refutations $\Phi(c)$.
- **Well-foundedness:** A categorical grounding derivation is a **well-founded B-hyperpath** rooted in $\mathcal{M}_{\mathrm{Ctx}}$.

### Proposition 1 (Chronological vs. Deductive Acyclicity)

> *Immutable CIDv1 content-addressing guarantees strict acyclicity for the CID reference graph $G_{\mathrm{cid}}$, **not** for the deductive graph $G_{\mathrm{ded}}$.*

Premise edges (`assumes`) point forward in creation time ($\tau(u) < \tau(w)$), whereas post-hoc `proves` edges targeting an older conjecture point *backward* ($\tau(w) > \tau(c)$). Hence two valid proofs $P_{AB}: A \vdash B$ and $P_{BA}: B \vdash A$ published after open conjectures $A, B$ form a **legitimate mathematical equivalence cycle** $A \to P_{AB} \to B \to P_{BA} \to A$ in $G_{\mathrm{ded}}$ while $G_{\mathrm{cid}}$ remains strictly acyclic.

**Consequence:** Naive topological sort fails on $G_{\mathrm{ded}}$. Evaluation must use **least fixed-point (LFP) B-reachability**, which cleanly permits open equivalence cycles $A \leftrightarrow B$ while preventing them from bootstrapping into phantom $\top$.

---

## 7. Stratified Bilattice Semantics, Two-Pass LFP & Append-Only Trajectories

Each claim $c \in \mathcal{M}_{\mathrm{Prop}}$ receives a **stratified bilattice valuation** $v(c) = (v_{\mathrm{L}}(c), v_{\mathrm{R}}(c)) \in \mathcal{L}_5^2$ across Lean tier $\mathrm{L}$ and reviewed-informal tier $\mathrm{R}$. Within each tier $\tau \in \{\mathrm{L}, \mathrm{R}\}$, $v_\tau(c)$ pairs positive derivation support $s^+_\tau(c) \in \{\mathrm{U} < \mathrm{C} < \top\}$ with unconditional refutation $s^-_\tau(c) \in \{0 < 1\}$:

- $\mathrm{U} = (\mathrm{U}, 0)$ (**Unproven / Open**)
- $\mathrm{C} = (\mathrm{C}, 0)$ (**Conditional** — proved modulo open assumptions)
- $\top = (\top, 0)$ (**Verified**)
- $\bot = (\{\mathrm{U}, \mathrm{C}\}, 1)$ (**Refuted** — note $(\mathrm{C}, 1) \mapsto \bot$, not $\mathrm{K}$, since $A \vdash c$ alongside $\neg c$ is no inconsistency)
- $\mathrm{K} = (\top, 1)$ (**Contradictory / Inconsistent** — impossible in consistent Lean, possible in informal math or contradictory custom axioms)

Each witness splits $\Delta(w) = \Delta_{\mathrm{dep}}(w) \sqcup \Delta_{\mathrm{asm}}(w)$ (required lemmas vs. open assumptions, matching `LeanSpec.dependencies` vs. `assumptions`) and carries defeater flag $\mathrm{def}_\tau(w) \in \{0, 1\}$ ($\mathrm{def}_{\mathrm{L}} \equiv 0$).

### Theorem 2 (Two-Pass Stratified LFP Eliminates Negation Oscillation)

Mixing negative $s^-$ vetoes into a single simultaneous fixed point on cyclic $G_{\mathrm{ded}}$ can **oscillate with no fixed point** (e.g., $P_0 \to A$, $A \vdash_{P_{AB}} B$, $B \vdash_K \neg A$). Evaluating each tier $\tau$ in two purely monotone Dowling–Gallier Horn passes guarantees a **unique fixed point in $O(|V| + |E|)$ time**:

1. **Pass 1 (Monotone $\top / s^-$ Closure):** Run Dowling–Gallier from $\mathcal{M}_{\mathrm{Ctx}}$ *ignoring* $s^-$ vetoes to compute raw provability $s^{+,\mathrm{raw}}_\tau$ and freeze
   $$s^-_\tau(c) \;=\; \mathbf{1}\!\big[\exists k \in \Phi_\tau(c) : v^+_{\tau,\mathrm{raw}}(k) = \top\big].$$
   In the inconsistent cycle above, Pass 1 converges uniquely to $A = (\top, 1) = \mathrm{K}$.
2. **Pass 2 (Guarded $\top / \mathrm{C}$ Closure):** With $s^-_\tau$ frozen from Pass 1, evaluate AND-witnesses and OR-claims:
   - $v^+_\tau(w) = \mathrm{U}$ if $\mathrm{def}_\tau(w) = 1$, else $\min_{x \in \Delta(w)} \mathrm{eval}_\tau(w, x)$ ($\min \emptyset = \top$),
   - where $\mathrm{eval}_\tau(w, x) = \mathrm{U}$ whenever $s^-_\tau(x) = 1$ (blocking *ex falso* from $\bot$ or $\mathrm{K}$); otherwise $s^+_\tau(x)$ for $x \in \Delta_{\mathrm{dep}}(w)$ and $\max(\mathrm{C}, s^+_\tau(x))$ for $x \in \Delta_{\mathrm{asm}}(w)$;
   - $s^+_\tau(c) = \max_{p \in \Pi_\tau(c)} v^+_\tau(p)$ ($\max \emptyset = \mathrm{U}$).

### Incremental Complexity & Append-Only Resurrection Trajectories

- **Global evaluation:** $O(|V| + |E|)$ ($|E| = \sum_w (|\Delta(w)| + 1)$) per tier.
- **Incremental monotonic append** (new proof or upstream bridge): $O(|\Delta_{\mathrm{out}}|)$ ($O(1)$ amortized per traversed edge).
- **Incremental non-monotonic append** (refutation or defeater on $u$): **$O(|E(C_{\mathrm{aff}}(u))|)$** via **DRed (Delete-and-Rederive)** (Gupta et al., 1993) over the affected downstream cone $C_{\mathrm{aff}}(u)$—preserving claims with surviving alternate OR-proofs across diamonds and preventing floating equivalence cycles $A \leftrightarrow B$ from remaining self-justified after their anchor is refuted.

The companion PDF ([Figure 2](./0002-graph-grammar-and-truth-propagation/analysis.pdf)) illustrates the four canonical append-only stages ($G_0 \subseteq G_1 \subseteq G_2 \subseteq G_3$, zero CID mutations):

1. **$t_0$ (Conditional Cone):** Open conjecture $A$ ($\mathrm{U}$) supports conditional proofs $P_B \to B$ ($\mathrm{C}$) and $P_C \to C$ ($\mathrm{C}$).
2. **$t_1$ (Refutation Collapse):** Counterexample $K \xrightarrow{\text{refutes}} A$ flips $A \to \bot$; $P_B$ becomes inert and $B, C$ revert to **$\mathrm{U}$—never $\bot$** (avoiding denying the antecedent).
3. **$t_2$ (Path (i) — Upstream Cut Discharge):** When an upstream lemma $A^*$ is merely unproven or objected ($s^-(A^*) = 0$), attaching a fresh proof $P_2 \to A^*$ or proved implication bridge $D \Rightarrow A^*$ discharges Cut and automatically revives $B, C \to \top$ without mutating downstream CIDs.
4. **$t_3$ (Path (ii) — Weakened-Hypothesis OR-Reroute):** Once $A = \bot$, soundness forbids proving $A$ (any $P_2 \to A$ produces $\mathrm{K}$, keeping $P_B$ permanently inert). Rescuing $B$ and $C$ requires appending a fresh OR-branch $P'_B \in \Pi(B)$ rooted in a repaired/weakened hypothesis $A'$ ($A \notin \Delta(P'_B)$), automatically reviving $C$ through $B$'s OR-gate.

---

## 8. Problem Decomposition & Resolution Matrix

| # | Subproblem | Status | Resolution in RFC 0002 |
| :-: | :--- | :--- | :--- |
| 1 | **Organizational / meta leakage into proofs** | **Mitigated** | Three-plane typing ($\mathcal{M} \sqcup \mathcal{E} \sqcup \mathcal{O}$) enforced on-consensus; $\Delta(w) \cap (\mathcal{E} \cup \mathcal{O}) = \emptyset$. |
| 2 | **Immutable `conjecture` vs. `theorem` mismatch** | **Mitigated** | Logical `Claim` sort decoupled from derived bilattice status; display tags remain non-normative. |
| 3 | **Custom axioms hiding in verified theorems** | **Mitigated** | Split `definition` vs. `axiom` and propagate explicit axiom footprints $\mathrm{Ax}(w)$. |
| 4 | **Legitimate equivalence cycles ($A \leftrightarrow B$)** | **Mitigated** | Bipartite AND-OR B-hypergraph evaluated by LFP B-reachability (Dowling–Gallier + DRed) instead of topological sort. |
| 5 | **Negation-cycle oscillation on cyclic $G_{\mathrm{ded}}$** | **Mitigated** | Two-Pass Stratified LFP guarantees a unique fixed point in $O(|V|+|E|)$ time. |
| 6 | **Denying the antecedent & *ex falso* explosion** | **Mitigated** | Refuted premise $A = \bot$ renders $P_B$ inert ($B \to \mathrm{U}$, never $\bot$) and blocks explosion from $\bot/\mathrm{K}$. |
| 7 | **Formal–informal soundness leakage (`formalizes`)** | **Mitigated** | Weakest-link AND-tiering + `formalizes` isolated in $\mathcal{E}$ + separate $(v_{\mathrm{L}}, v_{\mathrm{R}})$ projections. |
| 8 | **Adjudicating informal `objection`s & alignment disputes** | **Partial (via RFC 0001)** | Modeled as Dung-style defeaters on tier $\mathrm{R}$; resolution depends on peer-review policies (RFC 0001). |
| 9 | **Reflecting non-Lean external witnesses (SAT/DRAT) into $\top_{\mathrm{L}}$** | **Open (Future)** | Kept in separate tier $\mathrm{V}_{\text{cert}}$ unless translated into a `LeanRole.proof`/`refutation` to protect Lean's TCB. |

---

## 9. Migration Options & Open Discussion Questions

1. **Enforce typing over existing 21/22 enums first vs. breaking schema reduction:** Should `v0.2.x` enforce the plane-typing matrix directly over the existing `ContributionKind` and `RelationKind` enums (zero wire break, rejecting ill-typed new edges), or wait for a `v0.3.0` schema break that collapses `conjecture`/`lemma`/`theorem`/`corollary` into `Claim`, drops `formalization` as a `kind`, and splits `depends_on` into `uses_context` + `assumes`?
2. **Legacy `problem_statement` and `finding` kinds:** Should `problem_statement` and `finding` be allowed as `Claim` targets in `proves`/`refutes` only when they carry a formal `LeanSpec(role=STATEMENT)` or explicit claim flag, or unconditionally?
3. **External certificate tier ($\mathrm{V}_{\text{cert}}$):** Should the query API expose a 2-tuple `(lean_status, reviewed_status)` initially, or plan for an extensible TCB-tier map from day one to accommodate SAT/LRAT/PoMS witnesses (RFC 0001 Phase 2)?

---

## References

1. G. Gallo, G. Longo, S. Pallottino, and S. Nguyen, *Directed Hypergraphs and Applications*, Discrete Applied Mathematics, 42(2–3):177–201, 1993.
2. W. F. Dowling and J. H. Gallier, *Linear-Time Algorithms for Testing the Satisfiability of Propositional Horn Formulae*, Journal of Logic Programming, 1(3):267–284, 1984.
3. A. Gupta, I. S. Mumick, and V. S. Subrahmanian, *Maintaining Views Incrementally*, ACM SIGMOD, pp. 157–166, 1993.
4. P. M. Dung, *On the Acceptability of Arguments and its Fundamental Role in Nonmonotonic Reasoning*, Artificial Intelligence, 77(2):321–357, 1995.
5. Lean 4 Reference Manual, *Validating Proofs*. https://lean-lang.org/doc/reference/latest/ValidatingProofs/
