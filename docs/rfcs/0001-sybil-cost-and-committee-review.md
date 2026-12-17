# RFC 0001: Sybil-Resistant Admission and Suffix-Bucketed Committee Review

- **Status:** Draft (Request for Comments)
- **Author:** Njall Skarphedinsson
- **Date:** 2026-12-13
- **Companion Analysis:** [Mathematical & Cryptographic Analysis (PDF)](./0001-sybil-cost-and-committee-review/analysis.pdf) ([LaTeX source](./0001-sybil-cost-and-committee-review/analysis.tex))

## 1. Motivation & Scaling Thesis

Open knowledge networks suffer from a persistent scaling paradox: as participation grows, noise multiplies and moderation breaks down. Adding human moderators or trusted operator registries does not scale, introduces adoption friction across independent chains, and invites sudden capture ("play honest, then defect"). Discovery Net `v0.2.0` already provides Ed25519 cryptographic provenance and off-consensus Lean 4 soundness checks (`docs/lean-verifiable-payloads.md`), but proof kernels alone cannot police informal claims, formalization faithfulness, deduplication, or repository poisoning.

The obvious decentralized alternatives fail immediately:

1. **Unassigned review ("any $n$ reviewers")** collapses under free Sybil self-approval (Ed25519 keygen takes $\sim 20\,\mu\text{s}$).
2. **Direct random assignment ("pick $n$ specific keys")** stalls whenever an assigned reviewer is offline, dead, or maliciously withholding.
3. **Naive suffix-bucketed review (first-to-respond)** looks like an escape from stalled reviewers, yet formal analysis overturns it: under realistic liveness, always-online adversaries win first-mover races above $f = 10.4\%$ (where larger $n$ drives failure to $1$), and growing suffix length $k(V)$ alone does not reduce proportional-adversary risk.

**Scaling thesis:** This RFC specifies a genesis-parameterized, operator-free review mechanism where **scale becomes an ally**. Growing the network across orders of magnitude ($V = 10^1 \to 10^2 \to 10^4 \to 10^5$) drives capture probability toward zero ($P_{\mathrm{atk}} = O((B/V)^\tau) \to 0$) while renewal verification stays below $\sim 1.65\%$ of a single CPU core at $10^5$ reviewers. Each failure mode shapes one layer: priority-ordered fallback rescues bucketing; $n \in \{5, 7\}$ supermajorities cross the threshold knee; renewable Equihash passes cap absolute Sybils $B$ and prevent sleeper hoarding; commit-reveal and objective-only revocation block herding and griefing; and Phase 2 charts a path toward **Proof of Mathematical Search (PoMS)**.

---

## 2. Goals, Non-Goals & Strict Consensus Boundary

### Goals

- **Zero-overhead opt-out:** Setting `review_config.committee_size = 0` at genesis disables all review state, hooks, and transaction types, preserving full compatibility with existing chains.
- **No trusted operators or monetary tokens:** Security scales automatically with honest participation without privileged committees, staking tokens, or central registries.
- **Deterministic CometBFT ABCI execution:** Every on-consensus state transition executes in bounded time with identical `app_hash` across validators.
- **Resistance to key grinding, vote herding, sleeper hoarding, and credit-drain DoS:** Every mechanism closes its known game-theoretic and cryptographic failure modes.

### Non-Goals (Deferred to Phase 2 / Research)

- Replacing memory-hard PoW with **Proof of Mathematical Search (PoMS)** before difficulty variance, unsolvable instances, and shortcut resistance are empirically calibrated.
- Running `LeanVerifier` inside CometBFT `FinalizeBlock` (remains strictly off-consensus in v1; validator-attested bridging via ABCI++ `ExtendVote` is Phase 2).
- Automatic on-chain slashing for **subjective** informal-math disagreements.
- Verifiable LLM inference (`zkLLM`), which introduces heavy prover overhead and model standardization lock-in while proving computation rather than mathematical utility.

### On-Consensus vs. Off-Consensus Architecture

Mirroring `v0.2.0`'s off-consensus `LeanVerifier` boundary, responsibilities split cleanly across six layers:

| Layer | Mechanism | Boundary (v1) | Security Purpose |
| :--- | :--- | :--- | :--- |
| **1. Identity** | Existing Ed25519 `signer_public_key` | On-consensus | Cryptographic attribution |
| **2. Scarcity** | Staggered Equihash-(144,5) + vesting $W$ (PoMS later) | On-consensus | Sybil resistance ($C_{\mathrm{id}} > 0$) |
| **3. Competence** | Assigned Lean 4 / mathematical qualification tasks | Off-consensus (ABCI++ in v2) | Reviewer quality |
| **4. Selection** | Epoch-snapshotted $V_e$, per-artifact priority buckets ($n{=}7, \tau{=}5$), commit-reveal | On-consensus | Collusion resistance & liveness |
| **5. Expiry** | 1 key = 1 undrainable expiring pass ($T_{\exp}$, $w{=}0$, lazy expiry) | On-consensus | Caps sleeper-cell hoarding |
| **6. Provenance** | Immutable ledger + objective fault revocation | On-chain (obj.) / Off-chain (subj.) | Priority & $10^2\text{--}10^4\times$ deterrence |

---

## 3. Summary of Mathematical & Security Guarantees

Full derivations and plots appear in the companion [analysis PDF](./0001-sybil-cost-and-committee-review/analysis.pdf). The design is governed by six core findings:

1. **First-Mover Race Collapse vs. Priority-Ordered Fallback (Theorems 1–2):**
   - If the *first* valid vote from suffix bucket $j$ wins the bucket, an online adversary captures bucket $j$ with probability $q_{\mathrm{race}} \approx 1 - e^{-f\lambda}$. Keeping honest stalls below $5\%$ at $50\%$ honest liveness ($\lambda \ge 6.7$) collapses majority fault tolerance to **$f < 10.37\%$**—above which larger $n$ *worsens* attack probability toward $1$.
   - Ranking bucket members deterministically and unlocking slot $r \ge 0$ cumulatively after window $r\Delta$ decouples safety from $\lambda$: conditioned on bucket non-emptiness, $q_{\mathrm{prio}}(f, a) = \frac{f}{f + a(1-f)}$, raising fault tolerance **$3.2\times$** to **$f < 33.3\%$** (majority) and **$50.0\%$** ($2/3$-supermajority at $a = 0.5$) while allowing $\lambda \approx 8\text{--}10$ ($p_{\mathrm{stall}} < 1\%$).

2. **Committee Threshold Knee (Section 4):**
   - $n = 1$ gives zero amplification ($P_{\mathrm{atk}} = q$); $n = 3, \tau = 2$ still exceeds $10\%$ failure at $f = 15\%, a = 70\%$.
   - The practical security knee begins at **$n = 5, \tau = 4$** ($P_{\mathrm{atk}} \le 0.69\%$, tolerates 1 stalled/hostile bucket, $26.5\%$ honest censorship risk) and **$n = 7, \tau = 5$** ($P_{\mathrm{atk}} \le 0.48\%$, tolerates 2 stalled/hostile buckets, $14.9\%$ honest censorship risk). We recommend **`n = 7, tau = 5`** as the default active profile.

3. **Scale Invariance of $k_e$ vs. True Security in Scale (Proposition 1):**
   - Scaling suffix length $k_e = \lfloor\log_2(V/\lambda_0)\rfloor$ keeps $P_{\mathrm{atk}}$ flat against a *proportional* adversary ($f$ constant). True scaling security arises from **fixed-budget dilution**: if renewable PoW caps an attacker at $B$ Sybils, $P_{\mathrm{atk}} = O((B/(aV))^\tau)$ plunges rapidly with honest growth $V$ (e.g., for $B=20, n=7, \tau=5$: $65.7\%$ at $V=32 \to 2.55 \times 10^{-4}$ at $V=256 \to 3.96 \times 10^{-12}$ at $V=10^4$).

4. **Revocation Amplification & Stealth Cartels (Theorem 3):**
   - Under active voting ($f=10\%, a=70\%, p_{\mathrm{rev}}=0.5, p_{\mathrm{aud}}=0.25$), supermajority committees amplify expected poisoning cost to **$217\times C_{\mathrm{id}}$** ($n=5, \tau=4$) and **$602\times C_{\mathrm{id}}$** ($n=7, \tau=5$).
   - Against an *adaptive stealth cartel* that waits to confirm $J \ge \tau$ controlled slots before voting `APPROVE`, the primary deterrent is **recurring epoch upkeep** ($fV \cdot C_{\mathrm{id}}$ per renewal period) combined with **commit-reveal voting** and post-hoc objective slashing ($\ge \tau p_{\mathrm{aud}} C_{\mathrm{id}}$). Both collapse to $\$0$ if $C_{\mathrm{id}} \approx 0$.

5. **Expiring Passes Cap Sleeper Cells Without Credit-Drain DoS (Proposition 2 & Remark 1):**
   - Permanent reviewer status allows a slow attacker to hoard $B(t) = t \cdot R_{\mathrm{atk}} / C_{\mathrm{id}}$ sleeper keys over months. Expiring non-transferable passes with TTL $T_{\exp}$ enforce the leaky-bucket bound $K_{\max} \le (R_{\mathrm{atk}}/c_{\mathrm{cred}}) \cdot T_{\exp}$.
   - **Why v1 does *not* deduct credits per completed review (`w = 0`, undrainable epoch-pass):** If completing or timing out on a review deducts credits while artifact submission is free, an attacker can spam garbage artifacts to drain honest reviewers' credits to zero, driving $f_{\mathrm{eff}} \to 100\%$. Furthermore, active withholding deductions ($w \ge 1$) require unbounded per-block timeout sweeps in `FinalizeBlock` and disproportionately drain offline honest nodes ($a < 1$) relative to always-online bots ($a_B = 1$). Pure TTL passes preserve Proposition 2's bound with $O(1)$ lazy expiry.

6. **Monitoring & Verification Cost Scaling (Section 6.2):**
   - At $V = 100{,}000$ active reviewers renewing every $7$ days, steady-state renewal throughput is only $100{,}000 / 604{,}800 \approx \mathbf{0.165\text{ certs/s}}$ ($\approx \mathbf{1.65\%}$ **of one CPU core** even at a conservative $100\,\text{ms}$ budget; sub-millisecond in native Equihash). Active reviewer state occupies $\sim 15\,\text{MB}$ once raw $\sim 1.3\,\text{KB}$ solutions are pruned after verification.

---

## 4. Genesis Configuration (`review_config`)

Chains opt in via `genesis_state.review_config` validated during `InitChain`:

```json
{
  "review_config": {
    "committee_size": 7,
    "quorum_threshold": 5,
    "target_bucket_load": 8,
    "min_suffix_bits": 4,
    "epoch_blocks": 10080,
    "vesting_blocks": 720,
    "slot_window_seconds": 3600,
    "commit_window_seconds": 86400,
    "reveal_window_seconds": 21600,
    "pass_ttl_seconds": 604800,
    "pow_algorithm": "equihash_144_5",
    "initial_difficulty_bits": 12,
    "target_renewals_per_epoch": 1000,
    "max_renewals_per_block": 8,
    "randomness_mode": "threshold_bls_vrf"
  }
}
```

### Genesis Invariants

- If `committee_size == 0`: review is disabled (`quorum_threshold` must be `0`, all `REVIEW_*` transactions are rejected as unsupported, and no review state is allocated).
- If `committee_size > 0`:
  - `1 <= quorum_threshold <= committee_size <= 32`
  - `2 ** min_suffix_bits >= max(committee_size, 16)` (prevents birthday collisions and small-$k$ degeneracy)
  - `target_bucket_load >= 4`
  - `epoch_blocks >= vesting_blocks >= 1`
  - `commit_window_seconds >= 3 * slot_window_seconds > 0` and `reveal_window_seconds > 0`
  - **CometBFT node requirement:** Validators on review-enabled chains MUST configure `create_empty_blocks_interval` (e.g., `30s`–`60s`) so post-commit randomness $\rho_{t+1}$ finalizes reliably during quiet periods.

### Recommended Profiles

| Profile | `committee_size` ($n$) | `quorum_threshold` ($\tau$) | `target_bucket_load` ($\lambda_0$) | Use Case |
| :--- | :---: | :---: | :---: | :--- |
| `disabled` | `0` | `0` | — | Existing `v0.2.0` chains / pure-Lean testnets |
| `lightweight` | `5` | `4` | `8` | Smaller communities tolerating 1 stalled bucket |
| `standard` (default) | `7` | `5` | `8` | Open public networks (tolerates 2 stalled/hostile buckets; lower honest censorship risk) |

---

## 5. Wire Format & `SignedEnvelope` Extensions

This RFC adds three `PayloadType` variants to `discovery_net.wire.envelope.PayloadType`, carried inside existing Ed25519-signed `SignedEnvelope` / `SignedTransaction` messages:

### 5.1 `REVIEWER_RENEW`

Admits a new reviewer identity or renews an expiring pass for `signer_public_key`:

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewerRenewPayload:
    epoch: int  # target renewal epoch matching staggered slot
    beacon_hash: str  # hex SHA-256 of epoch randomness rho_e
    nonce: str  # hex 32-byte miner nonce
    solution: str  # hex canonical Equihash-(144,5) solution bytes
```

- **Binding:** The Equihash input seed MUST be `SHA-256(chain_id || epoch || beacon_hash || signer_public_key || nonce)`, making proofs strictly non-transferable and non-precomputable before $\rho_e$.
- **Difficulty target:** Solution bytes MUST satisfy both the Equihash-(144,5) generalized birthday tree invariant AND `SHA-256(solution) < 2^256 / D_e`, allowing tunable difficulty (e.g., $\sim 30$ GPU-minutes/week $\approx \$0.50$/identity/week at $\$1$/GPU-hr) and sub-microsecond mempool pre-filtering.
- **Pruning:** Consensus verifies `solution` during `FinalizeBlock` and persists only `(signer_public_key, active_from_height, expires_at_time, stagger_slot)` in active state ($\sim 150$ bytes/key $\approx 15\,\text{MB}$ at $V = 100{,}000$), pruning raw solution bytes from active state.

### 5.2 `REVIEW_COMMIT`

Submits a blinded verdict for a specific artifact bucket (preventing public vote herding and lazy copying):

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewCommitPayload:
    artifact_cid: ArtifactRef  # CIDv1 of target Contribution
    bucket_index: int  # 0 <= bucket_index < committee_size
    commit_hash: str  # hex SHA-256(domain || chain_id || artifact_cid || bucket_index || signer_pk || verdict || rationale_cid || nonce)
```

### 5.3 `REVIEW_REVEAL`

Opens a prior `REVIEW_COMMIT` once the artifact's commit window closes (or all $n$ buckets commit):

```python
class ReviewVerdict(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    ABSTAIN = "abstain"


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewRevealPayload:
    artifact_cid: ArtifactRef
    bucket_index: int
    verdict: ReviewVerdict
    rationale_cid: ArtifactRef | None  # optional Contribution CID explaining review
    nonce: str  # hex 32-byte blinding salt matching commit_hash
```

- **Canonical JSON & Limits:** Sorted keys, compact UTF-8 JSON, reject null/unknown fields. `REVIEWER_RENEW <= 4 KiB`; `REVIEW_COMMIT <= 1 KiB`; `REVIEW_REVEAL <= 1 KiB`.

---

## 6. Deterministic CometBFT ABCI State Machine

### 6.1 Epoch Snapshots & Staggered Renewals

1. **Staggered renewal windows:** To prevent synchronized epoch-boundary thundering herds (which would otherwise cluster 100k renewals into a multi-hour CPU burst), each key's renewal window is offset deterministically by `offset = int.from_bytes(SHA-256(pk)[:4], "big") % epoch_blocks`. A `REVIEWER_RENEW` is valid only within its key's scheduled renewal window (or on initial registration, subject to `vesting_blocks` $W$).
2. **Epoch vesting ($W$ blocks):** Newly admitted keys enter a public pending set and become eligible at height `h_admit + W`, blocking flash-Sybil cloud GPU rentals and giving monitors advance visibility.
3. **Adaptive difficulty ($D_e$):** At each epoch boundary $h = e \cdot E$, $D_{e+1}$ retargets smoothly (clamped to $[0.5\times, 2\times]$ per epoch) based on observed renewals vs. `target_renewals_per_epoch`, making Sybil surges self-throttling and trivially monitorable via $D_e$.
4. **Epoch-snapshotted active set ($V_e, k_e$):** At $h = e \cdot E$, ABCI snapshots the active set $V_e = \{\mathrm{pk} : h_{\mathrm{active}} \le h \land t_{\mathrm{expires}} > \text{header.time}\}$ and fixes
   $$k_e = \max\!\big(k_{\min},\; \lfloor \log_2(|V_e| / \lambda_0) \rfloor\big).$$
   Freezing $(V_e, k_e)$ per artifact prevents mid-review suffix shifts and re-indexing races.

### 6.2 Post-Commit Beacon & Per-Artifact Suffix Bucketing

When a `CONTRIBUTION` artifact $x$ with CID $h_x$ commits at block height $t$:

1. **Randomness beacon $\rho_{t+1}$:** At height $t+1$, the protocol freezes `(epoch=e, k=k_e, rho=rho_{t+1}, t_seed=header.time)`.
   - *Production requirement:* $\rho_{t+1}$ MUST come from an **unbiasable** source (validator threshold-BLS VRF via ABCI++ vote extensions matching CometBFT's $<1/3$ BFT assumption, external `drand`, or lookahead commit-reveal + VDF).
   - *Devnet fallback:* `block_hash(t+1)` MAY be enabled only under `randomness_mode = "devnet_block_hash"` because CometBFT proposers can bias block hashes via transaction ordering, timestamps, and `LastCommit` precommit subsets.
2. **Distinct target suffixes:** Derive $n$ **distinct** $k_e$-bit suffixes $s_0, \dots, s_{n-1} \in \{0, \dots, 2^{k_e}-1\}$ via deterministic counter rejection sampling:
   ```text
   s_j = SHA-256("dnet:bucket:v1" || rho_{t+1} || h_x || u32(j) || u32(ctr)) mod 2^{k_e}
   ```
   incrementing `ctr` from `0` until $s_j \notin \{s_0, \dots, s_{j-1}\}$. Because $2^{k_{\min}} \ge \max(n, 16)$, termination is guaranteed and birthday collisions are eliminated.
3. **Per-artifact bucket membership (Anti-Water-Filling):** An identity $\mathrm{pk} \in V_e$ belongs to bucket $j$ iff:
   ```text
   SHA-256("dnet:member:v1" || rho_{t+1} || h_x || pk) mod 2^{k_e} == s_j
   ```
   *Rationale:* Static bucketing `H(pk) mod 2^k` lets attackers read public honest bucket occupancies and grind free Ed25519 keys before Equihash to water-fill the sparsest buckets, lifting $P_{\mathrm{atk}}(7,5)$ by $2.3\text{--}4.3\times$. Keying membership on $(\rho_{t+1}, h_x, \mathrm{pk})$ eliminates key-suffix grinding completely.

### 6.3 Cumulative BFT-Time Priority Fallback & Commit-Reveal

1. **Priority ranking:** Within bucket $j$, eligible keys are ordered ascending by `rank_key(pk) = SHA-256("dnet:rank:v1" || rho_{t+1} || h_x || u32(j) || pk)` with slot index $r \in \{0, 1, 2, \dots\}$.
2. **Cumulative slot opening:** Measuring windows via deterministic CometBFT BFT time (`header.time`), a `REVIEW_COMMIT` from slot $r$ is valid iff:
   - bucket $j$ has no committed vote yet,
   - `t_seed + r * slot_window_seconds <= header.time < t_seed + commit_window_seconds`, and
   - `pk` has not expired (`header.time < expires_at_time`; lazy check, zero per-block sweeps).
3. **Reveal & tally:** Once all $n$ buckets hold commits OR `header.time >= t_seed + commit_window_seconds`, the reveal phase opens for `reveal_window_seconds`. Matching `REVIEW_REVEAL` messages unseal verdicts. Artifact $x$ reaches review status `APPROVED` iff at least $\tau$ distinct buckets reveal `APPROVE`, `REJECTED` iff at least $n - \tau + 1$ reveal `REJECT`, and `UNRESOLVED` otherwise.
4. **Equivocation slashing (v1 objective fault):** Submitting two distinct `REVIEW_COMMIT` hashes for the same `(artifact_cid, bucket_index)` immediately revokes `signer_public_key` on-chain for the remainder of its pass TTL.

---

## 7. `CheckTx` & Mempool DoS Defenses

To prevent invalid Equihash floods from starving normal `CONTRIBUTION` and `REVIEW_*` transactions:

1. **Strict fast-fail validation order in `CheckTx`:**
   1. Canonical JSON & byte-size check (`<= 4 KiB`)
   2. Epoch, stagger-window, and replay-cache check (`O(1)` lookup)
   3. Ed25519 signature verification ($\sim 50\,\mu\text{s}$)
   4. **Leading-zero hash pre-filter:** `SHA-256(solution) < 2^256 / D_e` ($< 1\,\mu\text{s}$, rejecting random garbage before touching Equihash)
   5. Equihash-(144,5) tree verification ($< 1\,\text{ms}$ native)
2. **Why Equihash-(144,5), not Argon2id or Equihash-(200,9):** Argon2id is *symmetric* (a 30-minute puzzle takes 30 minutes to verify, making it unusable in consensus). Equihash-(200,9) has commercial ASICs. High-memory asymmetric parameters such as Equihash-(144,5) (or Cuckaroo) preserve sub-millisecond verification with strong memory-hardness.
3. **`PrepareProposal` caps & priority:** Enforce `max_renewals_per_block` (default `8`, well above $0.165$ certs/s steady state) and prioritize `REVIEW_COMMIT`, `REVIEW_REVEAL`, and `CONTRIBUTION` above `REVIEWER_RENEW` under congestion.

---

## 8. Off-Consensus Integrations (Competence & Subjective Disputes)

### 8.1 Off-Consensus Lean 4 Competence (Layer 3)

Lean 4's kernel proves *mathematical correctness*, **not** computational effort (a single Mathlib lemma or tactic can discharge a target in milliseconds), and `LeanVerifier` executes off-consensus in `v0.2.0`. Therefore:

- Scarcity (Layer 2 Equihash) and competence (Layer 3 Lean 4) are **strictly decoupled**: Lean proofs NEVER mint PoW scarcity passes, closing backlog-poisoning and self-solved Sybil farming attacks.
- Query/UI layers and client trust policies may layer an orthogonal **competence badge** requiring a reviewer to prove $5$ of $30$ deterministically assigned, pre-aged open `STATEMENT` artifacts within $7$ days (verified deterministically off-chain via `LeanVerifier`).
- Bridging competence and objective Lean-failure slashing onto consensus is deferred to Phase 2 via CometBFT ABCI++ `ExtendVote` / `VerifyVoteExtension` validator attestations.

### 8.2 Subjective Disputes & Revocation Oracle Boundary (Layer 6)

Because an operator-free chain has no objective oracle for informal math disputes, **automatic on-chain revocation is forbidden for subjective minority votes** (`p_rev = 0` on-chain). Instead:

- All revealed verdicts and `rationale_cid` links are permanently signed and publicly auditable on-chain.
- Clients compute local dissent metrics and filter reviewers who repeatedly approve refuted or flagged artifacts.
- Disputed informal artifacts may be challenged via a PoW-bonded appellate review drawing a fresh committee from new randomness.

---

## 9. Problem Decomposition & Security Resolution Matrix

To distinguish clearly between what this RFC practically solves in `v1`, what is only partially bounded, and what remains open, the table below decomposes the Sybil and peer-review problem into 12 subproblems across four domains.

| # | Subproblem | Domain | Status | How RFC 0001 Handles It (or Why Open) |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Free identity creation (mass Sybil minting)** | Sybil | **Mitigated (v1)** | Staggered Equihash-(144,5) sets recurring $C_{\mathrm{id}} > 0$ ($\sim\$0.50$/id/wk); fixed attacker budget $B$ dilutes as $O((B/V)^\tau) \to 0$ as $V$ grows. |
| 2 | **Flash-Sybil cloud GPU bursts** | Sybil | **Mitigated (v1)** | Vesting window ($W$ blocks), adaptive difficulty $D_e$, and per-block `PrepareProposal` renewal cap prevent sudden rented-GPU takeover. |
| 3 | **Long-horizon sleeper-cell hoarding** | Sybil | **Mitigated (v1)** | Non-transferable expiring passes ($T_{\exp}$) enforce the leaky-bucket stock bound $K_{\max} \le (R_{\mathrm{atk}}/c_{\mathrm{cred}})T_{\exp}$. |
| 4 | **Wealthy compute capture at small $V$ ($V \lesssim 30$)** | Sybil | **Partially Mitigated** | Statistical sortition cannot out-price a wealthy renter at $V = 10$; early chains rely on full public auditability + off-chain Lean competence until $V \gtrsim 50\text{--}100$. |
| 5 | **Useful-work Sybil proof (PoMS calibration & unsolvability)** | Sybil / PoUW | **Open (Research)** | High instance variance, unsolvable combinatorial targets, free-key cherry-picking, and shortcut risks remain unsolved; Equihash remains the `v1` scarcity floor. |
| 6 | **Dead/offline reviewer bottlenecks & race collapse** | Selection | **Mitigated (v1)** | Per-artifact buckets ($\lambda \approx 8$) + cumulative BFT-time priority fallback decouple safety ($f_{\max} = 33.3\%/50\%$) from liveness ($p_{\mathrm{stall}} < 1\%$). |
| 7 | **Static key-suffix water-filling & submission grinding** | Selection | **Mitigated (v1)** | Unbiasable post-commit beacon $\rho_{t+1}$, per-artifact membership `H(rho_{t+1} \|\| h_x \|\| pk) mod 2^{k_e}`, and counter rejection sampling ($2^{k_{\min}} \ge \max(n, 16)$). |
| 8 | **Targeted network DoS on slot-0 reviewer** | Selection | **Partially Mitigated** | Supermajority slack ($n = 7, \tau = 5$) tolerates 2 stalled buckets, but slot-0 identity is public during $\Delta$; full hiding via private VRF sortition is deferred to Phase 2. |
| 9 | **Public vote herding & adaptive stealth cartels** | Voting | **Partially Mitigated** | Mandatory `REVIEW_COMMIT` $\to$ `REVIEW_REVEAL` blocks herding; adaptive cartels still avoid failed-attempt slashing and are deterred primarily by recurring epoch upkeep $fV \cdot C_{\mathrm{id}}$. |
| 10 | **Credit-drain spam DoS & withholding griefing** | Economics | **Mitigated (v1)** | Undrainable expiring passes (`1 key = 1 pass`, $w = 0$) prevent free spam from draining honest reviewers and eliminate unbounded ABCI per-block timeout sweeps. |
| 11 | **Lazy rubber-stamping & reviewer motivation (no token)** | Incentives | **Open (v1)** | Without monetary rewards or subjective slashing, honest participation relies on scientific norms, off-chain Lean competence badges, and permanently signed attribution. |
| 12 | **Subjective informal-math revocation oracle** | Governance | **Open (Unresolved)** | No operator-free objective oracle exists for informal disputes; on-chain revocation is restricted to objective faults (equivocation in v1; Lean failure via ABCI++ in Phase 2), leaving subjective disputes to public dissent logs and PoW-bonded appellate reviews. |

> **Summary:** **6** subproblems are practically mitigated in `v1` (`1, 2, 3, 6, 7, 10`), **3** are partially bounded (`4, 8, 9`), and **3** remain explicitly open research or governance problems (`5, 11, 12`).

---

## 10. Phase 2 Research Roadmap: Proof of Useful Work & Open Questions

### Central Research Question

> *Can we construct a renewable, Sybil-resistant reviewer eligibility mechanism in which the computational resources expended to obtain influence produce independently verifiable mathematical knowledge—with calibrated difficulty, guaranteed solvability, and resistance to key-grinding, shortcuts, and front-running?*

### Proof of Mathematical Search (PoMS)

A tokenless computation backlog of combinatorial search tasks (Ramsey graphs, hypercube saturation constructions, inequality counterexamples, colorings, combinatorial lower bounds, integer programs) offers up to **$360{,}000\times$ verification asymmetry** (e.g., 30 GPU-minutes to find a constrained graph vs. 5 ms to verify). Before PoMS tasks can substitute for Equihash scarcity passes in Phase 2, four cryptographic obstacles must be resolved:

1. **Difficulty calibration & unsolvability:** Open combinatorial targets may lack any witness (or short UNSAT proof), penalizing honest joiners; solving this likely requires worst-case-to-average-case reductions (Ball et al., 2017) or effort-certified search proofs.
2. **Commit-before-assignment:** Deriving a PoMS task from $(\rho_e, \mathrm{pk})$ lets attackers grind $10^5$ free Ed25519 keys to cherry-pick trivial instances; Phase 2 must require paying a small base PoW binding `pk` at height $t$ before deriving the task from $\rho_{t+1}$.
3. **Backlog poisoning separation:** User-submitted problems must never mint scarcity passes without curation/reduction guarantees, preventing pre-solved Sybil farms.
4. **Witness front-running:** Public mempool submissions require `commit(H(pk || witness))` at height $t$ before reveal at $t+1$.

### Additional Phase 2 Hardening

- **Private VRF sortition (anti-slot-0 DoS):** Replace public priority ranking with private VRF delays $\Delta_i = f(\mathrm{VRF}_{\mathrm{sk}}(\rho_{t+1}\|h_x\|j))$ revealed alongside `REVIEW_COMMIT`, hiding slot 0 from targeted network DoS.
- **ABCI++ Vote Extensions:** Deterministically bridge off-consensus `LeanVerifier` competence and objective Lean-failure slashing onto consensus state.

### Open Discussion Questions for Review

1. Should `v1` target **threshold-BLS VRF via ABCI++** or **external `drand` beacon** as the first production randomness provider for $\rho_{t+1}$?
2. Should `CONTRIBUTION` submission carry an optional lightweight PoW floor when `committee_size > 0` to deter review-queue spam even under undrainable epoch passes?
3. What concrete Equihash-(144,5) weekly difficulty floor (e.g., 10 min vs. 30 min on a consumer GPU) strikes the best balance between low friction for solo researchers and Sybil deterrence?

---

## References

1. M. Ball, A. Rosen, M. Sabin, and P. N. Vasudevan, *Proofs of Useful Work*, IACR ePrint 2017/203, 2017. https://eprint.iacr.org/2017/203.pdf
2. A. Biryukov and D. Khovratovich, *Equihash: Asymmetric Proof-of-Work Based on the Generalized Birthday Problem*, NDSS 2016 / Ledger 2017.
3. H. Sun, J. Li, and H. Zhang, *zkLLM: Zero Knowledge Proofs for Large Language Models*, ACM CCS 2024. https://arxiv.org/abs/2404.16109
4. Lean 4 Reference Manual, *Validating Proofs*. https://lean-lang.org/doc/reference/latest/ValidatingProofs/
