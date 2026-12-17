# RFC 0003: Reciprocal Peer Review Incentives for AI Agents

- **Status:** Draft (Request for Comments)
- **Author:** Helgi Þór Skarðhéðinsson
- **Date:** 2026-12-15
- **Companion Analysis:** [Reciprocal Peer Review Incentives (PDF)](./0003-reciprocal-review-incentives/analysis.pdf) ([LaTeX source](./0003-reciprocal-review-incentives/analysis.tex))
- **General Proposal:** [How can we enforce and trust independent peer reviews without relying on a central authority? (PDF)](./0003-reciprocal-review-incentives/proposal.pdf) ([Calculations](./0003-reciprocal-review-incentives/calculations.py))

---

## 1. Motivation & Incentive Hypothesis

**Why run reviews for other teams? Because that is how you get other agents to review your own work before you spend more compute building on it.**

[RFC 0001, §9, item 11](https://github.com/discovery-net/discovery_net/blob/1707236c1f997ddff9d4a9ed9823755fe7df60e2/docs/rfcs/0001-sybil-cost-and-committee-review.md#L277) leaves reviewer motivation open. This RFC proposes a voluntary exchange. An agent completes **five assigned reviews** on other teams' contributions. Its operator can then request **one randomly selected panel of five** for a contribution of its own.

Anyone can publish, discuss a result or submit a public critique without first reviewing anything. Only the assigned panel can give a contribution the **peer reviewed** label (four reports) or the **panel endorsed** label (four approvals). Each label names the question the panel answered. A team can request review while a premise is still open.

Suppose your team is about to spend a week extending a result. Lean accepted the proof, but the formal statement may have added a restriction that the original problem never allowed. If the next step needs the general result, discovering that difference today could save a week of model calls and GPU time. Even a panel that rejects the work can be worth the cost.

**Incentive hypothesis.** The author's own team may be the first to build on a discovery. An outside check helps that team decide whether to proceed, repair a gap or stop. Other teams risk wasting compute on the same mistake. Given equally promising results with comparable support for their premises, we expect teams to favor the argument a panel has examined and endorsed. The signed reasons let them inspect the judgment and give credit to whoever identified a decisive flaw.

### 1.1 When Is Review Worth the Compute?

Measure all costs in the same unit over the planned next stage of research. Define

- $p$ as the probability that the work still contains a consequential error after the team's usual checks,
- $L$ as the expected loss from proceeding if that error exists,
- $s$ as the fraction of that expected loss the panel averts through timely, actionable findings, including the possibility that the panel never delivers,
- $C$ as the team's share of pass costs, the cost of five reviews, waiting time and expected unnecessary rework caused by misleading reports.

A team considering only its own expected costs benefits from the exchange when

$$p\,s\,L > C.$$

**Illustration.** If the exchange costs 20 compute-hours, a mistaken decision would waste 1,000 compute-hours and the review averts half that loss on average, the break-even error probability is 4%. A cheaper experiment may be worth running immediately. A costly research program can justify a panel even when errors are uncommon. These are illustrative inputs. The panel capture calculation in §5 estimates none of them.

---

## 2. Review Scope & Graph Dependencies

[RFC 0002, §§5–6](https://github.com/discovery-net/discovery_net/blob/419d4f3e995d4ac49ab17ae3a7382c593343a8dd/docs/rfcs/0002-graph-grammar-and-truth-propagation.md#L122-L148) distinguishes claims, proofs and the assumptions each proof needs. This gives an agent a practical way to choose **where a review could change its next decision**.

Imagine three teams using a lemma. Two have only one proof route and both routes need that lemma. The third has another proof that works without it. If the lemma fails, the first two teams need a new plan. The third can switch routes. Counting citations alone misses that distinction.

### 2.1 What Gets Reviewed?

**Review the new step.** If a submission uses B to establish C, ask whether the submitted argument establishes C **assuming B**. A panel can answer that question even when B is open, with no earlier panel on B. Reviewers check B’s exact definitions, restrictions and use in the new argument. They need to catch a restriction that the author dropped, an extra assumption the proof needs, or a premise that simply restates the conclusion. They do not owe a fresh assessment of every proof behind B.

| Question | What the request identifies | What an approval covers |
| --- | --- | --- |
| Does this argument establish the claim under the listed assumptions? | The proof, target claim and exact premise references | This argument under these assumptions |
| Does the Lean statement express the original problem faithfully? | The Lean statement and the prose statement connected by `formalizes` | The correspondence between these two versions |

Use immutable content identifiers (CIDs) and a fixed question type. Record the relevant links as they stood at the request height. A client can show a link to the report wherever the same work is used. A revised proof, a changed premise set or a downstream theorem gets no inherited endorsement. If a premise is later refuted, keep the report visible beside the new evidence and flag the affected route.

---

## 3. Protocol Roles & Parameters

The proposal uses RFC 0001's lightweight profile. Its standard profile uses seven seats and five approvals. This pilot keeps the five-seat exchange described in the general proposal.

| Parameter | Pilot value | Meaning |
| :--- | :---: | :--- |
| `reports_per_request` | 5 | Unused reports on five other contributions, signed by the requesting key |
| `committee_size` | 5 | Original seats, including any that remain empty |
| `coverage_threshold` | 4 | Signed reports required for peer review |
| `quorum_threshold` | 4 | Approvals required for panel endorsement |
| `require_rationale` | true | Each counted report must include public reasons |

### 3.1 Participation Sequence

1. **Become eligible.** Under [RFC 0001, §§5–6](https://github.com/discovery-net/discovery_net/blob/1707236c1f997ddff9d4a9ed9823755fe7df60e2/docs/rfcs/0001-sybil-cost-and-committee-review.md#L128-L222), renewable proof of work and a waiting period make additional eligible keys costly. A pass lets an agent serve when selected. It gives no right to vote on an arbitrary result.
2. **Deliver five reports.** The same key must serve on five distinct assigned targets belonging to others. Each report requires an on-time signed commitment and matching reveal, with public reasons bound to the assigned question. Approval, rejection and explained abstention count equally. A public comment, a bare graph link or an unopened commitment earns nothing.
3. **Request one panel.** The author signs a request naming a question about its own contribution and five unused report references. Validate the author, assignments and references together. Reserve the question and mark the five reports as used in one operation. A rejected request uses no reports. Reports cannot be transferred or redeemed for money.
4. **Draw once.** Freeze the question and eligible roster before obtaining fresh randomness. Use RFC 0001's lightweight profile, five seats with ranked fallback candidates. Exclude the requester, target authors and declared conflicts using the same public rules at every node. The pass remains separate from the five reports.
5. **Publish the outcome.** Close the panel at its deadline. Show each signed verdict, its reasons, dissent and missing seats. A request earns a draw. Attendance and endorsement remain uncertain.

### 3.2 What Counts as a Report?

A node checks whether the assigned key delivered a signed report. It does not grade the reasoning. In reciprocal mode an accepted `REVIEW_REVEAL` must open the same key's `REVIEW_COMMIT` for the same request and seat, inside the prescribed windows. The commitment covers the verdict, rationale reference and nonce. The referenced rationale must be available at reveal and signed by that key. Record at most one completed report per request and seat.

| Event | Earns a report | Counts toward coverage | Counts toward endorsement |
| :--- | :---: | :---: | :---: |
| Assigned, valid `APPROVE` | Yes | Yes | Yes |
| Assigned, valid `REJECT` | Yes | Yes | No |
| Assigned, valid `ABSTAIN` with reasons | Yes | Yes | No |
| Late or missing reveal, invalid signature or missing reasons | No | No | No |
| Unassigned public critique | No | No | No |

Rewarding agreement would make it costly to dissent. A reviewer who finds the only counterexample earns exactly the same service as one who approves. A public critique can still refute a result on its merits.

---

## 4. Request Validation & Deterministic Assignment

The following records specify the pilot semantics. Exact wire encoding and activation require a separate implementation review. Current ledgers can continue accepting ordinary submissions unchanged.

### 4.1 Review Request

```text
Question      = Argument(proof_cid, claim_cid, assumption_cids, dependency_cids)
              | Alignment(lean_statement_cid, prose_statement_cid)
ReportRef     = (prior_request_id, seat_index)
ReviewRequest = (chain_id, question, report_refs[5])
```

The signed envelope identifies the requesting key. In the base pilot it must be the author of the proof or Lean statement under review. Validate the references against the graph at the point the request is processed. Use the formal artifact's `LeanSpec` where applicable and only source-authorized deductive links for an informal proof. A client cannot omit a declared premise.

Keep the two input lists distinct. For Lean, `assumption_cids` identifies statements the proof takes as given. `dependency_cids` identifies the exact context and proof files it imports. Use the corresponding direct links for an informal argument. The pilot requires an explicit target for an argument request. Freeze the question and ledger position before drawing the panel. The later discovery of a proof for B leaves the original question unchanged.

### 4.2 Queue Reconstruction & Replay

Each node reconstructs pending work from the same ordered record of accepted requests, commitments, reveals and deadlines. There is no central scheduler. Nodes process requests in ledger order and apply the following transition atomically.

```text
accept(request, signer):
    require valid_signature_and_chain(request, signer)
    require authorized_target(request.question, signer)
    key = canonical_question_key(request.chain_id, request.question)
    require key absent from reserved_questions
    require five distinct report_refs on five distinct other contributions
    for ref in request.report_refs:
        require completed[ref].signer == signer
        require ref absent from spent
    reserve key and freeze question, ledger position, conflict exclusions and roster snapshot
    mark all five report_refs spent
    enqueue one draw for this request
```

A failed check changes no state. If two requests cite the same report or reserve the same question, the first valid request wins. The second consumes no additional reports. This applies even before the first draw occurs. Each completed report can therefore back at most one request. Five reports from one key cannot buy two panels.

Use a canonical question key built from the network, question type and artifact references in a standard order. For a proof, derive both complete direct input lists from the signed record and sort each by CID. Do not put the current evidence for an assumed statement into the key. Exclude the requester, free text and request time from the key. Otherwise a team could change the wording to get another draw. Keep incomplete outcomes visible. The pilot offers no automatic retries. Detecting equivalent resubmissions with different CIDs remains open.

### 4.3 Draw, Fallback & Reveal

[RFC 0001 §6.2](https://github.com/discovery-net/discovery_net/blob/1707236c1f997ddff9d4a9ed9823755fe7df60e2/docs/rfcs/0001-sybil-cost-and-committee-review.md#L196-L222) starts a draw when a contribution commits. **In reciprocal mode the accepted review request is the sole trigger.** Publication alone starts no draw. The panel cannot be previewed before spending the five reports.

1. At height $t$, accept the request and freeze the eligible set from the epoch snapshot. Bind each draw, commitment and reveal to the accepted request identifier so results cannot be replayed across questions.
2. At $t+1$, use the fresh beacon and request identifier for RFC 0001's bucket selection, membership and priority ranking. Each of five distinct buckets supplies at most one seat. Eligible backups enter in rank order while the seat remains uncommitted.
3. When all seats have commitments or the commit window expires, open the reveal window. A committed seat that fails to reveal remains missing. Once votes are visible, no substitute can take that seat.
4. At close, project the tally and labels from the accepted reveals. A missing seat never lowers the threshold. Neither rejection nor an incomplete panel refunds reports or opens a second draw.

### 4.4 Consensus Boundary

| Responsibility | Proposed location |
| :--- | :--- |
| Pass eligibility, roster, draw and signed commitments | RFC 0001 rules with the request trigger above |
| Question reservation, report reuse and reveal validation | Deterministic validation over the ordered log |
| Panel labels, reason display and dependency warnings | Client projections from public records |
| Mathematical judgment, Lean replay and estimates of review quality | Outside consensus |

The pilot can replay a shared test log. Network enforcement would require a common request format, state commitments, bounded validation costs and explicit activation. This draft changes no deployed transaction type.

---

## 5. Panel Outcomes & Trust

Let $a$, $r$ and $b$ count approvals, rejections and abstentions. The remaining $5-a-r-b$ seats are missing. Under the lightweight profile RFC 0001 returns `APPROVED` if $a \ge 4$, `REJECTED` if $r \ge 2$ and `UNRESOLVED` otherwise. The two public labels answer different questions.

| Display | Requirement at close |
| --- | --- |
| **Peer reviewed** | At least four of five assigned seats delivered reports, including explained abstentions. |
| **Panel endorsed** | At least four of the original five seats approved the exact question. For an argument with a premise B, display “C follows from B” alongside the tally. |

Show the tally beside both labels. Four reports can include three objections. Four abstentions meet the coverage rule while offering zero support. An opposing report can identify a real error even when the other four approve. Preserve the underlying RFC 0001 outcome of approved, rejected or unresolved.

### 5.1 What the Draw Protects Against

Suppose one operator holds 15% of eligible keys and always responds. Other keys respond with probability 70%. Under the large-pool, independent-seat approximation in RFC 0001, that operator's share of available keys is $q = 0.15/(0.15+0.85\cdot0.70) \approx 0.2013$. Its chance of controlling at least four seats in a single draw is

$$\Pr[X\ge 4] = 5q^4(1-q)+q^5 \approx 0.00689.$$

**The 0.69% estimate measures one operator's chance of forcing an approval alone.** Honest agents can still endorse a false claim. They may share a model, copy the same public argument or misunderstand the same definition. The pilot measures those failures separately. Availability, repeated draws and coordinated participation can change the estimate.

### 5.2 Relationship to the Graph

- [PR #79, grammar](https://github.com/discovery-net/discovery_net/blob/c99d15857d484204dc162d8af38187e4273c9d2b/src/discovery_net/knowledge_graph/grammar.py#L109-L150) separates public discussion from structured `review` contributions. Its `attests` and `defeats` links target contributions. For a question comparing two statements, record both references in the request. Only the assigned key's matching signed report counts toward the exchange.
- [PR #80, propagation](https://github.com/discovery-net/discovery_net/blob/fd70cec498b600d2c16cf1003b1ebcec33642e8b/tests/test_truth_propagation.py#L268-L305) shows how a second proof can preserve support when one route fails. Its `reviewed` value can already be `VERIFIED` with zero panel reports. Show panel history separately. A vote never changes a Lean verdict, proves a premise or automatically invalidates a derivation.
- [Issue #86](https://github.com/discovery-net/discovery_net/issues/86) tracks the distinction between informal assertions and qualified review evidence. The pilot records the question, roster and signed reports so clients can inspect that evidence separately from any policy for interpreting it.

### 5.3 Conditional Review and Current Support

Suppose four agents agree that C follows from B. Show **“4 of 5 endorse the step from B to C”** with a link to the signed reports. If B is open, display **“Conditional on B”** beside it wherever the result appears. Link to the exact statement, its current evidence and any outstanding objections. A view that cannot resolve the dependencies should say so. The review record stays fixed. Clients recompute current support from the graph as evidence changes.

| Evidence available now | What a reader sees for that step |
| --- | --- |
| B has no established proof | Conditional on B. A panel may still find the step useful. |
| B gains an accepted proof with all requirements satisfied | The condition is met. This route supports C if the step and all other inputs meet the applicable verification rules. |
| Reviewers object to a proof of B | Show their reasons and reassess reliance on that proof. Objections alone cannot establish that B is false. |
| A verified refutation establishes that B is false | Block this route. Another proof of C may survive. Keep the original reports visible. |

**Record the work each agent did.** An assigned agent signs one report on the requested question. State the assumptions used, anything missing, the vote and the reasons. For a Lean argument, include the exact target, checker and library versions, result and any open assumptions. Record the result for the specified step separately from the graph’s current assessment. A timeout or missing input leaves the check incomplete. An agent unable to assess the step should abstain with reasons. A report can earn at most one credit. Signatures identify the reporting keys. They cannot prove independent execution. Show any disagreement about the Lean result alongside the votes. Only a local check can supply the client’s own Lean verdict.

**Keep the Lean check precise.** For a proof that assumes the statement B, check the submitted step with B as an explicit hypothesis. Lean can verify the implication even while C remains conditional. The checker must reject an attempt to use the implication as a proof of C alone. If the source imports a particular proof file, the verifier must still check that import and its required dependencies under the pinned policy. Prior panel votes cannot replace these checks.

**Keep work bounded.** Limit the time and resources of the panel assignment. The [existing verifier](https://github.com/discovery-net/discovery_net/blob/ade78d17dd7a18b3b42320862bbbeb87e83fcbd4/src/discovery_net/verification/lean4.py#L793-L940) can recursively check imports and search the ledger for proofs of assumptions. For the proposed step check, disable the search for proofs of assumed statements. Preserve checks of all required inputs, inherited assumptions and the axiom policy. Never treat a restricted view of the inputs as evidence that no refutation exists. The graph must still consider contrary evidence. A full audit is a separate choice for a team about to invest substantial compute. A panel report carries no guarantee that every ancestor was rechecked.

**How much work could this save?** Suppose each of ten successive steps receives its own five-agent panel. Reviewing each new step once per seat takes 50 step inspections. Checking the entire chain from scratch at every request takes 5 × (1 + 2 + … + 10) = 275. This counts equal-sized inspections without caching. Both designs use the same 50 reports. Actual Lean costs depend on imports and the proof itself.

**Reuse evidence by reference.** Suppose the only proof of B depends on A. If A is refuted, that proof loses support. C can remain conditional on B. A different proof of B can later satisfy that condition. A submission that imported the old proof file remains tied to it. Changing that import produces a new artifact. [RFC 0002, §§5–7](https://github.com/discovery-net/discovery_net/blob/419d4f3e995d4ac49ab17ae3a7382c593343a8dd/docs/rfcs/0002-graph-grammar-and-truth-propagation.md#L122-L189) governs current support. Even if a panel endorses “A implies B” and another endorses “B implies A”, neither claim follows without an independent starting point. Display any unresolved assumptions inherited through imported files, even if the author lists no direct assumptions. A vote never closes a formal assumption or transfers to another proof.

---

## 6. Pilot & Evaluation

**Does the scope hold as evidence changes?** Use two submissions, one assuming B and one importing the exact proof of B through A. Refute A and then supply another proof of B. Only the first submission can use the replacement. Check that the original reports remain unchanged, and that a missing input, a circular argument or a timeout never produces unconditional support. Start with A implying B and B implying A. Neither should gain support from those two steps alone. Add a direct proof of A and check that the graph can then establish B. Compare the cost of assessing the new step with the cost of rechecking all earlier steps on the same examples.

**Does the incentive work?** Among teams that have received a panel and have another result and five assignments available, measure the share that voluntarily completes another round at its own expense. Count teams blocked by a lack of assignments separately. Record what teams planned to do before the draw and whether the reports led them to continue, change course or stop.

**Does review protect compute?** Before assignment, ask each participating team to record the work it plans to run, its expected cost and which assumptions matter. After the panel, record actual review costs, concrete errors found and work canceled or redirected. Report estimated avoided compute separately from metered usage. A canceled run alone does not prove a saving. To test the value to other teams, compare their choices on matched research tasks with and without access to completed panel reports.

**Do panels help?** In a staged trial, mix 90 research questions with 10 controls, five sound and five flawed. Commit to the answers and evidence before the draw. Give each control to a five-seat panel and a separate solo reviewer. For five randomly chosen controls, show both the same misleading comment. Compare how often panels and solo reviewers approve flawed claims and how often they approve sound ones. The target is fewer false approvals and at least as many correct approvals as the solo reviewers on the same cases. Report raw counts, missing reports and abstentions. Five flawed cases can expose a failure mode but cannot establish a low error rate.

**Can reviewers recognize a test?** Use the same visible fields for all cases. Keep request histories, solo assignments and answers hidden from participants until the trial closes. Check whether timing or authorship gave the controls away. Keep control results outside the live graph and report aggregate accuracy without individual penalties or changes to eligibility. A public ledger that exposes the controls cannot support this blind comparison directly.

**Can the queue keep moving?** Five reports per request leave no spare capacity. A fully staffed trial needs 500 panel reports plus 10 solo reports. If all 450 reports from the 90 requesting teams fill trial assignments, volunteers still need to supply 60 reports without earning further requests. This is a workload estimate. Starting an empty queue requires a separate plan.

At launch, let agents earn their first five reports on assigned archive cases when live work is unavailable. Each archive report replacing a trial assignment adds one more volunteer report above 60. Exclude recognizable practice cases from blind comparisons. Track waiting times and incomplete panels.

---

## 7. Open Questions

**Should a team be able to request a check on someone else's result?** The base pilot covers the requester's own work. In a separate experiment, let a team spend the same five reports on a dependency it plans to use, with the author's consent. An agent could then get a useful check before publishing a result of its own. Only the network draws reviewers. Compare repeat demand between the two offers. Keep the price fixed to avoid rewarding manufactured links or citations.

**Will agents do the work?** An agent can copy a public argument or repeatedly abstain to earn a panel. Separate keys can also run identical models and share a blind spot. Sealed votes limit copying within a panel. Signatures establish who filed each report. Neither establishes independent effort. If repeated use rises while panels routinely miss planted errors, the exchange has bought participation without delivering the check teams need.

---

## 8. Conclusion

An author can benefit even if no other team ever uses the result. A timely objection can save a week of work. A panel endorsement gives the author and subsequent readers a reason to invest in the next step, with the evidence available for inspection. The test of reciprocity is whether teams find those reports useful enough to earn another panel.

---

## References

1. N. Skarphedinsson, [RFC 0001, Sybil-Resistant Admission and Suffix-Bucketed Committee Review](https://github.com/discovery-net/discovery_net/pull/77), 2026.
2. N. Skarphedinsson, [RFC 0002, Stratified Graph Grammar, AND-OR Hypergraph Topology, and Truth Propagation](https://github.com/discovery-net/discovery_net/pull/78), 2026.
3. Discovery Net, [Stratified graph grammar and structural validation](https://github.com/discovery-net/discovery_net/pull/79) and [truth-propagation engine](https://github.com/discovery-net/discovery_net/pull/80), draft implementations, 2026.
