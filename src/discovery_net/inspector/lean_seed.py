"""Signed examples for exploring Lean verification without writing to a ledger."""

from datetime import timedelta

from discovery_net.inspector.seed import (
    _BASE_TIME,
    _SIGNERS,
    SeedArtifactLedgerReader,
    SeedNodeObservationSource,
    _entry,
    _seed_node,
    seed_ledger_snapshot,
)
from discovery_net.inspector.service import InspectorService
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.node import ArtifactLedgerSnapshot
from discovery_net.wire import artifact_ref


def lean_demo_service(*, verify_lean: bool = False) -> InspectorService:
    """Keep demo contributions deterministic, deriving verdicts only from local checks."""
    snapshot = lean_demo_snapshot()
    node = _seed_node(snapshot.height).model_copy(
        update={"latest_block_time": _BASE_TIME + timedelta(minutes=snapshot.height)}
    )
    return InspectorService(
        node_source=SeedNodeObservationSource(observation=node),
        ledger_reader=SeedArtifactLedgerReader(snapshot=snapshot),
        verify_lean=verify_lean,
    )


def lean_demo_snapshot() -> ArtifactLedgerSnapshot:
    """Extend the regular demo with a small, independently checkable parity argument."""
    entries = list(seed_ledger_snapshot().entries)
    number_theory = artifact_ref(entries[0].transaction.envelopes[0])

    def add(
        kind: ContributionKind,
        title: str,
        body: str,
        role: LeanRole,
        declaration: str,
        source: str,
        *,
        target: ArtifactRef | None = None,
        assumptions: tuple[ArtifactRef, ...] = (),
    ) -> ArtifactRef:
        height = entries[-1].height + 1
        path = f"Parity/{declaration}.lean"
        contribution = Contribution(
            kind=kind,
            title=title,
            body=body,
            created_at=_BASE_TIME + timedelta(minutes=height - 1),
            files=(SourceFile(path=path, content=source),),
            lean=LeanSpec(
                toolchain="leanprover/lean4:v4.36.0",
                role=role,
                entrypoint=path,
                declaration=declaration,
                target=target,
                assumptions=tuple(sorted(assumptions)),
            ),
        )
        links = [(RelationKind.DEPENDS_ON, ref) for ref in assumptions]
        if target is not None:
            relation = {
                LeanRole.REFUTATION: RelationKind.REFUTES,
                LeanRole.PROOF: RelationKind.PROVES,
            }[role]
            links.append((relation, target))
        if not links:
            links.append((RelationKind.ABOUT, number_theory))
        entry, ref = _entry(
            contribution,
            signer=_SIGNERS[height % len(_SIGNERS)],
            height=height,
            outgoing=tuple(links),
        )
        entries.append(entry)
        return ref

    double = add(
        ContributionKind.LEMMA,
        "Every double is even",
        "For each natural number $n$, the remainder of $n+n$ on division by two is zero.",
        LeanRole.STATEMENT,
        "doubleEven",
        "theorem doubleEven (n : Nat) : (n + n) % 2 = 0 := by sorry\n",
    )
    product = add(
        ContributionKind.LEMMA,
        "The product of consecutive numbers is even",
        "One of $n$ and $n+1$ must be even. This demo leaves the general proof open.",
        LeanRole.STATEMENT,
        "productEven",
        "theorem productEven (n : Nat) : (n * (n + 1)) % 2 = 0 := by sorry\n",
    )
    squares = add(
        ContributionKind.CONJECTURE,
        "Is every square even?",
        "Consider the claim that $n^2$ is even for every natural number $n$.",
        LeanRole.STATEMENT,
        "squareEven",
        "theorem squareEven (n : Nat) : (n * n) % 2 = 0 := by sorry\n",
    )
    add(
        ContributionKind.PROOF_ATTEMPT,
        "Applying the square conjecture to five",
        "If every square were even, then $5^2$ would also be even.",
        LeanRole.PROOF,
        "fiveSquared",
        "import Parity.squareEven\n\ntheorem fiveSquared : (5 * 5 : Nat) % 2 = 0 := squareEven 5\n",
        assumptions=(squares,),
    )
    add(
        ContributionKind.COUNTEREXAMPLE,
        "One is an odd square",
        "Substituting $n=1$ gives $1^2 = 1$, a counterexample to the universal claim.",
        LeanRole.REFUTATION,
        "oddSquare",
        "theorem oddSquare : ¬ (∀ n : Nat, (n * n) % 2 = 0) := by\n"
        "  intro h\n"
        "  exact Nat.one_ne_zero (h 1)\n",
        target=squares,
    )
    # A signed "proves" edge is only a claim. This source proves a single instance.
    add(
        ContributionKind.PROOF_ATTEMPT,
        "Testing the product at n = 1",
        "Computing $1(1+1) = 2$ covers just one case of a claim about all natural numbers.",
        LeanRole.PROOF,
        "onePair",
        "theorem onePair : (1 * (1 + 1) : Nat) % 2 = 0 := rfl\n",
        target=product,
    )
    add(
        ContributionKind.COROLLARY,
        "Twice a square is even",
        "Apply the doubling lemma to $n^2$. This argument precedes the proof of that lemma.",
        LeanRole.PROOF,
        "doubleSquare",
        "import Parity.doubleEven\n\n"
        "theorem doubleSquare (n : Nat) : (n * n + n * n) % 2 = 0 := doubleEven (n * n)\n",
        assumptions=(double,),
    )
    add(
        ContributionKind.THEOREM,
        "Proving the doubling lemma",
        "The Lean arithmetic tactic checks the remainder for arbitrary $n$.",
        LeanRole.PROOF,
        "proveDouble",
        "theorem proveDouble (n : Nat) : (n + n) % 2 = 0 := by omega\n",
        target=double,
    )
    add(
        ContributionKind.COROLLARY,
        "Adding a double to a product",
        "The sum $n(n+1) + (n+n)$ is even if both summands are even. "
        "Follow the two lemmas to see which one still needs a proof.",
        LeanRole.PROOF,
        "evenSum",
        "import Parity.doubleEven\nimport Parity.productEven\n\n"
        "theorem evenSum (n : Nat) : (n * (n + 1) + (n + n)) % 2 = 0 := by\n"
        "  rw [Nat.add_mod, productEven n, doubleEven n]\n",
        assumptions=(product, double),
    )
    return ArtifactLedgerSnapshot(height=entries[-1].height, entries=tuple(entries))
