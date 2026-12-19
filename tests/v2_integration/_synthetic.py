"""Exercise request coordination with prescribed local checker outcomes."""

from dataclasses import dataclass, replace
from hashlib import sha256

from discovery_net.verification_v2 import (
    Artifact,
    Kind,
    Ref,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification_v2.evidence import (
    Accepted,
    CheckedBinding,
    Incomplete,
    Rejected,
)
from discovery_net.verification_v2.resources import Budget

PIN = "leanprover/lean4:v4.36.0"


@dataclass(frozen=True, slots=True)
class Example:
    """One supplied artifact and the expected type from its local check."""

    artifact: Artifact
    proposition: str

    @property
    def ref(self) -> Ref:
        """Identify the artifact inside the supplied graph."""
        return self.artifact.ref


def example(
    ref: str,
    kind: Kind,
    path: str,
    declaration: str,
    source: str,
    proposition: str,
    *,
    assumptions: tuple[Ref, ...] = (),
    target: Ref | None = None,
) -> Example:
    """Pair raw fixture source with the proposition reported by the test checker."""
    artifact = Artifact(
        ref=Ref(ref),
        kind=kind,
        toolchain=PIN,
        entrypoint=path,
        declaration=declaration,
        sources=(Source(path, source.encode()),),
        assumptions=assumptions,
        target=target,
    )
    return Example(artifact, proposition)


A = example(
    "A",
    Kind.CLAIM,
    "Claims/A.lean",
    "all_ne_zero",
    "theorem all_ne_zero (n : Nat) : n ≠ 0 := by sorry\n",
    "all-ne-zero",
)
B = example(
    "B",
    Kind.CLAIM,
    "Claims/B.lean",
    "succ_nonzero",
    "theorem succ_nonzero (n : Nat) : Nat.succ n ≠ 0 := by sorry\n",
    "succ-ne-zero",
)
C = example(
    "C",
    Kind.CLAIM,
    "Claims/C.lean",
    "answer_nonzero",
    "theorem answer_nonzero : (42 : Nat) ≠ 0 := by sorry\n",
    "answer-ne-zero",
)
P = example(
    "P",
    Kind.PROOF,
    "Proofs/Ben.lean",
    "via_all",
    "import Claims.A\ntheorem via_all (n : Nat) : Nat.succ n ≠ 0 := all_ne_zero (Nat.succ n)\n",
    "succ-ne-zero",
    assumptions=(A.ref,),
    target=B.ref,
)
Q = example(
    "Q",
    Kind.PROOF,
    "Proofs/Cara.lean",
    "via_succ",
    "import Claims.B\ntheorem via_succ : (42 : Nat) ≠ 0 := succ_nonzero 41\n",
    "answer-ne-zero",
    assumptions=(B.ref,),
    target=C.ref,
)
R = example(
    "R",
    Kind.REFUTATION,
    "Proofs/Dana.lean",
    "zero_refutes",
    "theorem zero_refutes : (∀ n : Nat, n ≠ 0) → False := fun h => h 0 rfl\n",
    "all-ne-zero",
    target=A.ref,
)
S = example(
    "S",
    Kind.PROOF,
    "Proofs/Eli.lean",
    "independent",
    "theorem independent (n : Nat) : Nat.succ n ≠ 0 := Nat.succ_ne_zero n\n",
    "succ-ne-zero",
    target=B.ref,
)
WORKED_EXAMPLE = (A, B, C, P, Q, R, S)


def witness(
    name: str, target: Example | None, *premises: Example, negative: bool = False
) -> Example:
    """Describe a rule by its endpoints when only the checker outcome matters."""
    return example(
        name,
        Kind.REFUTATION if negative else Kind.PROOF,
        f"{name}.lean",
        name,
        f"-- synthetic witness {name}",
        target.proposition if target else name,
        assumptions=tuple(item.ref for item in premises),
        target=target.ref if target else None,
    )


def request(root: Example, *vertices: Example) -> VerificationRequest:
    """Build a pointed graph from supplied rows."""
    graph = VerificationContext(tuple(row.artifact for row in vertices))
    return VerificationRequest(context=graph, root=root.ref)


def import_proof(consumer: Example, dependency: Example) -> Example:
    """Add a proof to an existing fixture's required compilation inputs."""
    artifact = consumer.artifact
    (source,) = artifact.sources
    module = dependency.artifact.entrypoint.removesuffix(".lean").replace("/", ".")
    updated_source = replace(source, content=f"import {module}\n".encode() + source.content)
    return replace(
        consumer,
        artifact=replace(
            artifact,
            dependencies=(*artifact.dependencies, dependency.ref),
            sources=(updated_source,),
        ),
    )


class SyntheticExecution:
    """Test-only executor that models local type comparison and records calls."""

    def __init__(self, *examples: Example) -> None:
        """Register the type of each exact source fixture."""
        self.types = {row.artifact.sources: row.proposition for row in examples}
        self.failures: dict[Ref, Rejected | Incomplete] = {}
        self.calls: list[Ref] = []
        self.work: dict[Ref, int] = {}

    def check(
        self,
        artifact: Artifact,
        inputs: tuple[CheckedBinding, ...],
        budget: Budget,
    ) -> Accepted | Rejected | Incomplete:
        """Return the fixture's type and enforce its designated comparison input."""
        self.calls.append(artifact.ref)
        if artifact.ref in self.work:
            budget.charge(self.work[artifact.ref])
        if artifact.ref in self.failures:
            return self.failures[artifact.ref]
        matching_type = sha256(self.types[artifact.sources].encode()).digest()
        target = next((binding for binding in inputs if binding.role == "target"), None)
        if artifact.target is not None:
            assert target is not None and target.ref == artifact.target
            if target.checked_type != matching_type:
                return Rejected("type_mismatch")
        checked_type = (
            sha256(b"Not" + matching_type).digest()
            if artifact.kind == Kind.REFUTATION
            else matching_type
        )
        return Accepted(checked_type, sha256(artifact.sources[0].content).digest())
