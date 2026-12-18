"""Read-only verification of Lean contributions against a supplied ledger view.

Given a Verifier, pass the artifact reference and a stable view containing the
contribution, its dependencies, and the proofs or refutations to consider.

    result = verifier.verify(reference, contributions)
    print(result.role, result.status, result.target)

The verdict applies to the formal declaration in that view. For example, a
proof of B that assumes A can be conditional today. Verifying it again after
a proof or refutation of A appears can change the verdict. Verification leaves
the ledger unchanged and has no effect on transaction acceptance.

Interpret the status in light of the contribution's role.

    verified       The proof, refutation, or proved statement has no open
                   ledger assumptions. A verified refutation establishes
                   the negation of its target.
    well_formed    The declaration passed its checks without establishing a proof.
    conditional    Some assumptions remain open. See result.undischarged_assumptions.
    failed         A check failed or a required statement was refuted.
    unverifiable   Verification could not finish. See result.reason.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from discovery_net.knowledge_graph import ArtifactRef

if TYPE_CHECKING:
    from discovery_net.verification import ContributionSource, VerificationResult


class Verifier(Protocol):
    """Evaluate a Lean contribution against the supplied ledger view."""

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
    ) -> VerificationResult: ...
