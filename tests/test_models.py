from datetime import UTC, datetime

import pytest

from discovery_net.knowledge_graph import (
    MAX_CONTRIBUTION_FILES,
    MAX_CONTRIBUTION_FILES_TOTAL_BYTES,
    MAX_LEAN_ASSUMPTIONS,
    MAX_LEAN_DEPENDENCIES,
    MAX_LEAN_FILENAME_BYTES,
    MAX_SOURCE_FILE_PATH_BYTES,
    MAX_SOURCE_FILE_SEGMENT_BYTES,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
    ValidationFailure,
)

NOW = datetime(2026, 8, 23, tzinfo=UTC)
ROOT_REF = ArtifactRef("bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq")
AREA_REF = ArtifactRef("bafkreif2akiscaildc3up25n4nhiiu5cl2f3l5xptmm5x4ncug5ue5o3am")


def test_contribution_body_is_required() -> None:
    with pytest.raises(TypeError):
        Contribution(  # type: ignore[call-arg]
            kind=ContributionKind.DISCUSSION,
            title="A discussion",
            created_at=NOW,
        )


def test_contribution_title_must_not_be_blank() -> None:
    with pytest.raises(ValueError, match="title must not be blank"):
        Contribution(
            kind=ContributionKind.DISCUSSION,
            title=" ",
            body="A body is still present.",
            created_at=NOW,
        )


def test_contribution_rejects_naive_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Contribution(
            kind=ContributionKind.MATHEMATICAL_AREA,
            title="Number theory",
            body="The study of integers and arithmetic structures.",
            created_at=datetime(2026, 8, 23),
        )


def test_review_artifacts_are_ordinary_contributions() -> None:
    contribution = Contribution(
        kind=ContributionKind.REVIEW,
        title="Review",
        body="Review workflow details can be modeled later.",
        created_at=NOW,
    )

    assert contribution.kind is ContributionKind.REVIEW


def test_relation_connects_two_artifact_references() -> None:
    relation = ContributionRelation(
        from_contribution=AREA_REF,
        to_contribution=ROOT_REF,
        kind=RelationKind.SUBAREA_OF,
        created_at=NOW,
    )

    assert relation.from_contribution == AREA_REF
    assert relation.to_contribution == ROOT_REF


def test_reply_is_an_ordinary_directed_relation() -> None:
    relation = ContributionRelation(
        from_contribution=AREA_REF,
        to_contribution=ROOT_REF,
        kind=RelationKind.REPLIES_TO,
        created_at=NOW,
    )

    assert relation.kind is RelationKind.REPLIES_TO


def test_relation_cannot_link_a_contribution_to_itself() -> None:
    with pytest.raises(ValueError, match="two distinct"):
        ContributionRelation(
            from_contribution=ROOT_REF,
            to_contribution=ROOT_REF,
            kind=RelationKind.ATTESTS,
            created_at=NOW,
        )


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/abs/path.lean",
        "trailing/",
        "a//b.lean",
        "./a.lean",
        "../a.lean",
        "a/../b.lean",
        "a\\b.lean",
        "bad\x00.lean",
        "bad\n.lean",
    ],
)
def test_source_file_rejects_noncanonical_paths(bad_path: str) -> None:
    with pytest.raises(ValueError):
        SourceFile(path=bad_path, content="print('hi')")


def test_contribution_supports_sorted_non_lean_source_files() -> None:
    contribution = Contribution(
        kind=ContributionKind.REVIEW,
        title="Python verification script",
        body="",
        created_at=NOW,
        files=(
            SourceFile(path="scripts/check.py", content="assert 1 + 1 == 2\n"),
            SourceFile(path="src/lib.rs", content="pub fn add(a: i32, b: i32) -> i32 { a + b }\n"),
        ),
    )

    assert len(contribution.files) == 2
    assert contribution.lean is None


def test_contribution_requires_sorted_unique_files() -> None:
    file_a = SourceFile(path="A.lean", content="")
    file_b = SourceFile(path="B.lean", content="")

    with pytest.raises(ValueError, match="strictly sorted"):
        Contribution(
            kind=ContributionKind.PROOF,
            title="Unsorted files",
            body="",
            created_at=NOW,
            files=(file_b, file_a),
        )
    with pytest.raises(ValueError, match="duplicate paths"):
        Contribution(
            kind=ContributionKind.PROOF,
            title="Duplicate files",
            body="",
            created_at=NOW,
            files=(file_a, file_a),
        )


@pytest.mark.parametrize(
    "reserved_path",
    [
        "Init/Evil.lean",
        "init/Evil.lean",
        "Lean/Evil.lean",
        "Lake/Evil.lean",
        "Std/Evil.lean",
        "DiscoveryVerify/Evil.lean",
        "Topic/Bad-Name.lean",
    ],
)
def test_lean_contribution_rejects_reserved_or_invalid_lean_module_paths_on_all_files(
    reserved_path: str,
) -> None:
    files = tuple(
        sorted(
            (
                SourceFile(path="Topic/Main.lean", content="theorem t : True := trivial\n"),
                SourceFile(path=reserved_path, content="def x := 1\n"),
            ),
            key=lambda source_file: source_file.path,
        )
    )

    with pytest.raises(ValueError):
        Contribution(
            kind=ContributionKind.PROOF,
            title="Reserved path attack",
            body="",
            created_at=NOW,
            files=files,
            lean=LeanSpec(
                toolchain="leanprover/lean4:v4.36.0",
                role=LeanRole.PROOF,
                entrypoint="Topic/Main.lean",
                declaration="t",
            ),
        )


def test_lean_contribution_requires_entrypoint_in_files_and_case_unique_lean_paths() -> None:
    spec = LeanSpec(
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.PROOF,
        entrypoint="Topic/Main.lean",
        declaration="t",
    )

    with pytest.raises(ValueError, match="entrypoint must match"):
        Contribution(
            kind=ContributionKind.PROOF,
            title="Missing entrypoint",
            body="",
            created_at=NOW,
            files=(SourceFile(path="Topic/Other.lean", content=""),),
            lean=spec,
        )

    with pytest.raises(ValueError, match="case-insensitively"):
        Contribution(
            kind=ContributionKind.PROOF,
            title="Case collision",
            body="",
            created_at=NOW,
            files=(
                SourceFile(path="Topic/Main.lean", content=""),
                SourceFile(path="Topic/main.lean", content=""),
            ),
            lean=spec,
        )


def test_contribution_enforces_lean_role_and_plane_coherence() -> None:
    proof_spec = LeanSpec(
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.PROOF,
        entrypoint="Topic/Main.lean",
        declaration="t",
    )
    files = (SourceFile(path="Topic/Main.lean", content="theorem t : True := trivial\n"),)

    with pytest.raises(ValueError, match="cannot carry a LeanSpec"):
        Contribution(
            kind=ContributionKind.DISCUSSION,
            title="Chat with Lean",
            body="",
            created_at=NOW,
            files=files,
            lean=proof_spec,
        )
    with pytest.raises(ValueError, match="requires LeanRole 'statement'"):
        Contribution(
            kind=ContributionKind.CLAIM,
            title="Claim with proof role",
            body="",
            created_at=NOW,
            files=files,
            lean=proof_spec,
        )


def test_lean_spec_enforces_role_invariants_and_ref_disjointness() -> None:
    with pytest.raises(ValueError, match="context LeanSpec must not set declaration"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint="Topic/Defs.lean",
            declaration="x",
        )
    with pytest.raises(ValueError, match="statement LeanSpec requires declaration"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.STATEMENT,
            entrypoint="Topic/Claim.lean",
        )
    with pytest.raises(ValueError, match="statement LeanSpec must not set assumptions"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.STATEMENT,
            entrypoint="Topic/Claim.lean",
            declaration="claim",
            assumptions=(ROOT_REF,),
        )
    with pytest.raises(ValueError, match="refutation LeanSpec requires target"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.REFUTATION,
            entrypoint="Topic/Refute.lean",
            declaration="refute",
        )
    with pytest.raises(ValueError, match="disjoint"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Topic/Proof.lean",
            declaration="proof",
            dependencies=(ROOT_REF,),
            assumptions=(ROOT_REF,),
        )
    with pytest.raises(ValueError, match="target must not appear"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Topic/Proof.lean",
            declaration="proof",
            target=ROOT_REF,
            assumptions=(ROOT_REF,),
        )
    with pytest.raises(ValueError, match="strictly sorted"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Topic/Proof.lean",
            declaration="proof",
            dependencies=(AREA_REF, ROOT_REF),
        )
    with pytest.raises(ValueError, match="toolchain"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0 --trust=100",
            role=LeanRole.CONTEXT,
            entrypoint="Topic/Defs.lean",
        )


def test_source_file_enforces_255_byte_path_segment_limit() -> None:
    ok_segment = "a" * MAX_SOURCE_FILE_SEGMENT_BYTES
    SourceFile(path=f"dir/{ok_segment}", content="")

    too_long_segment = "a" * (MAX_SOURCE_FILE_SEGMENT_BYTES + 1)
    with pytest.raises(ValueError, match="255 UTF-8 bytes"):
        SourceFile(path=f"dir/{too_long_segment}", content="")

    # Multi-byte UTF-8 segment (each é is 2 UTF-8 bytes)
    with pytest.raises(ValueError, match="255 UTF-8 bytes"):
        SourceFile(path="é" * 128, content="")


def test_contribution_enforces_file_count_and_total_utf8_byte_caps() -> None:
    max_files = tuple(
        SourceFile(path=f"f{index:02d}.txt", content="x") for index in range(MAX_CONTRIBUTION_FILES)
    )
    Contribution(
        kind=ContributionKind.REVIEW,
        title="At file count limit",
        body="",
        created_at=NOW,
        files=max_files,
    )

    too_many_files = tuple(
        SourceFile(path=f"f{index:02d}.txt", content="x")
        for index in range(MAX_CONTRIBUTION_FILES + 1)
    )
    with pytest.raises(ValueError, match="32 files"):
        Contribution(
            kind=ContributionKind.REVIEW,
            title="Too many files",
            body="",
            created_at=NOW,
            files=too_many_files,
        )

    # Exact 64 KiB boundary using UTF-8 bytes
    exact_cap = Contribution(
        kind=ContributionKind.REVIEW,
        title="Exact 64 KiB cap",
        body="",
        created_at=NOW,
        files=(
            SourceFile(path="a.txt", content="a" * (MAX_CONTRIBUTION_FILES_TOTAL_BYTES - 2)),
            SourceFile(path="b.txt", content="é"),  # 2 UTF-8 bytes
        ),
    )
    assert len(exact_cap.files) == 2

    with pytest.raises(ValueError, match="65536 UTF-8 bytes"):
        Contribution(
            kind=ContributionKind.REVIEW,
            title="One byte over 64 KiB cap",
            body="",
            created_at=NOW,
            files=(
                SourceFile(path="a.txt", content="a" * (MAX_CONTRIBUTION_FILES_TOTAL_BYTES - 1)),
                SourceFile(path="b.txt", content="é"),  # 2 UTF-8 bytes -> 65537
            ),
        )


def test_lean_spec_rejects_trailing_newlines_in_toolchain_declaration_and_entrypoint() -> None:
    with pytest.raises(ValueError, match="toolchain"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0\n",
            role=LeanRole.CONTEXT,
            entrypoint="Topic/Defs.lean",
        )
    with pytest.raises(ValueError, match="declaration"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.STATEMENT,
            entrypoint="Topic/Claim.lean",
            declaration="claim\n",
        )
    with pytest.raises(ValueError, match="control characters"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint="Topic/Defs.lean\n",
        )


def test_source_file_enforces_total_path_cap_and_directory_prefix_collisions() -> None:
    # 512 UTF-8 bytes across valid segments succeeds; 513 fails.
    at_limit = ("a" * 200) + "/" + ("b" * 200) + "/" + ("c" * 110)
    assert len(at_limit.encode("utf-8")) == MAX_SOURCE_FILE_PATH_BYTES
    SourceFile(path=at_limit, content="")

    with pytest.raises(ValueError, match=f"{MAX_SOURCE_FILE_PATH_BYTES} UTF-8 bytes"):
        SourceFile(path=at_limit + "d", content="")

    # Adjacent and non-adjacent file-vs-directory prefix collisions must both be rejected.
    with pytest.raises(ValueError, match="collides with directory prefix"):
        Contribution(
            kind=ContributionKind.REVIEW,
            title="Prefix collision",
            body="",
            created_at=NOW,
            files=(
                SourceFile(path="Topic", content="x"),
                SourceFile(path="Topic.md", content="y"),
                SourceFile(path="Topic/Main.lean", content="def a := 1\n"),
            ),
        )


def test_lean_spec_enforces_reference_caps_and_rejects_root_or_underscore_segments() -> None:
    refs_64 = tuple(ArtifactRef(f"ref-{index:03d}") for index in range(MAX_LEAN_DEPENDENCIES))
    LeanSpec(
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.PROOF,
        entrypoint="Topic/Main.lean",
        declaration="t",
        dependencies=refs_64,
    )
    refs_65 = tuple(ArtifactRef(f"ref-{index:03d}") for index in range(MAX_LEAN_DEPENDENCIES + 1))
    with pytest.raises(ValueError, match=f"{MAX_LEAN_DEPENDENCIES} references"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Topic/Main.lean",
            declaration="t",
            dependencies=refs_65,
        )

    assumptions_65 = tuple(
        ArtifactRef(f"ass-{index:03d}") for index in range(MAX_LEAN_ASSUMPTIONS + 1)
    )
    with pytest.raises(ValueError, match=f"{MAX_LEAN_ASSUMPTIONS} references"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Topic/Main.lean",
            declaration="t",
            assumptions=assumptions_65,
        )

    for bad_path in ("_root_/Init/Evil.lean", "_/Main.lean", "Topic/_.lean"):
        with pytest.raises(ValueError, match="invalid module segment"):
            LeanSpec(
                toolchain="leanprover/lean4:v4.36.0",
                role=LeanRole.CONTEXT,
                entrypoint=bad_path,
            )
    for bad_decl in ("_root_.claim", "_", "Topic._"):
        with pytest.raises(ValueError, match="declaration"):
            LeanSpec(
                toolchain="leanprover/lean4:v4.36.0",
                role=LeanRole.STATEMENT,
                entrypoint="Topic/Claim.lean",
                declaration=bad_decl,
            )

    max_lean_name = ("A" * (MAX_LEAN_FILENAME_BYTES - len(".lean"))) + ".lean"
    assert len(max_lean_name.encode("utf-8")) == MAX_LEAN_FILENAME_BYTES
    LeanSpec(
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.CONTEXT,
        entrypoint=f"Topic/{max_lean_name}",
    )
    with pytest.raises(ValueError, match=f"{MAX_LEAN_FILENAME_BYTES} UTF-8 bytes"):
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint=f"Topic/A{max_lean_name}",
        )


def test_validation_failure_scrubs_untrusted_paths_from_public_reason() -> None:
    secret_segment = "Topic/Bad-SecretToken123.lean"
    with pytest.raises(ValidationFailure) as seg_error:
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint=secret_segment,
        )
    assert "SecretToken123" not in seg_error.value.public_reason
    assert "invalid module segment" in seg_error.value.public_reason

    with pytest.raises(ValidationFailure) as root_error:
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint="iNiT/Leak.lean",
        )
    assert "iNiT" not in root_error.value.public_reason
    assert "reserved top-level module" in root_error.value.public_reason
    assert "case-insensitive" in root_error.value.public_reason

    with pytest.raises(ValidationFailure) as blank_dep_error:
        LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.CONTEXT,
            entrypoint="Topic/Defs.lean",
            dependencies=(ArtifactRef("   "),),
        )
    assert blank_dep_error.value.public_reason == "dependencies entries must not be blank"

    with pytest.raises(ValidationFailure) as collision_error:
        Contribution(
            kind=ContributionKind.REVIEW,
            title="Collision",
            body="",
            created_at=NOW,
            files=(
                SourceFile(path="SecretDir", content="x"),
                SourceFile(path="SecretDir/LeafSecret.txt", content="y"),
            ),
        )
    assert "SecretDir" not in collision_error.value.public_reason
    assert "LeafSecret" not in collision_error.value.public_reason
    assert "directory prefix" in collision_error.value.public_reason
