"""Immutable role-specific execution plans for Lean compilation, checking, and probes."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from discovery_net.verification.certificates import ResourcePolicy, require_positive_float
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
)
from discovery_net.verification.sandbox import SandboxPaths, wrap_with_os_sandbox
from discovery_net.verification.workspace import CheckerWorkspace, CompilationWorkspace

if TYPE_CHECKING:
    from discovery_net.verification.toolchain import CheckerRuntime, ToolchainPaths


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionPlan:
    """Resolved immutable execution configuration for one Lean or checker subprocess."""

    cwd: Path
    search_paths: tuple[Path, ...]
    home: Path
    temporary: Path | None
    shared_lib_dir: Path | None
    sandbox: SandboxPaths | None
    policy: ResourcePolicy
    mathlib_configured: bool
    failure_is_unverifiable: bool
    timeout_override: float | None = None
    redact_paths: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if self.timeout_override is not None:
            validated = require_positive_float(self.timeout_override, "timeout_override")
            object.__setattr__(self, "timeout_override", validated)

    @property
    def effective_timeout_seconds(self) -> float:
        """Return the per-subprocess timeout, honoring an explicit attempt override."""
        if self.timeout_override is not None:
            return self.timeout_override
        return self.policy.timeout_seconds

    def build_env(self) -> dict[str, str]:
        """Construct the minimal deterministic subprocess environment for this plan."""
        return clean_subprocess_env(
            lean_path=os.pathsep.join(map(str, self.search_paths)),
            home_dir=self.home,
            shared_lib_dir=self.shared_lib_dir,
            tmp_dir=self.temporary,
        )

    def to_process_request(
        self,
        args: tuple[str, ...],
        *,
        label: str,
        deadline: float | None = None,
    ) -> ProcessRunRequest:
        """Build a `ProcessRunRequest` enforcing sandbox wrapping, env, and limits."""
        command = (
            wrap_with_os_sandbox(
                args,
                paths=self.sandbox,
                allow_unsandboxed=self.policy.allow_unsandboxed,
            )
            if self.sandbox is not None
            else args
        )
        return ProcessRunRequest(
            args=command,
            cwd=self.cwd,
            env=self.build_env(),
            label=label,
            timeout_seconds=self.effective_timeout_seconds,
            deadline=deadline,
            failure_is_unverifiable=self.failure_is_unverifiable,
            mathlib_configured=self.mathlib_configured,
            redact_paths=self.redact_paths,
        )

    @classmethod
    def for_compilation(
        cls,
        *,
        workspace: CompilationWorkspace,
        toolchain: ToolchainPaths,
        policy: ResourcePolicy,
        timeout_override: float | None = None,
    ) -> ExecutionPlan:
        """Build a sandboxed execution plan for untrusted Lean artifact compilation.

        Preserves exact Lean search precedence (`libdir`, pinned Mathlib, read-only
        dependencies, then untrusted output) while granting write access strictly to
        `workspace.work` and keeping `workspace.sources` and `workspace.dependencies`
        read-only and separate from import eligibility.
        """
        return cls(
            cwd=workspace.work,
            search_paths=(
                toolchain.libdir,
                *toolchain.library_paths,
                workspace.dependencies,
                workspace.output,
            ),
            home=workspace.home,
            temporary=workspace.temporary,
            shared_lib_dir=None,
            sandbox=SandboxPaths(
                writable_dir=workspace.work,
                ro_deps_dir=workspace.dependencies,
                sysroot=toolchain.sysroot,
                library_paths=toolchain.library_paths,
                extra_ro_paths=(workspace.sources,),
            ),
            policy=policy,
            mathlib_configured=toolchain.mathlib.is_configured,
            failure_is_unverifiable=False,
            timeout_override=timeout_override,
            redact_paths=(workspace.root,),
        )

    @classmethod
    def for_checker(
        cls,
        *,
        checker_ws: CheckerWorkspace,
        toolchain: ToolchainPaths,
        runtime: CheckerRuntime,
        policy: ResourcePolicy,
        timeout_override: float | None = None,
    ) -> ExecutionPlan:
        """Build an execution plan for the trusted Lean kernel checker.

        Preserves trusted checker search precedence (`libdir`, `checker_dir`, pinned
        Mathlib) and shared library lookup without mixing untrusted source directories.
        """
        return cls(
            cwd=runtime.checker_dir,
            search_paths=(
                toolchain.libdir,
                runtime.checker_dir,
                *toolchain.library_paths,
            ),
            home=checker_ws.home,
            temporary=checker_ws.temporary,
            shared_lib_dir=toolchain.libdir,
            sandbox=None,
            policy=policy,
            mathlib_configured=toolchain.mathlib.is_configured,
            failure_is_unverifiable=True,
            timeout_override=timeout_override,
            redact_paths=(checker_ws.root, runtime.checker_dir),
        )

    @classmethod
    def for_sandbox_probe(
        cls,
        *,
        workspace: CompilationWorkspace,
        sysroot: Path,
        libdir: Path,
        policy: ResourcePolicy,
        timeout_seconds: float = 15.0,
    ) -> ExecutionPlan:
        """Build an execution plan for probing OS sandbox controls before untrusted runs."""
        return cls(
            cwd=workspace.work,
            search_paths=(libdir,),
            home=workspace.home,
            temporary=workspace.temporary,
            shared_lib_dir=None,
            sandbox=SandboxPaths(
                writable_dir=workspace.work,
                ro_deps_dir=workspace.dependencies,
                sysroot=sysroot,
                extra_ro_paths=(workspace.sources,),
            ),
            policy=policy,
            mathlib_configured=False,
            failure_is_unverifiable=True,
            timeout_override=timeout_seconds,
            redact_paths=(workspace.root,),
        )


def run_planned_process(
    args: tuple[str, ...],
    plan: ExecutionPlan,
    *,
    label: str,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Execute `args` using `plan`'s resolved sandbox, environment, and resource limits."""
    request = plan.to_process_request(args, label=label, deadline=deadline)
    return run_lean_process(request, clock=clock)
