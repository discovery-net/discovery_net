"""Host environment preflight probing for ``discovery-net init``.

Inspects Docker, Docker Compose, optional host ``cometbft``, offline Lean 4
version via ``discovery_net.verification.lean.build_discovery_env``, free disk
space, local TCP ports, and upward repository discovery for ``seed/packs`` and
``localnet/compose.yaml``.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification.lean import DEFAULT_MATHLIB_VERSION, build_discovery_env

_PROBE_TIMEOUT_SECONDS: Final[float] = 5.0
_DEFAULT_RPC_PORT: Final[int] = 26657
_DEFAULT_INSPECTOR_PORT: Final[int] = 8765


@dataclass(frozen=True, slots=True)
class ToolStatus:
    """Availability and short human-readable diagnostic for one host tool."""

    available: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class _DiscoveredPaths:
    repo_root: Path | None
    packs_dir: Path | None
    compose_file: Path | None


@dataclass(frozen=True, slots=True)
class EnvironmentReport:
    """Snapshot of local tooling, resources, ports, and discovered repo assets."""

    docker: ToolStatus
    docker_compose: ToolStatus
    cometbft: ToolStatus
    lean: ToolStatus
    free_disk_bytes: int
    rpc_port_available: bool
    inspector_port_available: bool
    packs_dir: Path | None
    compose_file: Path | None
    repo_root: Path | None


def is_port_available(host: str, port: int) -> bool:
    """Return ``True`` when ``(host, port)`` can be bound for TCP listening."""
    if port < 1 or port > 65535:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def find_available_port(
    start_port: int,
    *,
    host: str = "127.0.0.1",
    max_attempts: int = 100,
) -> int:
    """Return the first bindable TCP port starting at ``start_port``."""
    for offset in range(max_attempts):
        candidate = start_port + offset
        if candidate > 65535:
            break
        if is_port_available(host, candidate):
            return candidate
    return start_port


def probe_environment(
    *,
    start_dir: Path | None = None,
    packs_dir: Path | None = None,
    compose_file: Path | None = None,
    rpc_port: int = _DEFAULT_RPC_PORT,
    inspector_port: int = _DEFAULT_INSPECTOR_PORT,
) -> EnvironmentReport:
    """Collect a read-only preflight report for interactive or non-interactive setup."""
    base_dir = (start_dir or Path.cwd()).resolve()
    paths = _discover_repo_paths(
        start_dir=base_dir,
        packs_dir=packs_dir,
        compose_file=compose_file,
    )
    return EnvironmentReport(
        docker=_probe_docker(),
        docker_compose=_probe_docker_compose(),
        cometbft=_probe_cometbft(),
        lean=_probe_lean_offline(),
        free_disk_bytes=_free_disk_bytes(base_dir),
        rpc_port_available=is_port_available("127.0.0.1", rpc_port),
        inspector_port_available=is_port_available("127.0.0.1", inspector_port),
        packs_dir=paths.packs_dir,
        compose_file=paths.compose_file,
        repo_root=paths.repo_root,
    )


def _run_probe(command: list[str], *, env: dict[str, str] | None = None) -> ToolStatus:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=_PROBE_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except FileNotFoundError:
        return ToolStatus(available=False, detail=f"{command[0]} not found on PATH")
    except subprocess.TimeoutExpired:
        return ToolStatus(available=False, detail=f"{command[0]} timed out")
    except OSError as error:
        return ToolStatus(available=False, detail=str(error))

    stdout = completed.stdout.strip().splitlines()
    stderr = completed.stderr.strip().splitlines()
    if completed.returncode == 0:
        return ToolStatus(available=True, detail=stdout[0] if stdout else "ready")
    detail = stderr[0] if stderr else (stdout[0] if stdout else f"exit code {completed.returncode}")
    return ToolStatus(available=False, detail=detail)


def _probe_docker() -> ToolStatus:
    if shutil.which("docker") is None:
        return ToolStatus(available=False, detail="docker CLI not found on PATH")
    return _run_probe(["docker", "info", "--format", "{{.ServerVersion}}"])


def _probe_docker_compose() -> ToolStatus:
    if shutil.which("docker") is None:
        return ToolStatus(available=False, detail="docker CLI not found on PATH")
    return _run_probe(["docker", "compose", "version", "--short"])


def _probe_cometbft() -> ToolStatus:
    if shutil.which("cometbft") is None:
        return ToolStatus(available=False, detail="not installed (not needed for Docker localnet)")
    return _run_probe(["cometbft", "version"])


def _probe_lean_offline() -> ToolStatus:
    lean_bin = shutil.which("lean")
    if lean_bin is None:
        return ToolStatus(
            available=False,
            detail=f"optional — install Lean {DEFAULT_MATHLIB_VERSION} for verification",
        )
    with tempfile.TemporaryDirectory(prefix="dn-lean-probe-") as tmp:
        env = build_discovery_env(Path(tmp))
        status = _run_probe([lean_bin, "--version"], env=env)
    if not status.available:
        return ToolStatus(available=False, detail=f"offline probe failed: {status.detail}")
    pinned = DEFAULT_MATHLIB_VERSION.lstrip("v")
    if pinned in status.detail:
        return ToolStatus(
            available=True, detail=f"{status.detail} (matches {DEFAULT_MATHLIB_VERSION})"
        )
    return ToolStatus(
        available=True,
        detail=f"{status.detail} (pinned target is {DEFAULT_MATHLIB_VERSION})",
    )


def _free_disk_bytes(path: Path) -> int:
    candidate = path
    while not candidate.exists() and candidate.parent != candidate:
        candidate = candidate.parent
    try:
        return shutil.disk_usage(candidate).free
    except OSError:
        return 0


def _search_upward(origin: Path, relative: Path, *, want_dir: bool) -> Path | None:
    for directory in (origin, *origin.parents):
        candidate = directory / relative
        if want_dir and candidate.is_dir():
            return candidate.resolve()
        if not want_dir and candidate.is_file():
            return candidate.resolve()
    return None


def discover_packs_dir(start_dir: Path | None = None) -> Path | None:
    """Locate ``seed/packs`` upward from ``start_dir`` (default CWD) or the package root."""
    base_dir = (start_dir or Path.cwd()).resolve()
    package_origin = Path(__file__).resolve().parent
    return _search_upward(base_dir, Path("seed/packs"), want_dir=True) or _search_upward(
        package_origin, Path("seed/packs"), want_dir=True
    )


def docker_unavailability_reasons(
    env: EnvironmentReport,
    compose_file: Path | None,
    *,
    include_recheck_hint: bool = True,
) -> tuple[str, ...]:
    """Return concrete, actionable diagnostics explaining why Docker localnet cannot launch."""
    recheck = ", then press Re-check." if include_recheck_hint else "."
    reasons: list[str] = []
    cli_missing = False
    if not env.docker.available:
        detail = env.docker.detail.strip()
        if "not found" in detail.lower():
            cli_missing = True
            reasons.append(
                f"Docker CLI not found ({detail}) — install Docker Desktop / Engine{recheck}"
            )
        else:
            suffix = f" ({detail})" if detail else ""
            reasons.append(
                f"Docker daemon is not running{suffix} — "
                f"start Docker Desktop (or `systemctl start docker`){recheck}"
            )
    if not cli_missing and not env.docker_compose.available:
        detail = env.docker_compose.detail.strip()
        suffix = f" ({detail})" if detail else ""
        reasons.append(
            f"Docker Compose v2 unavailable{suffix} — install Docker Compose v2{recheck}"
        )
    if compose_file is None or not compose_file.is_file():
        reasons.append(
            "localnet/compose.yaml was not found — "
            "run from a repository checkout or pass `--compose-file`."
        )
    return tuple(reasons)


def _discover_repo_paths(
    *,
    start_dir: Path,
    packs_dir: Path | None,
    compose_file: Path | None,
) -> _DiscoveredPaths:
    package_origin = Path(__file__).resolve().parent
    resolved_packs = packs_dir.resolve() if packs_dir is not None else discover_packs_dir(start_dir)
    resolved_compose = (
        compose_file.resolve()
        if compose_file is not None
        else _search_upward(start_dir, Path("localnet/compose.yaml"), want_dir=False)
        or _search_upward(package_origin, Path("localnet/compose.yaml"), want_dir=False)
    )
    repo_root: Path | None = None
    if resolved_compose is not None and resolved_compose.parent.name == "localnet":
        repo_root = resolved_compose.parent.parent
    elif resolved_packs is not None and resolved_packs.parent.name == "seed":
        repo_root = resolved_packs.parent.parent
    return _DiscoveredPaths(
        repo_root=repo_root,
        packs_dir=resolved_packs,
        compose_file=resolved_compose,
    )
