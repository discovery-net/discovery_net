"""Locate checkout assets and check Docker prerequisites before writing node state."""

from __future__ import annotations

import socket
import subprocess
from collections.abc import Callable
from pathlib import Path

from discovery_net.setup.interfaces import SetupError


def discover_packs_dir() -> Path | None:
    """Find the seed packs in the current checkout or the installed source tree."""
    return _find_asset(Path("seed/packs"), Path.is_dir)


def require_docker_compose(compose_file: Path | None) -> Path:
    """Check the Docker daemon and Compose v2 and return the selected Compose file."""
    path = (
        compose_file.resolve()
        if compose_file is not None
        else _find_asset(Path("deploy/docker/compose.yaml"), Path.is_file)
    )
    if path is None or not path.is_file():
        raise SetupError(
            f"Compose file {path or 'deploy/docker/compose.yaml'} was not found. "
            "Run from a repository checkout or pass --compose-file."
        )
    _probe(["docker", "info", "--format", "{{.ServerVersion}}"], "Docker daemon is not running")
    _probe(["docker", "compose", "version", "--short"], "Docker Compose v2 unavailable")
    return path


def require_free_rpc_port(port: int) -> None:
    """Reject a busy loopback port before creating a new peer."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as error:
            raise SetupError(
                f"RPC port {port} is unavailable. Choose another --rpc-port."
            ) from error


def _probe(command: list[str], failure: str) -> None:
    try:
        subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
    except FileNotFoundError as error:
        raise SetupError("Docker CLI not found. Install Docker Desktop or Engine.") from error
    except subprocess.TimeoutExpired as error:
        raise SetupError(f"{' '.join(command)} timed out") from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or str(error)).strip()
        raise SetupError(f"{failure}: {detail}") from error


def _find_asset(relative: Path, matches: Callable[[Path], bool]) -> Path | None:
    bases = (Path.cwd(), Path(__file__).resolve().parent)
    candidates = (parent / relative for base in bases for parent in (base, *base.parents))
    return next((path.resolve() for path in candidates if matches(path)), None)
