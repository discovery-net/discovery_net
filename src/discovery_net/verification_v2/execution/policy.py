"""Fixed Linux fixture profile. No command, submission, path grants, or trust switch."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

MIB = 1 << 20
MEMORY = 64 * MIB
PIDS = 12
CPU_USEC = 500_000
WALL_SECONDS = 3.0
CLEANUP_SECONDS = 2.0
FILE_BYTES = MIB
SCRATCH_BYTES = 8 * MIB
INODES = 128
OUTPUT_BYTES = 64 * 1024
RETAIN_BYTES = 512
RESPONSE_BYTES = 4096
BWRAP = "/usr/bin/bwrap"


class Role(StrEnum):
    COMPILER = "compiler"
    CHECKER = "checker"


class Fixture(StrEnum):
    ISOLATION = "isolation"
    OUTPUT = "output"
    CPU = "cpu"
    MEMORY = "memory"
    PIDS = "pids"
    FILE = "file"
    SPACE = "space"
    INODES = "inodes"
    SLEEP = "sleep"
    FIFO = "fifo"
    MISSING = "missing"


class Stop(StrEnum):
    COMPLETED = "fixture_completed"
    UNAVAILABLE = "sandbox_unavailable"
    QUARANTINED = "cleanup_unconfirmed"
    CANCELLED = "cancelled"
    DEADLINE = "deadline"
    OUTPUT = "output_limit"
    CPU = "cpu_limit"
    MEMORY = "memory_limit"
    PIDS = "pid_limit"
    FILE = "file_size_limit"
    SPACE = "scratch_bytes"
    INODES = "scratch_inodes"
    INVALID = "invalid_output"


@dataclass(frozen=True, slots=True)
class Installation:
    """Trusted operator provisioning, never supplied by a verification request."""

    delegation: Path
    scratch: Path
    probe: Path
    probe_sha256: str


@dataclass(frozen=True, slots=True)
class Observation:
    """Diagnostics from the trusted supervisor. Never evidence of a Lean result."""

    stop: Stop
    cpu_usec: int = 0
    total_output: int = 0
    stdout: bytes = b""
    stderr: bytes = b""
