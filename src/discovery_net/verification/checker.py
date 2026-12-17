"""Typed checker responses and isolated request transport."""

from __future__ import annotations

import json
from pathlib import Path

from .artifacts import (
    _copy_regular_file_nofollow,
)
from .certificates import FailureKind, _VerificationFailure
from .certificates import _UnverifiableError as _UnverifiableError
from .compiler import Runtime


def decode(raw: bytes) -> dict[str, object]:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as error:
        raise _UnverifiableError("malformed checker response") from error
    if not isinstance(data, dict):
        raise _UnverifiableError("unexpected checker response")
    if (
        data.get("ok") is False
        and data.get("kind") == "rejected"
        and isinstance(data.get("reason"), str)
    ):
        raise _VerificationFailure(data["reason"][:512])
    if data.get("ok") is False and data.get("kind") == "budget":
        raise _UnverifiableError("kernel budget exhausted", FailureKind.BUDGET_EXHAUSTED)
    axioms = data.get("axioms")
    if (
        data.get("ok") is not True
        or not isinstance(axioms, list)
        or not all(isinstance(a, str) for a in axioms)
    ):
        raise _UnverifiableError("incomplete checker response")
    return data


def check(runtime: Runtime, work_dir: Path, payload: dict[str, object]) -> dict[str, object]:
    tool = runtime.tool
    request = work_dir / "request.json"
    with runtime.scratch() as scratch:
        work = Path(scratch).resolve()
        response = work / "response.json"
        seal = payload.get("sealed_out_path")
        if seal:
            payload["sealed_out_path"] = str(work / "sealed.olean")
        request.write_text(
            json.dumps(
                dict(
                    payload,
                    response_path=str(response),
                    mathlib=bool(tool.mathlib),
                    max_heartbeats=runtime.limits.checker_max_heartbeats,
                )
            )
        )
        args = (
            (str(tool.checker_executable),)
            if tool.checker_executable
            else (tool.lean_exe, "--run", str(tool.checker_runner))
        )
        runtime.execute(
            (*args, str(request)),
            work,
            work_dir,
            (tool.checker_dir, work_dir.parent / "trusted_oleans"),
            (tool.libdir, tool.checker_dir, *tool.library_paths),
            "running kernel checker",
        )
        copy = work_dir / "response.json"
        try:
            _copy_regular_file_nofollow(
                response,
                copy,
                root_dir=work,
                rel_path="response",
                cap=runtime.limits.response_bytes,
            )
        except _VerificationFailure as error:
            raise _UnverifiableError("invalid checker response") from error
        result = decode(copy.read_bytes())
        if seal:
            _copy_regular_file_nofollow(
                work / "sealed.olean",
                Path(str(seal)),
                root_dir=work,
                rel_path="sealed",
                cap=runtime.limits.max_olean_bytes,
            )
        return result
