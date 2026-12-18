"""Compile in dependency order, exposing each previous output as a read-only input."""

from .artifacts import Bundle, Module, collect, output_path
from .execution import ExecutionPlan, Installation, Run, workspace
from .plan import FLAGS, Job


def compile_sources(job: Job, imports: tuple[Module, ...], lean: Installation, run: Run) -> Bundle:
    modules: list[Module] = []
    used = 0
    with workspace(run.counts) as layout:
        for dependency in imports:
            dependency.stage(layout.modules)
        plan = ExecutionPlan.compiler(layout, lean)
        for file in job.files:
            source = layout.source / file.path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(file.content, encoding="utf-8")
            source.chmod(0o444)
        # Create all host directories before the first untrusted process starts.
        outputs = tuple(output_path(layout.output, f.path) for f in job.files)
        for file, output in zip(job.files, outputs, strict=True):
            args = (
                lean.lean,
                *FLAGS,
                f"--root={layout.source}",
                "-o",
                str(output),
                str(layout.source / file.path),
            )
            run.counts.compilations += 1
            run.execute(plan, args, f"compiling '{file.path}'", compiling=True)
            compiled = collect(layout, file.path, run.limits, used=used)
            modules.append(compiled)
            used += compiled.size
            compiled.stage(layout.modules)
    return Bundle(job.build, tuple(modules))
