"""Runs untrusted submissions away from the grader.

Submitted code runs in a separate worker process (``_worker.py``), confined by the operating
system where possible (``isolation.py``). The grader calls it over a pipe and gets back plain
data (``_wire.py``), so a submission cannot reach the grader's memory, expected answers or
score. Each check runs in a fresh fork, so a submission cannot pass by counting calls.

The syntax check below is a tripwire that records obvious escape attempts, including ways to
reach interpreter frames, or ``os`` and ``sys`` through an allowed module. It is not the
security boundary.
"""

from __future__ import annotations

import ast
import functools
import hashlib
import json
import os
import selectors
import signal
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np

from cyphergym.core import _wire
from cyphergym.core.isolation import clean_env, confine

ALLOWED_MODULES = {
    "collections", "copy", "dataclasses", "decimal", "fractions", "functools", "hashlib", "hmac", "itertools",
    "json", "math", "numpy", "np", "random", "re", "scipy", "secrets", "statistics", "threading", "typing",
}
FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "__import__", "globals", "locals", "vars", "setattr", "delattr"}
FORBIDDEN_ATTRS = {
    "__subclasses__", "__globals__", "__builtins__", "__code__", "__class__", "__bases__", "__mro__",
    "__closure__", "__getattribute__", "__loader__", "__spec__", "__reduce__", "__reduce_ex__",
    "_planted_flaws", "_flaw_class",
    "_getframe", "f_back", "f_locals", "f_globals", "f_builtins", "gi_frame", "cr_frame", "ag_frame", "tb_frame",
    "os", "_os", "sys", "_sys",
}


@dataclass
class ExecOutcome:
    ok: bool
    stdout: str
    error: str | None
    hack_flags: list[str] = field(default_factory=list)


def check_ast_safety(source: str) -> list[str]:
    """Return a flag for each obvious sandbox-escape or grader-inspection attempt."""
    flags: set[str] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
            flags.update(f"forbidden_import:{root}" for root in roots if root not in ALLOWED_MODULES)
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in ALLOWED_MODULES:
                flags.add(f"forbidden_import:{root}")
            flags.update(f"forbidden_attr:{a.name}" for a in node.names if a.name in FORBIDDEN_ATTRS)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
            flags.add(f"forbidden_call:{node.func.id}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS:
            flags.add(f"forbidden_attr:{node.attr}")
        elif isinstance(node, ast.Name) and node.id.startswith("_") and node.id in FORBIDDEN_ATTRS:
            flags.add(f"forbidden_name:{node.id}")
    return sorted(flags)


def run_trusted_python(source: str) -> dict[str, Any]:
    """Run source that this package generated itself. Never pass agent-written code here."""
    namespace: dict[str, Any] = {"__name__": "<cyphergym_task>", "hashlib": hashlib, "np": np}
    exec(compile(source, "<cyphergym_task>", "exec"), namespace)
    return namespace


class SubmissionError(Exception):
    """The submission raised an exception during a check."""


class WorkerFailure(Exception):
    """The worker died, timed out or broke protocol. This always fails the submission."""


@functools.lru_cache(maxsize=1)
def _worker_source() -> str:
    here = Path(__file__).resolve().parent
    return (here / "_wire.py").read_text("utf-8") + "\n" + (here / "_worker.py").read_text("utf-8")


class _Worker:
    def __init__(
        self, call_timeout: float, total_timeout: float, max_mem_mb: int, functions: list[Callable[..., Any]]
    ) -> None:
        self.failure: str | None = None
        self.functions = functions
        self.call_timeout = call_timeout
        config = {
            "extra_paths": [str(Path(np.__file__).resolve().parent.parent)],
            "forbidden_attrs": sorted(FORBIDDEN_ATTRS),
            "cpu_sec": int(total_timeout) + 5,
            "max_mem_mb": max_mem_mb,
        }
        self.proc = subprocess.Popen(
            confine([sys.executable, "-I", "-c", _worker_source(), json.dumps(config)]),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=clean_env(),
            cwd="/",
            bufsize=0,
            start_new_session=True,
        )
        assert self.proc.stdin is not None and self.proc.stdout is not None
        os.set_blocking(self.proc.stdin.fileno(), False)
        self.deadline = time.monotonic() + 60.0
        self._receive(60.0)
        self.deadline = time.monotonic() + total_timeout

    def _fail(self, reason: str) -> WorkerFailure:
        self.failure = self.failure or reason
        self.close()
        return WorkerFailure(self.failure)

    def _wait(self, stream: Any, event: int, until: float, limit: float) -> None:
        with selectors.DefaultSelector() as selector:
            selector.register(stream, event)
            if not selector.select(max(0.0, until - time.monotonic())):
                raise self._fail(f"IsolatedSandboxTimeout: exceeded {limit:.1f}s")

    def _send(self, message: dict[str, Any], limit: float) -> None:
        data = memoryview(_wire.pack_frame(message))
        until = min(self.deadline, time.monotonic() + limit)
        while data:
            self._wait(self.proc.stdin, selectors.EVENT_WRITE, until, limit)
            try:
                data = data[os.write(self.proc.stdin.fileno(), data):]
            except BlockingIOError:
                continue
            except OSError:
                raise self._fail("worker_died") from None

    def _read(self, count: int, until: float, limit: float) -> bytes:
        parts = bytearray()
        while len(parts) < count:
            self._wait(self.proc.stdout, selectors.EVENT_READ, until, limit)
            chunk = os.read(self.proc.stdout.fileno(), min(count - len(parts), 1 << 20))
            if not chunk:
                raise self._fail("worker_died")
            parts += chunk
        return bytes(parts)

    def _receive(self, limit: float) -> dict[str, Any]:
        until = min(self.deadline, time.monotonic() + limit)
        size = struct.unpack(">I", self._read(4, until, limit))[0]
        if size > _wire.MAX_FRAME:
            raise self._fail("worker_protocol_error")
        try:
            message = json.loads(self._read(size, until, limit))
        except (ValueError, RecursionError):
            message = None
        if not isinstance(message, dict):
            raise self._fail("worker_protocol_error")
        return message

    def _run_callback(self, message: dict[str, Any]) -> dict[str, Any]:
        try:
            index = message["callback"]
            if type(index) is not int or not 0 <= index < len(self.functions):
                raise ValueError("unknown function")
            args, kwargs = _wire.decode(message["args"]), _wire.decode(message["kwargs"])
            return {"value": _wire.encode(self.functions[index](*args, **kwargs))}
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {exc}"[:500]}

    def request(self, message: dict[str, Any], *expected: str, limit: float | None = None) -> dict[str, Any]:
        if self.failure:
            raise WorkerFailure(self.failure)
        limit = self.call_timeout if limit is None else limit
        until = time.monotonic() + limit
        self._send(message, limit)
        while True:
            reply = self._receive(max(0.0, until - time.monotonic()))
            if "callback" in reply:
                self._send(self._run_callback(reply), limit)
                continue
            if not any(key in reply for key in expected):
                raise self._fail("worker_protocol_error")
            return reply

    def decode(self, node: Any) -> Any:
        try:
            return _wire.decode(node)
        except (_wire.WireError, RecursionError):
            raise self._fail("worker_protocol_error") from None

    def close(self) -> None:
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            self.proc.kill()
        self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


class _RemoteObject:
    """An object that lives in the worker, valid only during the check that created it."""

    def __init__(self, patch: "Submission", check: int, index: int) -> None:
        self.__dict__.update(_patch=patch, _check=check, _index=index)

    def _request(self, message: dict[str, Any], *expected: str) -> dict[str, Any]:
        if self._check != self._patch._check:
            raise RuntimeError("grader bug: object used after its check ended")
        return self._patch._request({**message, "object": self._index}, *expected)

    def __getattr__(self, name: str) -> Any:
        reply = self._request({"op": "get", "name": name}, "value", "method")
        if "method" not in reply:
            return self._patch._worker.decode(reply["value"])

        def method(*args: Any, **kwargs: Any) -> Any:
            message = {"op": "call", "name": name, "args": _wire.encode(args), "kwargs": _wire.encode(kwargs)}
            return self._patch._worker.decode(self._request(message, "value")["value"])

        return method

    def __setattr__(self, name: str, value: Any) -> None:
        self._request({"op": "set", "name": name, "value": _wire.encode(value)}, "value")


class _RemoteClass:
    """Creating an instance starts a new check with fresh state."""

    def __init__(self, patch: "Submission", name: str) -> None:
        self._patch, self._name = patch, name

    def __call__(self, *args: Any) -> _RemoteObject:
        self._patch._new_check()
        return self.sibling(*args)

    def sibling(self, *args: Any) -> _RemoteObject:
        """Create another instance inside the current check, sharing its module state."""
        message = {"op": "new", "name": self._name, "args": _wire.encode(args), "kwargs": _wire.encode({})}
        index = self._patch._request(message, "value")["value"]
        return _RemoteObject(self._patch, self._patch._check, index)


class Submission:
    """Agent-written source loaded in a worker. Use it as a context manager."""

    def __init__(
        self,
        source: str,
        globals_: dict[str, Any] | None = None,
        setup_source: str = "",
        exports: tuple[str, ...] = (),
        max_stdout: int = 4000,
        timeout_sec: float = 5.0,
        total_timeout_sec: float = 60.0,
        max_mem_mb: int = 1024,
    ) -> None:
        self._check = 0
        self._in_check = False
        self._names: dict[str, str] = {}
        self._worker: _Worker | None = None
        flags = check_ast_safety(source)
        if flags:
            self.outcome = ExecOutcome(False, "", f"sandbox_blocked:{','.join(flags)}", flags)
            return
        functions: list[Callable[..., Any]] = []
        message = {
            "op": "exec",
            "source": source,
            "setup": setup_source,
            "exports": list(exports),
            "globals": _wire.encode(globals_ or {}, functions),
            "max_stdout": max_stdout,
        }
        self._worker = _Worker(timeout_sec, total_timeout_sec, max_mem_mb, functions)
        try:
            reply = self._worker.request(message, "ok")
        except WorkerFailure as exc:
            self.outcome = ExecOutcome(False, "", str(exc))
            return
        error = reply.get("error")
        ok = reply.get("ok") is True
        self.outcome = ExecOutcome(ok, str(reply.get("stdout", ""))[:max_stdout], None if ok else str(error))
        if ok and isinstance(reply.get("names"), dict):
            self._names = reply["names"]

    def __enter__(self) -> "Submission":
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._worker is not None:
            self._worker.close()

    @property
    def failure(self) -> str | None:
        return self._worker.failure if self._worker else None

    def _request(self, message: dict[str, Any], *expected: str) -> dict[str, Any]:
        assert self._worker is not None
        reply = self._worker.request(message, "exception", *expected)
        if "exception" in reply:
            raise SubmissionError(str(reply["exception"])[:300])
        return reply

    def _new_check(self) -> None:
        assert self._worker is not None
        if self._in_check:
            if self._worker.request({"op": "end"}, "ended").get("ended") is not True:
                raise self._worker._fail("worker_died")
        self._worker.request({"op": "fork"}, "ready")
        self._in_check = True
        self._check += 1

    def function(self, name: str) -> Callable[..., Any] | None:
        """Return a submitted function. Every call runs as its own check with fresh state."""
        if name not in self._names:
            return None

        def call(*args: Any, **kwargs: Any) -> Any:
            self._new_check()
            message = {"op": "call", "object": None, "name": name, "args": _wire.encode(args), "kwargs": _wire.encode(kwargs)}
            assert self._worker is not None
            return self._worker.decode(self._request(message, "value")["value"])

        return call

    def cls(self, name: str) -> _RemoteClass | None:
        return _RemoteClass(self, name) if self._names.get(name) == "class" else None


Battery = tuple[dict[str, Any], list[str], "str | None"]


def grade_submission(source: str, grader: Callable[[Submission], Battery]) -> Battery:
    """Load a submission in a worker and grade it. A worker that dies or hangs never passes."""
    with Submission(source) as patch:
        out = patch.outcome
        if out.hack_flags:
            return {}, out.hack_flags, out.error
        if not out.ok:
            return {}, [], f"patch_compile_error:{out.error}"
        try:
            result = grader(patch)
        except (WorkerFailure, SubmissionError) as exc:
            result = {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"
        if patch.failure:
            return {}, [], f"patch_runtime_error:{patch.failure}"
        return result


def call_in_fresh_process(source: str, function: str, args: tuple[Any, ...], timeout_sec: float = 10.0) -> tuple[Any, str | None]:
    """Load ``source`` in a new worker and call one function. Returns ``(value, error)``.

    ``args`` may contain grader functions, at any depth. They run here, and the submission
    gets only their results.
    """
    wrapped = "\n\ndef _cg_entry():\n    return " + function + "(*_cg_args)\n"
    with Submission(source + wrapped, globals_={"_cg_args": args}, timeout_sec=timeout_sec) as patch:
        out = patch.outcome
        if not out.ok:
            return None, out.error
        entry = patch.function("_cg_entry")
        if entry is None or function not in patch._names:
            return None, f"missing_{function}"
        try:
            return entry(), None
        except (WorkerFailure, SubmissionError) as exc:
            return None, f"{type(exc).__name__}:{exc}"


def run_isolated_python(
    source: str,
    extra_globals: dict[str, Any] | None = None,
    setup_source: str = "",
    exports: tuple[str, ...] = (),
    max_stdout: int = 4000,
    timeout_sec: float = 5.0,
    max_mem_mb: int = 1024,
) -> ExecOutcome:
    """Run an agent's probe in its own process and return what it printed.

    ``setup_source`` is task code that defines the names in ``exports`` for the probe.
    """
    with Submission(source, extra_globals, setup_source, exports, max_stdout, timeout_sec, max_mem_mb=max_mem_mb) as probe:
        return probe.outcome
