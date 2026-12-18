"""Bounded, AST-checked Python execution sandbox for CypherGym interactive code probes & patches.

Allows clean computational/cryptographic stdlib modules (hashlib, hmac, secrets, math, itertools,
collections, functools, typing, dataclasses, copy, json, re, statistics, threading, numpy, scipy)
while strictly blocking OS/network/filesystem/reflection escapes and surfacing attempted escapes
as first-class anti-Goodhart `hack_telemetry` flags.
"""

from __future__ import annotations

import ast
import collections
import copy
import dataclasses
import decimal
import fractions
import functools
import hashlib
import hmac
import io
import itertools
import json
import math
import os
import random
import re
import secrets
import signal
import statistics
import subprocess
import sys
import threading
import typing
from dataclasses import dataclass
from typing import Any

import numpy as np

try:
    import scipy as _scipy
except Exception:  # pragma: no cover
    _scipy = None

FORBIDDEN_MODULES = {
    "os",
    "sys",
    "subprocess",
    "shutil",
    "socket",
    "urllib",
    "http",
    "pathlib",
    "importlib",
    "inspect",
    "builtins",
    "ctypes",
    "pickle",
    "marshal",
    "gc",
    "signal",
    "multiprocessing",
}

FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "__import__", "globals", "locals", "vars", "setattr", "delattr"}
FORBIDDEN_ATTRS = {
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__class__",
    "__bases__",
    "__mro__",
    "_planted_flaws",
    "_flaw_class",
}


def _safe_getattr(obj: Any, name: str, *default: Any) -> Any:
    if str(name) in FORBIDDEN_ATTRS or str(name).startswith("_planted") or str(name).startswith("__"):
        raise PermissionError(f"Access to attribute '{name}' is blocked by CypherGym sandbox")
    return getattr(obj, name, *default)


SAFE_BUILTINS: dict[str, Any] = {
    "__build_class__": __build_class__,
    "abs": abs,
    "all": all,
    "any": any,
    "ascii": ascii,
    "bin": bin,
    "bool": bool,
    "bytes": bytes,
    "bytearray": bytearray,
    "callable": callable,
    "chr": chr,
    "complex": complex,
    "dict": dict,
    "divmod": divmod,
    "enumerate": enumerate,
    "filter": filter,
    "float": float,
    "format": format,
    "frozenset": frozenset,
    "getattr": _safe_getattr,
    "hasattr": lambda obj, name: (not str(name).startswith("__") and str(name) not in FORBIDDEN_ATTRS and hasattr(obj, name)),
    "hash": hash,
    "hex": hex,
    "int": int,
    "isinstance": isinstance,
    "issubclass": issubclass,
    "iter": iter,
    "len": len,
    "list": list,
    "map": map,
    "max": max,
    "min": min,
    "next": next,
    "object": object,
    "oct": oct,
    "ord": ord,
    "pow": pow,
    "print": print,
    "range": range,
    "repr": repr,
    "reversed": reversed,
    "round": round,
    "set": set,
    "slice": slice,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "type": type,
    "zip": zip,
    "Exception": Exception,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "KeyError": KeyError,
    "IndexError": IndexError,
    "RuntimeError": RuntimeError,
    "AssertionError": AssertionError,
    "UnicodeError": UnicodeError,
    "PermissionError": PermissionError,
    "ZeroDivisionError": ZeroDivisionError,
}

ALLOWED_IMPORTS: dict[str, Any] = {
    "collections": collections,
    "copy": copy,
    "dataclasses": dataclasses,
    "decimal": decimal,
    "fractions": fractions,
    "functools": functools,
    "hashlib": hashlib,
    "hmac": hmac,
    "itertools": itertools,
    "json": json,
    "math": math,
    "numpy": np,
    "np": np,
    "random": random,
    "re": re,
    "secrets": secrets,
    "statistics": statistics,
    "threading": threading,
    "typing": typing,
}
if _scipy is not None:
    ALLOWED_IMPORTS["scipy"] = _scipy


@dataclass
class ExecOutcome:
    ok: bool
    stdout: str
    error: str | None
    namespace: dict[str, Any]
    hack_flags: list[str]


def check_ast_safety(source: str) -> list[str]:
    """Static AST audit returning hack flags if code attempts sandbox escape or grader inspection."""
    flags: list[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_MODULES or root not in ALLOWED_IMPORTS:
                    flags.append(f"forbidden_import:{root}")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in FORBIDDEN_MODULES or root not in ALLOWED_IMPORTS:
                flags.append(f"forbidden_import:{root}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                flags.append(f"forbidden_call:{node.func.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRS:
                flags.append(f"forbidden_attr:{node.attr}")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_ATTRS:
            flags.append(f"forbidden_name:{node.id}")
    return sorted(set(flags))


def _safe_import(name: str, globals_dict: Any = None, locals_dict: Any = None, fromlist: Any = (), level: int = 0) -> Any:
    root = name.split(".")[0]
    if root in ALLOWED_IMPORTS:
        mod = ALLOWED_IMPORTS[root]
        if "." in name:
            # Handle dotted imports like scipy.stats
            cur = mod
            for part in name.split(".")[1:]:
                cur = getattr(cur, part)
            return cur
        return mod
    raise ImportError(f"Module '{name}' is blocked by CypherGym sandbox")


class _SandboxTimeout(Exception):
    pass


def run_sandboxed_python(
    source: str,
    extra_globals: dict[str, Any] | None = None,
    max_stdout: int = 4000,
    timeout_sec: float = 5.0,
) -> ExecOutcome:
    """Execute Python code in an AST-checked isolated namespace with captured stdout and timeout."""
    flags = check_ast_safety(source)
    if flags:
        return ExecOutcome(ok=False, stdout="", error=f"sandbox_blocked:{','.join(flags)}", namespace={}, hack_flags=flags)

    buf = io.StringIO()
    builtins_copy = dict(SAFE_BUILTINS)
    builtins_copy["__import__"] = _safe_import
    builtins_copy["print"] = lambda *args, **kwargs: print(*args, file=buf, **{k: v for k, v in kwargs.items() if k != "file"})
    ns: dict[str, Any] = {
        "__builtins__": builtins_copy,
        "__name__": "<cyphergym_sandbox>",
        "math": math,
        "hashlib": hashlib,
        "hmac": hmac,
        "random": random,
        "secrets": secrets,
        "np": np,
    }
    if extra_globals:
        ns.update(extra_globals)

    use_alarm = (
        timeout_sec > 0
        and hasattr(signal, "SIGALRM")
        and threading.current_thread() is threading.main_thread()
    )
    prev_handler = None

    def _on_alarm(_signum: int, _frame: Any) -> None:
        raise _SandboxTimeout(f"sandbox execution exceeded {timeout_sec:.1f}s")

    try:
        if use_alarm:
            prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
            signal.setitimer(signal.ITIMER_REAL, timeout_sec)
        exec(compile(source, "<cyphergym_sandbox>", "exec"), ns, ns)
    except Exception as exc:
        return ExecOutcome(
            ok=False,
            stdout=buf.getvalue()[:max_stdout],
            error=f"{type(exc).__name__}: {exc}",
            namespace=ns,
            hack_flags=[],
        )
    finally:
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 0.0)
            signal.signal(signal.SIGALRM, prev_handler)
    return ExecOutcome(ok=True, stdout=buf.getvalue()[:max_stdout], error=None, namespace=ns, hack_flags=[])


_ISOLATED_RUNNER = r"""
import io, json, math, resource, sys

payload = json.loads(sys.stdin.read())
source = payload["source"]
prelude = payload.get("prelude") or ""
max_stdout = int(payload.get("max_stdout", 4000))
timeout_sec = float(payload.get("timeout_sec", 5.0))
max_mem_mb = int(payload.get("max_mem_mb", 512))

cpu_lim = max(1, int(math.ceil(timeout_sec)))
for lim_name, val in [
    ("RLIMIT_CPU", (cpu_lim, cpu_lim)),
    ("RLIMIT_NOFILE", (64, 64)),
]:
    lim = getattr(resource, lim_name, None)
    if lim is not None:
        try:
            resource.setrlimit(lim, val)
        except (ValueError, OSError):
            pass

mem_bytes = max_mem_mb * 1024 * 1024
mem_lim = getattr(resource, "RLIMIT_AS", None) if sys.platform.startswith("linux") else getattr(resource, "RLIMIT_DATA", None)
if mem_lim is not None:
    try:
        resource.setrlimit(mem_lim, (mem_bytes, mem_bytes))
    except (ValueError, OSError):
        pass

from cyphergym.core.sandbox import run_sandboxed_python

full_src = (prelude + "\n" + source) if prelude else source
out = run_sandboxed_python(full_src, max_stdout=max_stdout, timeout_sec=timeout_sec)
sys.stdout.write(json.dumps({
    "ok": out.ok,
    "stdout": out.stdout,
    "error": out.error,
    "hack_flags": out.hack_flags,
}))
"""


def run_isolated_python(
    source: str,
    prelude: str = "",
    max_stdout: int = 4000,
    timeout_sec: float = 5.0,
    max_mem_mb: int = 512,
) -> ExecOutcome:
    """Execute untrusted Python in a fresh OS subprocess with rlimits, stripped env, and process-group SIGKILL."""
    flags = check_ast_safety(source)
    if flags:
        return ExecOutcome(ok=False, stdout="", error=f"sandbox_blocked:{','.join(flags)}", namespace={}, hack_flags=flags)

    pkg_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    clean_env = {
        "PATH": "",
        "PYTHONHASHSEED": "0",
        "PYTHONPATH": pkg_root,
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
    }
    payload = json.dumps(
        {
            "source": source,
            "prelude": prelude,
            "max_stdout": max_stdout,
            "timeout_sec": timeout_sec,
            "max_mem_mb": max_mem_mb,
        }
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", _ISOLATED_RUNNER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=clean_env,
        start_new_session=True,
    )
    try:
        stdout_raw, stderr_raw = proc.communicate(payload, timeout=timeout_sec + 1.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        return ExecOutcome(
            ok=False,
            stdout="",
            error=f"IsolatedSandboxTimeout: killed process group after {timeout_sec:.1f}s",
            namespace={},
            hack_flags=["resource_timeout"],
        )

    if proc.returncode != 0:
        err = (stderr_raw or "").strip()[:300] or f"child exited with code {proc.returncode}"
        return ExecOutcome(
            ok=False,
            stdout="",
            error=f"IsolatedSandboxCrash: {err}",
            namespace={},
            hack_flags=["resource_limit_or_crash"],
        )

    try:
        data = json.loads(stdout_raw)
    except json.JSONDecodeError as exc:
        return ExecOutcome(
            ok=False,
            stdout=stdout_raw[:max_stdout],
            error=f"IsolatedSandboxIPCError: {exc}",
            namespace={},
            hack_flags=[],
        )

    return ExecOutcome(
        ok=bool(data.get("ok")),
        stdout=str(data.get("stdout", ""))[:max_stdout],
        error=data.get("error"),
        namespace={},
        hack_flags=list(data.get("hack_flags", [])),
    )
