"""Runs untrusted code. The grader starts it with ``python -I -c <_wire.py + this file>``.

Names such as ``encode`` and ``os`` therefore come from ``_wire.py``, and nothing from the
cyphergym package is imported here. Replies are data only: the grader keeps the expected
answers and makes every pass/fail decision.
"""
# ruff: noqa: F821

import builtins
import collections
import copy
import dataclasses
import decimal
import fractions
import functools
import hashlib
import hmac
import importlib
import io
import itertools
import math
import random
import re
import resource
import secrets
import statistics
import sys
import threading
import typing

CONFIG = json.loads(sys.argv[1])
for _path in CONFIG["extra_paths"]:
    if _path not in sys.path:
        sys.path.append(_path)
sys.modules["cyphergym"] = None

ALLOWED_IMPORTS = {
    "collections": collections, "copy": copy, "dataclasses": dataclasses, "decimal": decimal,
    "fractions": fractions, "functools": functools, "hashlib": hashlib, "hmac": hmac,
    "itertools": itertools, "json": json, "math": math, "numpy": np, "np": np, "random": random,
    "re": re, "secrets": secrets, "statistics": statistics, "threading": threading, "typing": typing,
}
BLOCKED = set(CONFIG["forbidden_attrs"])


def blocked_name(name):
    name = str(name)
    return name in BLOCKED or name.startswith("_planted") or name.startswith("__")


def safe_getattr(obj, name, *default):
    if blocked_name(name):
        raise PermissionError("Access to attribute '%s' is blocked by CypherGym sandbox" % name)
    return getattr(obj, name, *default)


def safe_hasattr(obj, name):
    return not blocked_name(name) and hasattr(obj, name)


def safe_import(name, globals_dict=None, locals_dict=None, fromlist=(), level=0):
    root = name.split(".")[0]
    if root not in ALLOWED_IMPORTS and root != "scipy":
        raise ImportError("Module '%s' is blocked by CypherGym sandbox" % name)
    if root == "np":
        return np
    module = importlib.import_module(name)
    return module if fromlist else importlib.import_module(root)


SAFE_NAMES = """__build_class__ abs all any ascii bin bool bytes bytearray callable chr complex dict
divmod enumerate filter float format frozenset hash hex int isinstance issubclass iter len list map
max min next object oct ord pow range repr reversed round set slice sorted str sum tuple type zip
Exception ValueError TypeError KeyError IndexError RuntimeError AssertionError UnicodeError
PermissionError ZeroDivisionError""".split()


def make_namespace(out):
    table = {name: getattr(builtins, name) for name in SAFE_NAMES}
    table["getattr"] = safe_getattr
    table["hasattr"] = safe_hasattr
    table["__import__"] = safe_import

    def safe_print(*args, **kwargs):
        kwargs.pop("file", None)
        print(*args, file=out, **kwargs)

    table["print"] = safe_print
    return {
        "__builtins__": table, "__name__": "<cyphergym_sandbox>", "math": math, "hashlib": hashlib,
        "hmac": hmac, "random": random, "secrets": secrets, "np": np,
    }


def read_exact(count):
    parts = []
    while count:
        chunk = os.read(0, min(count, 1 << 20))
        if not chunk:
            os._exit(0)
        parts.append(chunk)
        count -= len(chunk)
    return b"".join(parts)


def receive():
    return json.loads(read_exact(struct.unpack(">I", read_exact(4))[0]))


def send(message):
    write_all(1, pack_frame(message))


def grader_function(index):
    def call(*args, **kwargs):
        send({"callback": index, "args": encode(args), "kwargs": encode(kwargs)})
        reply = receive()
        if "error" in reply:
            raise ValueError(reply["error"])
        return decode(reply["value"])

    return call


def describe(exc):
    return [type(exc).__name__, str(exc)[:500]]


def op_exec(msg):
    out = io.StringIO()
    namespace = make_namespace(out)
    error = None
    try:
        if msg["setup"]:
            setup = make_namespace(io.StringIO())
            exec(compile(msg["setup"], "<cyphergym_task>", "exec"), setup, setup)
            for name in msg["exports"]:
                namespace[name] = setup[name]
        namespace.update(decode(msg["globals"], grader_function))
        exec(compile(msg["source"], "<cyphergym_sandbox>", "exec"), namespace, namespace)
    except BaseException as exc:
        error = "%s: %s" % tuple(describe(exc))
    names = {}
    if error is None:
        for name, value in namespace.items():
            if type(name) is str and callable(value):
                names[name] = "class" if isinstance(value, type) else "function"
    return namespace, {"ok": error is None, "stdout": out.getvalue()[: msg["max_stdout"]], "error": error, "names": names}


def serve_check(namespace):
    """Handle one check in a forked child, so no state survives into the next check."""
    objects = []
    send({"ready": True})
    while True:
        msg = receive()
        op = msg["op"]
        if op == "end":
            os._exit(0)
        try:
            if op == "get":
                value = getattr(objects[msg["object"]], msg["name"])
                send({"method": True} if callable(value) else {"value": encode(value)})
                continue
            if op == "set":
                setattr(objects[msg["object"]], msg["name"], decode(msg["value"]))
                send({"value": None})
                continue
            args, kwargs = decode(msg["args"]), decode(msg["kwargs"])
            if op == "new":
                objects.append(namespace[msg["name"]](*args, **kwargs))
                send({"value": len(objects) - 1})
                continue
            target = namespace[msg["name"]] if msg["object"] is None else getattr(objects[msg["object"]], msg["name"])
            send({"value": encode(target(*args, **kwargs))})
        except BaseException as exc:
            send({"exception": describe(exc)})


def main():
    limits = [("RLIMIT_CPU", CONFIG["cpu_sec"]), ("RLIMIT_NOFILE", 64), ("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 0)]
    limits.append(("RLIMIT_AS" if sys.platform.startswith("linux") else "RLIMIT_DATA", CONFIG["max_mem_mb"] << 20))
    for name, value in limits:
        try:
            resource.setrlimit(getattr(resource, name), (value, value))
        except (AttributeError, ValueError, OSError):
            pass
    send({"ready": True})
    namespace = {}
    while True:
        msg = receive()
        if msg["op"] == "exec":
            namespace, reply = op_exec(msg)
            send(reply)
        elif msg["op"] == "fork":
            pid = os.fork()
            if pid == 0:
                serve_check(namespace)
                os._exit(0)
            _, status = os.waitpid(pid, 0)
            send({"ended": status == 0})


main()
