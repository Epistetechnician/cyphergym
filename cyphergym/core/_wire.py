"""Plain-data wire format shared by the grader and the untrusted worker.

Only exact built-in types and numeric arrays cross the boundary. The grader never
receives a live object, so a submission cannot return a value with a custom
``__eq__`` or ``__bool__``. This file must stay standalone: its source text is also
prepended to ``_worker.py``.
"""

import base64
import json
import os
import struct

import numpy as np

MAX_FRAME = 32 * 1024 * 1024
MAX_DEPTH = 40


class WireError(Exception):
    pass


def encode(value, functions=None, depth=0):
    if depth > MAX_DEPTH:
        raise WireError("value is nested too deeply")
    if value is None or type(value) in (bool, int, float, str):
        return value
    if isinstance(value, (bool, np.bool_)):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        return int.__add__(value, 0)
    if isinstance(value, float):
        return float.__add__(value, 0.0)

    def sub(item):
        return encode(item, functions, depth + 1)

    if isinstance(value, (bytes, bytearray)):
        return {"t": "bytes", "v": bytes(value).hex()}
    if isinstance(value, np.ndarray):
        if value.dtype.kind not in "biuf":
            raise WireError("unsupported array type")
        data = np.ascontiguousarray(value)
        return {
            "t": "array",
            "d": data.dtype.str,
            "s": [int(n) for n in value.shape],
            "v": base64.b64encode(data.tobytes()).decode("ascii"),
        }
    if isinstance(value, dict):
        return {"t": "dict", "v": [[sub(k), sub(v)] for k, v in value.items()]}
    for kind, name in ((tuple, "tuple"), (list, "list"), (set, "set"), (frozenset, "set")):
        if isinstance(value, kind):
            return {"t": name, "v": [sub(item) for item in value]}
    if functions is not None and callable(value):
        functions.append(value)
        return {"t": "function", "v": len(functions) - 1}
    raise WireError("unsupported type: " + type(value).__name__)


def decode(node, make_function=None, depth=0):
    if depth > MAX_DEPTH:
        raise WireError("value is nested too deeply")
    if node is None or type(node) in (bool, int, float, str):
        return node
    if type(node) is not dict:
        raise WireError("malformed value")

    def sub(item):
        return decode(item, make_function, depth + 1)

    kind, payload = node.get("t"), node.get("v")
    try:
        if kind == "bytes":
            return bytes.fromhex(payload)
        if kind == "array":
            dtype = np.dtype(node["d"])
            if dtype.kind not in "biuf":
                raise WireError("unsupported array type")
            return np.frombuffer(base64.b64decode(payload), dtype=dtype).reshape(node["s"]).copy()
        if kind == "dict":
            return {sub(k): sub(v) for k, v in payload}
        if kind == "tuple":
            return tuple(sub(item) for item in payload)
        if kind == "list":
            return [sub(item) for item in payload]
        if kind == "set":
            return {sub(item) for item in payload}
        if kind == "function" and make_function is not None:
            return make_function(int(payload))
    except (TypeError, ValueError, KeyError) as exc:
        raise WireError("malformed value: " + type(exc).__name__) from None
    raise WireError("malformed value")


def pack_frame(message):
    data = json.dumps(message).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise WireError("message is too large")
    return struct.pack(">I", len(data)) + data


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
