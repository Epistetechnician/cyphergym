"""Operating-system confinement for untrusted processes.

macOS uses Seatbelt (``sandbox-exec``) and Linux uses bubblewrap (``bwrap``). Either one
blocks network access, file writes, and reads of this package, the repository and the home
directory. A backend is used only after a live self-test shows that it blocks those things.
Without one, submissions still run in their own process but could read local files if they
escaped the Python checks. Set ``CYPHERGYM_REQUIRE_OS_SANDBOX=1`` to refuse to run that way.
"""

from __future__ import annotations

import functools
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
from pathlib import Path

import numpy as np

PACKAGE_DIR = Path(__file__).resolve().parent.parent


def _denied_dirs() -> list[str]:
    denied = [str(Path.home().resolve())]
    if (PACKAGE_DIR.parent / "pyproject.toml").exists():
        denied.append(str(PACKAGE_DIR.parent))
    return [d for d in denied if d != "/"]


def _runtime_dirs() -> list[str]:
    dirs = {sys.prefix, sys.base_prefix, sysconfig.get_paths()["stdlib"], str(Path(np.__file__).parent.parent)}
    dirs.add(str(Path(sys.executable).resolve().parent.parent))
    return sorted({str(Path(d).resolve()) for d in dirs} - {"/"})


def _quote(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _seatbelt(cmd: list[str], read: list[str], write: list[str]) -> list[str]:
    def paths(items: list[str]) -> str:
        return " ".join(f"(subpath {_quote(p)})" for p in items)

    allowed = _runtime_dirs() + read + write
    rules = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny signal)",
        "(allow signal (target self))",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null"))',
        *([f"(allow file-write* {paths(write)})"] if write else []),
        f"(deny file-read-data {paths(_denied_dirs())})",
        f"(allow file-read-data {paths(allowed)})",
        f"(deny file-read-data {paths([str(PACKAGE_DIR)])})",
        "(deny process-exec*)",
        f"(allow process-exec* {paths(allowed)})",
    ]
    return ["/usr/bin/sandbox-exec", "-p", "\n".join(rules), *cmd]


def _bubblewrap(cmd: list[str], read: list[str], write: list[str]) -> list[str]:
    """Build the bwrap command. The package is hidden last, where earlier mounts leave it visible.

    Checks in one worker share these mounts, so the empty folders are made read-only once every
    mount point exists. Otherwise one check could leave a file for the next.
    """
    args = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/", "/"]
    args += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    empty = ["/tmp"]
    for path in _denied_dirs():
        args += ["--tmpfs", path]
        empty.append(path)
    for path in _runtime_dirs() + read:
        args += ["--ro-bind", path, path]
    for path in write:
        args += ["--bind", path, path]
    visible = any(PACKAGE_DIR.is_relative_to(p) for p in _runtime_dirs() + read)
    hidden = any(PACKAGE_DIR.is_relative_to(p) for p in [*_denied_dirs(), "/tmp"])
    if visible or not hidden:
        args += ["--tmpfs", str(PACKAGE_DIR)]
        empty.append(str(PACKAGE_DIR))
    for path in ["/dev", *empty]:
        args += ["--remount-ro", path]
    return [*args, "--chdir", "/", "--", *cmd]


_SELF_TEST = """
import os, socket, sys
import numpy
leaks = []
try:
    open(sys.argv[1]).read(1); leaks.append("read")
except OSError:
    pass
try:
    os.close(os.open(sys.argv[2], os.O_WRONLY | os.O_APPEND)); leaks.append("write")
except OSError:
    pass
for folder in sys.argv[4:]:
    path = os.path.join(folder, "cyphergym-self-test-%d" % os.getpid())
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)); leaks.append("create"); os.unlink(path)
    except OSError:
        pass
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[3])), timeout=1).close(); leaks.append("network")
except OSError:
    pass
print("leaks=" + ",".join(leaks))
"""


@functools.lru_cache(maxsize=1)
def backend() -> str:
    """Return the working confinement backend: ``seatbelt``, ``bubblewrap`` or ``none``."""
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        name, wrap = "seatbelt", _seatbelt
    elif sys.platform.startswith("linux") and shutil.which("bwrap"):
        name, wrap = "bubblewrap", _bubblewrap
    else:
        return "none"
    target = str(PACKAGE_DIR / "__init__.py")
    try:
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = str(server.getsockname()[1])
            cmd = [sys.executable, "-I", "-c", _SELF_TEST, target, target, port, "/tmp", "/dev/shm", *_denied_dirs()]
            run = subprocess.run(wrap(cmd, [], []), capture_output=True, text=True, timeout=30, cwd="/", env=clean_env())
    except (OSError, subprocess.SubprocessError):
        return "none"
    return name if run.returncode == 0 and run.stdout.strip() == "leaks=" else "none"


def clean_env() -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin", "PYTHONHASHSEED": "0", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "VECLIB_MAXIMUM_THREADS": "1"}


def confine(cmd: list[str], read: list[str] | None = None, write: list[str] | None = None) -> list[str]:
    """Wrap ``cmd`` in the operating-system sandbox, if this machine has a working one."""
    name = backend()
    read = [os.path.realpath(p) for p in read or []]
    write = [os.path.realpath(p) for p in write or []]
    if name == "seatbelt":
        return _seatbelt(cmd, read, write)
    if name == "bubblewrap":
        return _bubblewrap(cmd, read, write)
    if os.environ.get("CYPHERGYM_REQUIRE_OS_SANDBOX") == "1":
        raise RuntimeError("no working operating-system sandbox was found and CYPHERGYM_REQUIRE_OS_SANDBOX=1")
    return cmd
