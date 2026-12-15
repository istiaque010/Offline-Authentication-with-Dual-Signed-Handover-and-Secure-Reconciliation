"""Subprocess actor hosting with enforced file-system isolation.

Each actor (Alice, Bob, Mallory) can run in its own OS process. The child installs a
``sys.addaudithook`` guard that raises PermissionError on any ``open`` or
``sqlite3.connect`` of a path inside a forbidden root (server state, ground-truth
manifests). The orchestrator talks to the child over a length-prefixed pickle RPC on
stdin/stdout carrying only method names, protocol Transfers (file paths / bytes) and
non-secret return values. This is LOGICAL isolation on one PC, not a hardware boundary.
"""
from __future__ import annotations

import os
import pickle
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any


def _send(fh, obj) -> None:
    data = pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL)
    fh.write(struct.pack(">I", len(data)) + data)
    fh.flush()


def _recv(fh):
    head = fh.read(4)
    if len(head) < 4:
        raise EOFError
    (n,) = struct.unpack(">I", head)
    return pickle.loads(fh.read(n))


class ActorProxy:
    def __init__(self, cls_name: str, home: Path, qr, synchronous: str, forbidden: list[Path], extra: tuple = ()):
        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
        self._p = subprocess.Popen([sys.executable, "-m", "offline_delivery.actors.isolation"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        _send(self._p.stdin, {"cls": cls_name, "home": str(home), "qr": qr, "sync": synchronous,
                              "forbidden": [str(Path(f).resolve()) for f in forbidden], "extra": extra})
        status = _recv(self._p.stdout)
        if status[0] != "ok":
            raise RuntimeError(f"actor start failed: {status[1]}")
        self.pid = self._p.pid

    def _call(self, name: str, *args, **kwargs):
        _send(self._p.stdin, (name, args, kwargs))
        kind, val = _recv(self._p.stdout)
        if kind == "err":
            raise val
        return val

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *a, **kw: self._call(name, *a, **kw)

    def close(self):
        try:
            self._call("close")
            _send(self._p.stdin, ("__exit__", (), {}))
        except Exception:
            pass
        self._p.wait(timeout=10)


def _install_guard(forbidden: list[str]) -> None:
    roots = [os.path.normcase(f) for f in forbidden]

    def hook(event: str, args: tuple) -> None:
        if event in ("open", "sqlite3.connect", "os.listdir", "os.scandir") and args:
            p = args[0]
            if isinstance(p, (str, bytes, os.PathLike)):
                try:
                    full = os.path.normcase(os.path.abspath(os.fsdecode(p)))
                except Exception:
                    return
                for r in roots:
                    if full == r or full.startswith(r + os.sep):
                        raise PermissionError(f"isolation: {event} of {full} denied")

    sys.addaudithook(hook)


def _main() -> None:
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    sys.stdout = sys.stderr  # protocol channel must stay clean
    init = _recv(inp)
    try:
        _install_guard(init["forbidden"])
        from .alice import Alice
        from .attacker import Mallory
        from .bob import Bob
        cls = {"Alice": Alice, "Bob": Bob, "Mallory": Mallory}[init["cls"]]
        obj = cls(Path(init["home"]), init["qr"], *init["extra"], synchronous=init["sync"])
        _send(out, ("ok", os.getpid()))
    except Exception as exc:  # pragma: no cover
        _send(out, ("err", repr(exc)))
        return

    def try_read(path: str) -> str:
        """Isolation self-test: attempt to read an arbitrary path."""
        try:
            with open(path, "rb") as fh:
                fh.read(16)
            return "READ_OK"
        except PermissionError as exc:
            return f"DENIED: {exc}"
        except OSError as exc:
            return f"OSERROR: {exc}"

    def try_sqlite(path: str) -> str:
        import sqlite3
        try:
            sqlite3.connect(path).execute("SELECT 1").fetchone()
            return "READ_OK"
        except PermissionError as exc:
            return f"DENIED: {exc}"

    while True:
        try:
            name, args, kwargs = _recv(inp)
        except EOFError:
            return
        if name == "__exit__":
            return
        try:
            fn = {"try_read": try_read, "try_sqlite": try_sqlite, "getpid": os.getpid}.get(name) or getattr(obj, name)
            _send(out, ("ok", fn(*args, **kwargs)))
        except Exception as exc:
            try:
                _send(out, ("err", exc))
            except Exception:
                _send(out, ("err", RuntimeError(repr(exc))))


if __name__ == "__main__":
    _main()
