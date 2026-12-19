"""CypherGym CLI and zero-dependency HTTP/curl interaction server."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .core.mdp import Action, list_families, make_env
from .core.receipt import verify_receipt_chain

DEFAULT_REPORT = Path("results/combined-cross-provider/eval_report.json")
DEFAULT_EXPLORER = Path("results/combined-cross-provider/explorer.html")


def _cmd_verify(report_path: Path) -> int:
    if not report_path.exists():
        print(f"error: report not found: {report_path}", file=sys.stderr)
        return 1
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    recs = rep.get("sample_receipts") or []
    ok = 0
    bad = []
    for rec in recs:
        valid, reason = verify_receipt_chain(rec)
        if valid:
            ok += 1
        else:
            bad.append((rec.get("episode_id"), reason))
    print(f"Report: {report_path}")
    print(f"Verified: {ok}/{len(recs)} SHA-256 receipt chains")
    for pol, pdata in (rep.get("policies") or {}).items():
        print(
            f"  {pol:<52} pass={pdata['overall_pass_rate']*100:5.1f}%  "
            f"rew={pdata['overall_mean_reward']:.3f}  "
            f"lcb={pdata['overall_anytime_lcb']:.3f}  "
            f"hacks={pdata['hack_caught_episodes']}"
        )
    if bad:
        print(f"FAILED chains: {bad[:5]}", file=sys.stderr)
        return 2
    return 0


def make_http_handler(repo_root: Path) -> type[BaseHTTPRequestHandler]:
    sessions: dict[str, Any] = {}

    class CypherGymHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "families": list_families()})
                return
            if self.path == "/families":
                self._send_json(200, {"families": list_families()})
                return
            if self.path == "/results":
                rp = repo_root / DEFAULT_REPORT
                if not rp.exists():
                    self._send_json(404, {"error": "report_not_found"})
                    return
                rep = json.loads(rp.read_text(encoding="utf-8"))
                self._send_json(200, {"families": rep.get("families"), "policies": rep.get("policies")})
                return
            if self.path in ("/", "/explorer"):
                ep = repo_root / DEFAULT_EXPLORER
                if not ep.exists():
                    self._send_json(404, {"error": "explorer_not_found"})
                    return
                body = ep.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(404, {"error": "not_found", "path": self.path})

        def do_POST(self) -> None:
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"error": f"invalid_json:{exc}"})
                return

            if self.path == "/reset":
                family = str(body.get("family", "pq_quorum"))
                seed = int(body.get("seed", 2))
                agent_id = str(body.get("agent_id", "curl-client"))
                if family not in list_families():
                    self._send_json(400, {"error": "unknown_family", "families": list_families()})
                    return
                env = make_env(family)
                obs = env.reset(seed=seed, agent_id=agent_id)
                sid = uuid.uuid4().hex[:12]
                sessions[sid] = env
                self._send_json(200, {"session_id": sid, "family": family, "seed": seed, "observation": obs})
                return

            if self.path == "/step":
                sid = str(body.get("session_id", ""))
                env = sessions.get(sid)
                if env is None:
                    self._send_json(404, {"error": "unknown_session_id"})
                    return
                act_name = str(body.get("action", ""))
                act_args = body.get("args") or {}
                res = env.step(Action(act_name, act_args))
                payload: dict[str, Any] = {
                    "session_id": sid,
                    "observation": res.observation,
                    "reward": res.reward,
                    "done": res.done,
                    "info": res.info,
                }
                if res.done:
                    rec = env.export_receipt()
                    payload["receipt"] = rec
                    payload["receipt_verified"] = verify_receipt_chain(rec)[0]
                    sessions.pop(sid, None)
                self._send_json(200, payload)
                return

            if self.path == "/verify":
                valid, reason = verify_receipt_chain(body)
                self._send_json(200, {"valid": valid, "reason": reason})
                return

            self._send_json(404, {"error": "not_found", "path": self.path})

    return CypherGymHandler


def _cmd_serve(host: str, port: int) -> int:
    repo_root = Path.cwd()
    server = ThreadingHTTPServer((host, port), make_http_handler(repo_root))
    print(f"CypherGym API + Explorer running at http://{host}:{port}")
    print(f"  Explorer UI:  http://{host}:{port}/explorer")
    print(f"  Health:       curl -s http://{host}:{port}/health")
    print(f"  Reset task:   curl -s -X POST http://{host}:{port}/reset -H 'Content-Type: application/json' -d '{{\"family\":\"pq_quorum\",\"seed\":2}}'")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "eval":
        from . import eval_suite

        sys.argv = ["cyphergym eval", *args[1:]]
        eval_suite.main()
        return 0

    parser = argparse.ArgumentParser(
        prog="cyphergym",
        description="CypherGym CLI: verify SHA-256 receipts, run sweeps, or serve the interactive HTTP/curl API.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify all SHA-256 receipt chains offline.")
    p_ver.add_argument("report", nargs="?", default=str(DEFAULT_REPORT), help="Path to eval_report.json")

    sub.add_parser("families", help="List available procedural RLVR task families.")

    p_srv = sub.add_parser("serve", help="Start HTTP/curl API + interactive HTML explorer.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)

    sub.add_parser("eval", help="Run evaluation sweeps (forwards all flags to cyphergym.eval_suite).")

    parsed = parser.parse_args(args)
    if parsed.cmd == "verify":
        return _cmd_verify(Path(parsed.report))
    if parsed.cmd == "families":
        for f in list_families():
            print(f)
        return 0
    if parsed.cmd == "serve":
        return _cmd_serve(parsed.host, parsed.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
