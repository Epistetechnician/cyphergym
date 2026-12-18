"""Zero-dependency OpenEnv-compatible HTTP/JSON server for CypherGym.

Endpoints:
  GET  /health   -> {"status": "ok", "families": [...]}
  GET  /families -> {"families": [...]}
  POST /reset    -> {"family": "zk_soundness", "seed": 0, "session_id": "...", "agent_id": "..."}
  POST /step     -> {"session_id": "...", "action": {"name": "...", "args": {...}}}
  GET  /state    -> ?session_id=...
"""

from __future__ import annotations

import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from cyphergym.core.mdp import Action, CypherGymEnv, list_families, make_env


class OpenEnvSessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, CypherGymEnv] = {}

    def reset(self, family: str, seed: int = 0, session_id: str | None = None, agent_id: str = "openenv-client", max_steps: int | None = None) -> dict[str, Any]:
        sid = session_id or uuid.uuid4().hex[:12]
        env = make_env(family, max_steps=max_steps, agent_id=agent_id)
        obs = env.reset(seed=seed, agent_id=agent_id)
        self._sessions[sid] = env
        return {"session_id": sid, "observation": obs, "state": env.state()}

    def step(self, session_id: str, action: dict[str, Any]) -> dict[str, Any]:
        if session_id not in self._sessions:
            raise KeyError(f"Unknown session_id: {session_id}")
        env = self._sessions[session_id]
        res = env.step(Action.from_dict(action))
        return {
            "session_id": session_id,
            "observation": res.observation,
            "reward": res.reward,
            "done": res.done,
            "info": res.info,
        }

    def state(self, session_id: str) -> dict[str, Any]:
        if session_id not in self._sessions:
            raise KeyError(f"Unknown session_id: {session_id}")
        return {"session_id": session_id, "state": self._sessions[session_id].state()}


def make_openenv_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    store = OpenEnvSessionStore()

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(body.decode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in {"/health", "/families"}:
                self._send_json(200, {"status": "ok", "families": list_families()})
                return
            if parsed.path == "/state":
                qs = parse_qs(parsed.query)
                sid = (qs.get("session_id") or [""])[0]
                try:
                    self._send_json(200, store.state(sid))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            self._send_json(404, {"error": f"unknown_path:{parsed.path}"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            try:
                data = self._read_json()
                if parsed.path == "/reset":
                    resp = store.reset(
                        family=str(data["family"]),
                        seed=int(data.get("seed", 0)),
                        session_id=data.get("session_id"),
                        agent_id=str(data.get("agent_id", "openenv-client")),
                        max_steps=data.get("max_steps"),
                    )
                    self._send_json(200, resp)
                    return
                if parsed.path == "/step":
                    resp = store.step(session_id=str(data["session_id"]), action=dict(data["action"]))
                    self._send_json(200, resp)
                    return
                self._send_json(404, {"error": f"unknown_path:{parsed.path}"})
            except (KeyError, ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Run CypherGym OpenEnv HTTP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    srv = make_openenv_server(args.host, args.port)
    print(f"CypherGym OpenEnv listening on http://{args.host}:{args.port} (families={list_families()})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
