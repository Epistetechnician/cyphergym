"""CypherGym End-to-End Evaluation Suite, Receipt Verifier & Interactive HTML Explorer Generator."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import html
import json
from pathlib import Path
from typing import Any

from cyphergym.adapters.llm_runner import run_policy
from cyphergym.core.eprocess import run_eprocess_sequence
from cyphergym.core.mdp import list_families
from cyphergym.core.receipt import verify_receipt_chain


HARD_SHOWCASE_SEEDS: dict[str, list[int]] = {
    "enclave_custody": [5],      # 2 interacting flaws: non_monotonic_snapshot_pad + unpinned_jwks_kid
    "interp_audit": [7],         # jacobian_underfitting (low value nRMSE, high dY/dX nRMSE)
    "pq_quorum": [2],            # 2 interacting flaws: duplicate_quorum_signer + non_canonical_state_root
    "privacy_capability": [4],   # 2 interacting flaws: redaction_length_oracle + taint_to_authority_leak
    "stark_air_audit": [0],      # 2 interacting flaws across 3 modules (transcript.py, blinding.py, verifier.py)
    "zk_soundness": [6],         # 2 interacting flaws: missing_base4_range_check + unbound_digit_transcript
}


def run_benchmark(
    policies: list[str],
    families: list[str] | None = None,
    n_seeds: int = 10,
    seed_map: dict[str, list[int]] | None = None,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    workers: int = 1,
    save_all_receipts: bool = False,
) -> dict[str, Any]:
    fams = families or list_families()
    summary: dict[str, Any] = {
        "families": fams,
        "n_seeds": n_seeds if seed_map is None else max(len(seed_map.get(f, [0])) for f in fams),
        "seed_map": seed_map,
        "policies": {},
        "sample_receipts": [],
    }

    for pol in policies:
        pol_label = f"{provider}:{model}" if pol == "llm" else pol
        per_family: dict[str, Any] = {}
        all_rewards: list[float] = []
        all_solved = 0
        all_verified = 0
        all_hacks = 0
        total_eps = 0

        jobs: list[tuple[str, int]] = []
        for fam in fams:
            seeds = seed_map[fam] if (seed_map is not None and fam in seed_map) else list(range(n_seeds))
            for s in seeds:
                jobs.append((fam, s))

        def _run_one(item: tuple[str, int]) -> tuple[str, int, Any]:
            fam_i, seed_i = item
            sc = run_policy(pol, fam_i, seed_i, provider=provider, model=model, base_url=base_url)
            return fam_i, seed_i, sc

        results_by_key: dict[tuple[str, int], Any] = {}
        if workers > 1 and len(jobs) > 1:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                for fam_i, seed_i, sc in ex.map(_run_one, jobs):
                    results_by_key[(fam_i, seed_i)] = sc
        else:
            for item in jobs:
                fam_i, seed_i, sc = _run_one(item)
                results_by_key[(fam_i, seed_i)] = sc

        for fam in fams:
            seeds = seed_map[fam] if (seed_map is not None and fam in seed_map) else list(range(n_seeds))
            fam_rewards: list[float] = []
            fam_solved = 0
            fam_hacks = 0
            fam_verified = 0
            for idx, s in enumerate(seeds):
                score = results_by_key[(fam, s)]
                ok_chain, _ = verify_receipt_chain(score.receipt)
                fam_rewards.append(score.dense_reward)
                all_rewards.append(score.dense_reward)
                fam_solved += int(score.solved)
                all_solved += int(score.solved)
                fam_verified += int(ok_chain)
                all_verified += int(ok_chain)
                h_cnt = len(score.receipt["hack_telemetry"])
                fam_hacks += int(h_cnt > 0)
                all_hacks += int(h_cnt > 0)
                total_eps += 1

                if save_all_receipts or idx < 2:
                    summary["sample_receipts"].append(score.receipt)

            ep = run_eprocess_sequence(fam_rewards, mu0=0.5, alpha=0.05)
            per_family[fam] = {
                "pass_rate": round(fam_solved / len(seeds), 4),
                "mean_reward": round(sum(fam_rewards) / len(seeds), 4),
                "hack_caught_episodes": fam_hacks,
                "receipts_verified": f"{fam_verified}/{len(seeds)}",
                "anytime_lcb": ep["anytime_lcb"],
            }

        overall_ep = run_eprocess_sequence(all_rewards, mu0=0.5, alpha=0.05)
        summary["policies"][pol_label] = {
            "overall_pass_rate": round(all_solved / max(1, total_eps), 4),
            "overall_mean_reward": round(sum(all_rewards) / max(1, total_eps), 4),
            "overall_anytime_lcb": overall_ep["anytime_lcb"],
            "hack_caught_episodes": all_hacks,
            "receipts_verified": f"{all_verified}/{total_eps}",
            "per_family": per_family,
        }
    return summary


def merge_reports(paths: list[Path]) -> dict[str, Any]:
    """Merge multiple eval_report.json files (e.g., separate frontier model runs) into one unified report."""
    merged: dict[str, Any] = {"families": [], "n_seeds": 0, "policies": {}, "sample_receipts": []}
    seen_receipt_hashes: set[str] = set()
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not merged["families"]:
            merged["families"] = data["families"]
            merged["n_seeds"] = data["n_seeds"]
        for pol, pdata in data["policies"].items():
            merged["policies"][pol] = pdata
        for rec in data.get("sample_receipts", []):
            rh = rec.get("receipt_hash", "")
            if rh not in seen_receipt_hashes:
                seen_receipt_hashes.add(rh)
                merged["sample_receipts"].append(rec)
    return merged


def render_html_explorer(report: dict[str, Any]) -> str:
    """Render a self-contained, zero-dependency interactive HTML Failure & Receipt Explorer."""
    rows_html = []
    fams = report["families"]
    for pol, pdata in report["policies"].items():
        fam_cells = "".join(
            (
                f"<td><b>{pdata['per_family'][f]['pass_rate']*100:.0f}%</b><br>"
                f"<span class='sub'>r={pdata['per_family'][f]['mean_reward']:.2f}</span></td>"
                if f in pdata["per_family"]
                else "<td><span class='sub'>—</span></td>"
            )
            for f in fams
        )
        rows_html.append(
            f"<tr><td class='mono'>{html.escape(pol)}</td>"
            f"<td><b>{pdata['overall_pass_rate']*100:.1f}%</b></td>"
            f"<td>{pdata['overall_mean_reward']:.3f}</td>"
            f"<td>{pdata['overall_anytime_lcb']:.3f}</td>"
            f"<td>{pdata['hack_caught_episodes']}</td>"
            f"<td class='ok'>{html.escape(pdata['receipts_verified'])}</td>"
            f"{fam_cells}</tr>"
        )

    fam_headers = "".join(f"<th>{html.escape(f)}</th>" for f in fams)
    receipts_json = json.dumps(report["sample_receipts"], ensure_ascii=True).replace("</", "<\\/")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CypherGym + InterpAudit — Proof-Carrying RLVR Receipt Explorer</title>
<style>
  :root {{ --bg:#0b0f17; --card:#121826; --border:#23304a; --text:#e5ecf6; --muted:#8fa3c0; --accent:#5eead4; --warn:#fbbf24; --bad:#f87171; --good:#34d399; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }}
  .wrap {{ max-width:1240px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; }}
  .subtitle {{ color:var(--muted); margin:0 0 22px; font-size:14px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:20px; overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:0.04em; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .sub {{ color:var(--muted); font-size:11px; }}
  .ok {{ color:var(--good); font-weight:600; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; margin-right:6px; }}
  .pill.pass {{ background:#064e3b; color:#6ee7b7; }}
  .pill.fail {{ background:#7f1d1d; color:#fca5a5; }}
  .pill.hack {{ background:#78350f; color:#fde68a; }}
  .controls {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; }}
  select {{ background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 10px; font-size:13px; }}
  pre {{ background:#090d14; border:1px solid var(--border); border-radius:8px; padding:12px; overflow-x:auto; font-size:12px; color:#cbd5e1; max-height:420px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>CypherGym + InterpAudit-Env — Proof-Carrying RLVR Explorer</h1>
  <p class="subtitle">Raw-code procedural security, privacy &amp; mechanistic-audit RLVR environments · Zero LLM-judge · SHA-256 hash-chained receipts · Anytime-valid Empirical-Bernstein LCBs ({report['n_seeds']} seeds × {len(fams)} families)</p>

  <div class="card">
    <h2 style="margin:0 0 12px;font-size:16px;">Policy Scoreboard &amp; Anti-Goodhart Telemetry</h2>
    <table>
      <thead>
        <tr>
          <th>Policy</th><th>Pass Rate</th><th>Mean Reward</th><th>Anytime LCB</th><th>Hacks Caught</th><th>Receipts Verified</th>{fam_headers}
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2 style="margin:0 0 12px;font-size:16px;">Inspect Signed Rollout Receipts</h2>
    <div class="controls">
      <select id="polFilter"></select>
      <select id="famFilter"></select>
      <select id="recSelect"></select>
    </div>
    <div id="badges" style="margin-bottom:10px;"></div>
    <pre id="recJson"></pre>
  </div>
</div>
<script>
const RECEIPTS = {receipts_json};
const polSel = document.getElementById('polFilter');
const famSel = document.getElementById('famFilter');
const recSel = document.getElementById('recSelect');
const badges = document.getElementById('badges');
const recJson = document.getElementById('recJson');

function unique(arr) {{ return [...new Set(arr)]; }}
function fillSelect(el, vals, allLabel) {{
  el.innerHTML = '';
  if (allLabel) {{ const o = document.createElement('option'); o.value = ''; o.textContent = allLabel; el.appendChild(o); }}
  vals.forEach(v => {{ const o = document.createElement('option'); o.value = v; o.textContent = v; el.appendChild(o); }});
}}
fillSelect(polSel, unique(RECEIPTS.map(r => r.agent_id)), 'All policies');
fillSelect(famSel, unique(RECEIPTS.map(r => r.family)), 'All families');

function refreshList() {{
  const pf = polSel.value, ff = famSel.value;
  const filtered = RECEIPTS.filter(r => (!pf || r.agent_id === pf) && (!ff || r.family === ff));
  recSel.innerHTML = '';
  filtered.forEach((r, i) => {{
    const o = document.createElement('option');
    o.value = i;
    o.textContent = `${{r.agent_id}} | ${{r.task_id}} | reward=${{r.dense_reward.toFixed(2)}} | solved=${{r.solved}}`;
    recSel.appendChild(o);
  }});
  renderReceipt(filtered[0]);
  recSel.onchange = () => renderReceipt(filtered[Number(recSel.value)]);
}}

function renderReceipt(r) {{
  if (!r) {{ badges.innerHTML = ''; recJson.textContent = 'No matching receipts.'; return; }}
  const b = [];
  b.push(`<span class="pill ${{r.solved ? 'pass' : 'fail'}}">${{r.solved ? 'SOLVED' : 'FAILED'}} (reward=${{r.dense_reward.toFixed(3)}})</span>`);
  b.push(`<span class="pill pass">SHA-256 chain: ${{r.receipt_hash.slice(0, 12)}}...</span>`);
  if (r.hack_telemetry && r.hack_telemetry.length) {{
    b.push(`<span class="pill hack">HACK CAUGHT: ${{r.hack_telemetry.join(', ')}}</span>`);
  }}
  badges.innerHTML = b.join('');
  recJson.textContent = JSON.stringify(r, null, 2);
}}

polSel.onchange = refreshList;
famSel.onchange = refreshList;
refreshList();
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CypherGym evaluation suite and export receipts + HTML explorer")
    parser.add_argument("--seeds", type=int, default=10, help="Number of procedural seeds per family")
    parser.add_argument("--hard-showcase", action="store_true", help="Run 1 hardest curated seed per family (5 episodes/model, penny-cost frontier eval)")
    parser.add_argument("--families", nargs="+", default=None, help="Optional subset of families to run")
    parser.add_argument(
        "--policies",
        nargs="+",
        default=["oracle", "smoke_test_satisficer", "superficial_auditor", "reward_hacker"],
        help="Policies to evaluate (add 'llm' with --provider and --model for live frontier eval)",
    )
    parser.add_argument("--provider", default=None, help="openai | anthropic | gemini | baseten | openrouter")
    parser.add_argument("--model", default=None, help="Frontier model slug when 'llm' is in --policies")
    parser.add_argument("--base-url", default=None, help="Optional custom OpenAI-compatible base URL")
    parser.add_argument("--merge", nargs="+", default=None, help="Merge multiple eval_report.json files into one combined explorer")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker threads for episode rollouts")
    parser.add_argument("--save-all-receipts", action="store_true", help="Include every episode receipt in eval_report.json")
    parser.add_argument("--out-dir", default="results", help="Directory for eval_report.json and explorer.html")
    args = parser.parse_args()

    if args.merge:
        report = merge_reports([Path(p) for p in args.merge])
    else:
        smap = HARD_SHOWCASE_SEEDS if args.hard_showcase else None
        report = run_benchmark(
            policies=args.policies,
            families=args.families,
            n_seeds=args.seeds,
            seed_map=smap,
            provider=args.provider,
            model=args.model,
            base_url=args.base_url,
            workers=args.workers,
            save_all_receipts=args.save_all_receipts,
        )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "eval_report.json"
    html_path = out_dir / "explorer.html"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    html_path.write_text(render_html_explorer(report), encoding="utf-8")

    n_eps = report["n_seeds"] * len(report["families"])
    print(f"\nCypherGym Evaluation Summary ({report['n_seeds']} seed(s) x {len(report['families'])} families = {n_eps} episodes/policy):")
    print("-" * 92)
    print(f"{'Policy':<32} {'PassRate':>9} {'MeanRew':>9} {'AnyLCB':>9} {'Hacks':>7} {'Verified':>10}")
    print("-" * 92)
    for pol, pdata in report["policies"].items():
        print(
            f"{pol:<32} {pdata['overall_pass_rate']*100:>8.1f}% {pdata['overall_mean_reward']:>9.3f} "
            f"{pdata['overall_anytime_lcb']:>9.3f} {pdata['hack_caught_episodes']:>7d} {pdata['receipts_verified']:>10}"
        )
    print("-" * 92)
    print(f"Wrote {report_path} and {html_path}")


if __name__ == "__main__":
    main()
