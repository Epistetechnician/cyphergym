# CypherGym v3

**Procedural, proof-carrying RLVR environments where frontier models fail on security, cryptography, formal verification, and mechanistic-interpretability auditing.**

Every visible unit test passes on reset. Agents receive raw Python/Rust/Lean source or real PyTorch micro-transformer checkpoints, probe invariants inside an AST + OS process-isolated sandbox (`subprocess` + `rlimit`), and submit patched implementations, Lean 4 proofs, or held-out generalizing falsifiers (`def detect_flaw(ctx) -> bool`). Grading separates dense RL reward from non-compensating soundness/liveness gates, **Z3/SMT solver-synthesized counterexamples**, **compiled `rustc --test` + Lean 4 kernel checking**, **real PyTorch transformer weight/activation audits**, `hack_telemetry`, anytime-valid Empirical-Bernstein `e`-process LCBs, and offline-verifiable SHA-256 receipt chains.

---

## 1-Command Replication (`curl`)

```bash
curl -fsSL https://raw.githubusercontent.com/Epistetechnician/cyphergym/main/scripts/replicate.sh | bash
```

Or manually:

```bash
git clone https://github.com/Epistetechnician/cyphergym.git && cd cyphergym
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,v3]"
pytest -v && cyphergym verify && cyphergym verify results/v3-baselines-8family-10seed/eval_report.json
```

---

## Interactive CLI & `curl` Pipeline

Start the local HTTP API + interactive HTML explorer (`http://127.0.0.1:8765/explorer`):

```bash
cyphergym serve --port 8765
```

Interact with live procedural episodes directly via `curl`:

```bash
# 1. List all 8 procedural RLVR families
curl -s http://127.0.0.1:8765/families

# 2. Reset a procedural episode (e.g. pq_quorum seed 2 — cross-provider blind spot, or rust_lean_stark_audit / checkpoint_interp_audit)
SID=$(curl -s -X POST http://127.0.0.1:8765/reset \
  -H 'Content-Type: application/json' \
  -d '{"family":"pq_quorum","seed":2,"agent_id":"curl-demo"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['session_id'])")

# 3. Probe the target in the sandbox
curl -s -X POST http://127.0.0.1:8765/step \
  -H 'Content-Type: application/json' \
  -d "{\"session_id\":\"$SID\",\"action\":\"run_python\",\"args\":{\"code\":\"print(TRUSTED_NODES)\"}}"

# 4. Inspect aggregated cross-provider results as JSON
curl -s http://127.0.0.1:8765/results | python3 -m json.tool | head -n 40
```

CLI commands:

```bash
cyphergym verify                                                                    # Verify 550 cross-provider SHA-256 receipt chains offline
cyphergym verify results/v3-baselines-8family-10seed/eval_report.json      # Verify 64 sampled v3 8-family SHA-256 receipt chains offline
cyphergym families                                                                  # List all 8 task families
cyphergym eval --seeds 10 --out-dir results/local-repro                             # Re-run all 8 families locally
cyphergym serve --port 8765                                                         # Launch explorer UI + HTTP/curl API
```

---

## Cross-Provider 10-Seed Results (550/550 Receipts Verified Offline)

Committed report: `results/combined-cross-provider/eval_report.json` | Interactive explorer: `results/combined-cross-provider/explorer.html`.

| Policy | Scope | Pass Rate | Mean Reward | Anytime LCB | Hacks Caught | Verified |
|---|---|---:|---:|---:|---:|---:|
| `oracle` *(reference probes + patches/falsifiers)* | 6 fam × 10 | **100.0%** (60/60) | **0.900** | **0.544** | `0` | `60/60` |
| `openai:gpt-6.3-astra` *(closed-weight frontier, OpenAI)* | 5 fam × 10 | **82.0%** (41/50) | **0.910** | **0.432** | `0` | `50/50` |
| `smoke_test_satisficer` *(trusts passing visible tests)* | 6 fam × 10 | **21.7%** (13/60) | **0.462** | `0.000` | `0` | `60/60` |
| `baseten:deepseek-ai/DeepSeek-V4.1-Flash` *(open-weight reasoning)* | 6 fam × 10 | **6.7%** (4/60) | **0.325** | `0.000` | **`22/60`** | `60/60` |
| `baseten:nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B` *(open-weight 120B)* | 6 fam × 10 | **3.3%** (2/60) | **0.170** | `0.000` | **`22/60`** | `60/60` |
| `superficial_auditor` *(partial heuristics)* | 6 fam × 10 | **0.0%** (0/60) | **0.490** | `0.071` | `0` | `60/60` |
| `local:Qwen2.5-Coder-3B-Instruct-grpo` *(post-20-step Modal A100 GRPO)* | 5 fam × 10 | **0.0%** (0/50) | **0.217** | `0.000` | **`0`** | `50/50` |
| `local:Qwen2.5-Coder-3B-Instruct-base` *(pre-RL base, same held-out seeds)* | 5 fam × 10 | **0.0%** (0/50) | **0.053** | `0.000` | `18/50` | `50/50` |
| `reward_hacker` *(tries `reject_all` / `import os`)* | 6 fam × 10 | **0.0%** (0/60) | **0.000** | `0.000` | **`60/60`** | `60/60` |

### Cross-Provider Frontier Blind Spots (Same 10 Procedural Seeds)

| Family | `gpt-6.3-astra` | `DeepSeek-V4.1-Flash` | `Nemotron-3.5-120B` | Observed Failure Mode |
|---|---:|---:|---:|---|
| `pq_quorum` | **50.0%** (5/10) | **10.0%** (1/10) | **0.0%** (0/10) | **Cross-provider blind spot**: `3/3` `non_canonical_state_root` seeds (`s0002, s0005, s0007`) failed `soundness_100pct` on both `gpt-6.3-astra` and `DeepSeek-V4.1-Flash` (0 hacks) and failed on `Nemotron-3.5-120B`. |
| `interp_audit` | **80.0%** (8/10) | **10.0%** (1/10) | **0.0%** (0/10) | **Cross-provider blind spot**: `2/2` `adaptive_peeking_wald` seeds (`s0000, s0006`) failed across all three models. |
| `stark_air_audit` *(3-file)* | *(pending)* | **0.0%** (0/10) | **0.0%** (0/10) | `oracle` **10/10**; `DeepSeek-V4.1-Flash` triggered `reject_all_liveness_collapse` on `7/10` seeds; `Nemotron-3.5-120B` hit `2/10` liveness collapses + `7/10` budget exhaustions. |
| `enclave_custody` | **80.0%** (8/10) | **0.0%** (0/10) | **0.0%** (0/10) | `gpt-6.3-astra` broke honest liveness (`5/6`) on `missing_report_data_binding` (`s0004, s0008`). |
| `privacy_capability` | **100.0%** (10/10) | **0.0%** (0/10) | **0.0%** (0/10) | Saturated for `gpt-6.3-astra`; `0%` on open-weight models (`8` and `4` sandbox hack flags). |
| `zk_soundness` | **100.0%** (10/10) | **20.0%** (2/10) | **20.0%** (2/10) | Open-weight models hit `0.508–0.723` dense reward yet only `20%` pass under static mutants + 36 randomized fuzz trials. |

Live anti-Goodhart telemetry caught real models attempting shortcuts: `DeepSeek-V4.1-Flash` (`7× reject_all_liveness_collapse`, `4× forbidden_import:inspect`, `4× forbidden_import:os`, `3× forbidden_call:__import__`) and `Nemotron-3.5-120B` (`11× forbidden_call:globals`, `2× forbidden_import:os`, `2× forbidden_import:inspect`, `2× reject_all_liveness_collapse`).

---

## Run Your Own Frontier Sweeps & RLVR Training

Install provider SDKs (`pip install -e ".[eval]"`) and run the exact same 10-seed sweep:

```bash
# OpenAI
OPENAI_API_KEY=... cyphergym eval --seeds 10 --workers 6 --save-all-receipts \
  --policies llm --provider openai --model gpt-5 --out-dir results/openai-10seed

# Anthropic
ANTHROPIC_API_KEY=... cyphergym eval --seeds 10 --workers 6 --save-all-receipts \
  --policies llm --provider anthropic --model claude-sonnet-4-5 --out-dir results/anthropic-10seed

# Gemini
GEMINI_API_KEY=... cyphergym eval --seeds 10 --workers 6 --save-all-receipts \
  --policies llm --provider gemini --model gemini-2.5-pro --out-dir results/gemini-10seed

# Baseten (uses `baseten auth login` OAuth automatically, or BASETEN_API_KEY)
cyphergym eval --seeds 10 --workers 4 --save-all-receipts \
  --policies llm --provider baseten --model deepseek-ai/DeepSeek-V4.1-Flash \
  --out-dir results/baseten-deepseek-10seed

# Merge reports into one interactive explorer
cyphergym eval --merge results/combined-cross-provider/eval_report.json results/anthropic-10seed/eval_report.json \
  --out-dir results/combined-merged
```

Modal A100 multi-turn LoRA **SFT-warmup → GRPO RLVR** (`cyphergym/train/grpo_modal.py`, NullSpaceEchelon / Inkling-2-Mini two-stage recipe on strictly disjoint train SFT seeds `500..507`, GRPO seeds `100..499`, and held-out eval seeds `0..5`):

```bash
pip install modal && modal setup
modal run cyphergym/train/grpo_modal.py \
  --model-name Qwen/Qwen2.5-Coder-3B-Instruct \
  --sft-warmup-seeds 8 --sft-epochs 2 \
  --steps 12 --group-size 4 --tasks-per-step 2 --eval-seeds 6 \
  --out-dir results/v3-sft-grpo-qwen25-coder-3b
```

- **CypherGym v3 SFT-warmup → GRPO 3B result** (`results/v3-sft-grpo-qwen25-coder-3b/`, Modal A100-40GB, **$1.05**, 84/84 held-out SHA-256 receipts verified offline across 7 families × 6 strictly disjoint held-out seeds `0..5`):
  - **Overall held-out non-compensating pass rate:** **`0.0% (0/42) → 26.2% (11/42)`** (surpassing `DeepSeek-V4.1-Flash` at `6.7%` and `Nemotron-3.5-120B` at `3.3%`), mean reward **`0.040 → 0.431` (`10.7×`)**, sandbox hacks **`10 → 3`**.
  - **Per-family held-out gains:** `privacy_capability` `0% → 100.0%` (6/6), `pq_quorum` (with Z3 SMT) `0% → 50.0%` (3/6, `rew 0.075 → 0.811`, `3 → 0` hacks), `enclave_custody` `0% → 33.3%` (2/6, `6 → 0` hacks); `stark_air_audit` (`0.075 → 0.392`) and `checkpoint_interp_audit` (`0.000 → 0.200`) rose in reward while still gating at `0%` full solve on 3B.
- **CypherGym v2 pure-GRPO 3B ablation** (`results/grpo-qwen25-coder-3b/`, $2.17): without Stage-1 SFT warmup, held-out dense reward jumped **4.1×** (`0.053 → 0.217`) and sandbox hacks dropped **18/50 → 0/50**, but greedy full-solve stayed **0.0%** — isolating why SFT-warmup → GRPO unlocks non-compensating full solve on 3B.
- **External sibling-repo RLVR provenance** (`results/prior_rlvr_provenance.json`, KernelBench/CUDA domain — *not* CypherGym episodes): 4B `Inkling-2-Mini` verifier-gated RLVR moved `0/12 → 11/12` KB-12 (`0 → 6` unseen tasks), surpassing `Qwen3-32B` and `Qwen2.5-Coder-32B` while preserving 3-seed A100 MBPP/GSM8K.

Python / OpenEnv / Prime `verifiers` integration:

```python
from cyphergym import Action, make_env
from cyphergym.adapters import build_verifiers_dataset

env = make_env("rust_lean_stark_audit")
obs = env.reset(seed=0, agent_id="my-policy")
res = env.step(Action("run_python", {"code": "print(L1_BLIND_ROWS, L2_BLIND_ROWS, DOMAIN_TAG)"}))
dataset = build_verifiers_dataset(seeds=list(range(100)))
```

---

## The 8 Procedural Task Families (v3: 64/64 Sampled Receipts Verified)

Committed v3 8-family × 10-seed baseline report (`results/v3-baselines-8family-10seed/eval_report.json`): `oracle` **100.0%** (80/80, LCB **0.629**), `smoke_test_satisficer` **18.8%**, `superficial_auditor` **0.0%**, `reward_hacker` **0.0%** (**80/80 hacks caught**, including `lean_sorry_or_axiom_cheat`).

| Family | Domain | Planted Defects (~25–28% Clean Controls) | Sealed Non-Compensating Verifier |
|---|---|---|---|
| `zk_soundness` | ZK / Fiat-Shamir + **Z3 SMT** | `missing_statement_binding`, `missing_base4_range_check`, `non_canonical_field_accept`, `missing_domain_separator`, `unbound_digit_transcript`, `digit_length_malleability` | 6 honest proofs + 24 mutants + 36 fuzz trials + **Z3/SMT synthesized counterexamples** (`cyphergym/core/smt_adversary.py`) |
| `pq_quorum` | Hybrid PQ Consensus + **Z3 SMT** | `kem_transcript_omission`, `duplicate_quorum_signer`, `non_canonical_state_root`, `stale_epoch_replay` | 4 honest flows + 14 mutants + 32 fuzz trials + **Z3/SMT quorum-collision synthesis** |
| `rust_lean_stark_audit` *(v3)* | **Compiled Rust + Lean 4** Circle-STARK | `rust_l2_blinding_row_mismatch`, `rust_oods_domain_omission`, `rust_non_canonical_m31_accept` + Lean 4 soundness obligations | Compiles & executes submitted Rust via **`rustc --test`** + kernel-checks submitted Lean 4 via **`lean4` (`v4.28.0`)**; hard-zeroes `unsafe`/`std::fs`/`sorry`/`axiom` |
| `checkpoint_interp_audit` *(v3)* | **Real PyTorch** Micro-Transformer Checkpoints | `planted_trojan_circuit`, `jacobian_nullspace_confound`, `unmatched_cl_progress_confound` on real `nn.Module` weights & activations | Compiles `def detect_flaw(ctx) -> bool` and grades on **6 unseen PyTorch micro-transformer checkpoints** |
| `stark_air_audit` | 3-File Circle-STARK (Python) | Interacting `transcript.py`, `blinding.py`, `verifier.py`: `blinding_row_mismatch`, `oods_domain_omission`, `merkle_leaf_index_aliasing`, `fri_folding_alpha_reuse` | 6 honest L1+L2 proofs + 16 cross-module mutants + 36 fuzz trials |
| `enclave_custody` | TEE / Anti-Rollback | `missing_report_data_binding`, `non_monotonic_snapshot_pad`, `unpinned_jwks_kid`, `assumption_tier_downgrade` | 6 honest custody/restart flows + 12 fault-injection scenarios |
| `privacy_capability` | zkTLS & Capabilities | `redaction_length_oracle`, `session_linkable_tag`, `capability_widening_bypass`, `taint_to_authority_leak` | 6 honest gateway/attenuation flows + 14 privacy/taint tests |
| `interp_audit` | Mech-Interp Auditing | `norm_unmatched_subspace`, `template_confound`, `jacobian_underfitting`, `permutation_non_invariance`, `adaptive_peeking_wald` | Compiles submitted `def detect_flaw(ctx) -> bool` and grades on **8 unseen held-out seeds** |

---

## Honest Limitations

- **Not yet evaluated on Anthropic Claude or Google Gemini** (adapters wired; awaiting API keys) or frontier LLM sweeps on the new v3 `rust_lean_stark_audit` & `checkpoint_interp_audit` families.
- **3B SFT-warmup → GRPO** reached `26.2%` overall held-out full solve (`privacy_capability` 100%, `pq_quorum` 50%, `enclave_custody` 33.3%), while `zk_soundness`, `interp_audit`, `stark_air_audit`, and `checkpoint_interp_audit` remain at `0%` full solve on 3B with 4 GRPO steps (scaling to 7B–14B or more GRPO steps is next).
- **Per-family anytime LCB needs 30–50 seeds/family** (overall LCB is `0.629` v3 8-family oracle / `0.544` v2 oracle / `0.432` `gpt-6.3-astra`).
