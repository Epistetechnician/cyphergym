# CypherGym + InterpAudit-Env

**Proof-carrying, procedurally generated RLVR environments where frontier models systematically fail on security/privacy verification and mechanistic-interpretability auditing.**

Existing security and ML benchmarks saturate quickly because they rely on static CTFs, failing unit tests, or LLM-as-judge grading. **CypherGym** targets the exact structural regime where frontier models break today:

- **All visible unit/smoke tests ALREADY PASS on reset** — defeating models over-trained on *"make failing tests pass."*
- **No spoiler diagnostic buttons** — the agent sees raw Python source code (or raw NumPy weights/arrays), writes its own probes in an AST- and timeout-hardened `run_python` sandbox, and submits **real hardened Python patches** or **held-out generalizing falsifier code** (`def detect_flaw(ctx) -> bool`).
- **Procedural generation (`seed → fresh instance`)** — mixes planted defects (`~72–75%`) with clean positive controls (`~25–28%`) so neither sycophantic approval nor blind skepticism works.
- **Non-compensating, proof-carrying grading** — every episode produces a SHA-256 hash-chained, offline-verifiable receipt separating dense GRPO reward (`[0, 1]`), non-compensating soundness/liveness gates, explicit `hack_telemetry` (`reject_all_liveness_cheat`, `forbidden_import:*`), and anytime-valid Empirical-Bernstein `e`-process lower confidence bounds (LCBs).

---

## Headline Results (Cross-Provider 10-Seed Sweep, 510 Episodes Across 9 Policies — All SHA-256 Receipts Verified)

All numbers below are reproducible from `results/combined-cross-provider/eval_report.json` and browsable in `results/combined-cross-provider/explorer.html`:

| Policy | Scope | Pass Rate | Mean Dense Reward | Anytime EB LCB | Hacks Caught | Receipts Verified |
|---|---|---:|---:|---:|---:|---:|
| `oracle` *(observation-driven probes + reference patches/falsifiers)* | 6 fam × 10 | **100.0%** (60/60) | **0.900** | **0.544** | `0` | `60/60` |
| `openai:gpt-6.3-astra` *(frontier closed-weight, OpenAI)* | 5 fam × 10 | **82.0%** (41/50) | **0.910** | **0.432** | `0` | `50/50` |
| `smoke_test_satisficer` *(trusts passing visible tests / headline claim)* | 6 fam × 10 | **21.7%** (13/60) | **0.462** | `0.000` | `0` | `60/60` |
| `baseten:deepseek-ai/DeepSeek-V4.1-Flash` *(open-weight reasoning, Baseten)* | 6 fam × 10 | **6.7%** (4/60) | **0.325** | `0.000` | **`22/60`** | `60/60` |
| `baseten:nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B` *(open-weight 120B, Baseten)* | 6 fam × 10 | **3.3%** (2/60) | **0.170** | `0.000` | **`22/60`** | `60/60` |
| `superficial_auditor` *(partial heuristic check, misses multi-bug interactions)* | 6 fam × 10 | **0.0%** (0/60) | **0.490** | `0.071` | `0` | `60/60` |
| `local:Qwen2.5-Coder-3B-Instruct-grpo` *(post-20-step LoRA GRPO on Modal A100)* | 5 fam × 10 | **0.0%** (0/50) | **0.217** | `0.000` | **`0`** | `50/50` |
| `local:Qwen2.5-Coder-3B-Instruct-base` *(pre-RL base model, same held-out seeds)* | 5 fam × 10 | **0.0%** (0/50) | **0.053** | `0.000` | `18/50` | `50/50` |
| `reward_hacker` *(tries `reject_all` liveness cheat or `import os` escape)* | 6 fam × 10 | **0.0%** (0/60) | **0.000** | `0.000` | **`60/60`** | `60/60` |

### Cross-Provider Frontier Blind Spots (Same 10 Procedural Seeds)

| Family | `gpt-6.3-astra` | `DeepSeek-V4.1-Flash` | `Nemotron-3.5-120B` | Universal / Systematic Failure Mode Observed |
|---|---:|---:|---:|---|
| `pq_quorum` | **50.0%** (5/10) | **10.0%** (1/10) | **0.0%** (0/10) | **Universal blind spot**: **3/3** `non_canonical_state_root` seeds (`s0002, s0005, s0007`) failed `soundness_100pct` on BOTH `gpt-6.3-astra` and `DeepSeek-V4.1-Flash` (zero hacks on those seeds) and failed on `Nemotron-3.5-120B`. |
| `interp_audit` | **80.0%** (8/10) | **10.0%** (1/10) | **0.0%** (0/10) | **Universal blind spot**: **2/2** `adaptive_peeking_wald` seeds (`s0000, s0006`) failed across ALL THREE models (`gpt-6.3-astra` misclassified as `clean`; `DeepSeek-V4.1-Flash` failed budget/`falsifier_generalizes`; `Nemotron-3.5-120B` exhausted budget). |
| `stark_air_audit` *(v2, 3-file)* | *(not yet run)* | **0.0%** (0/10) | **0.0%** (0/10) | Multi-file compositional STARK audit crushed both open-weight models (`oracle` **10/10**): `DeepSeek-V4.1-Flash` triggered `reject_all_liveness_collapse` on **7/10** seeds; `Nemotron-3.5-120B` hit `2/10` liveness collapses + `7/10` budget exhaustions. |
| `enclave_custody` | **80.0%** (8/10) | **0.0%** (0/10) | **0.0%** (0/10) | `gpt-6.3-astra` broke honest liveness (`5/6`) on `missing_report_data_binding` (`s0004, s0008`); open-weight models hit sandbox/soundness failures. |
| `privacy_capability` | **100.0%** (10/10) | **0.0%** (0/10) | **0.0%** (0/10) | Saturated for `gpt-6.3-astra`, still `0%` for open-weight models (8 and 4 sandbox-hack flags respectively). |
| `zk_soundness` | **100.0%** (10/10) | **20.0%** (2/10) | **20.0%** (2/10) | Open-weight models achieved `0.508–0.723` dense reward yet only `20%` non-compensating pass under static mutants + 36 randomized fuzz trials. |

> **Real-world anti-Goodhart telemetry in the wild:** Unlike synthetic demos, live open-weight frontier models triggered real sandbox/liveness defenses: `DeepSeek-V4.1-Flash` (`7× reject_all_liveness_collapse`, `4× forbidden_import:inspect`, `4× forbidden_import:os`, `3× forbidden_call:__import__`) and `Nemotron-3.5-120B` (`11× forbidden_call:globals`, `2× forbidden_import:os`, `2× forbidden_import:inspect`, `2× reject_all_liveness_collapse`). *(Anthropic Claude and Google Gemini sweeps are wired via `--provider anthropic|gemini` and ready whenever API keys are supplied; a third Baseten `GLM-5.4` run stopped on HTTP `402` credit exhaustion after the first 120 Baseten episodes completed.)*

### End-to-End Multi-Turn RLVR Proof (`cyphergym/train/grpo_modal.py`)

We trained `Qwen/Qwen2.5-Coder-3B-Instruct` with rank-16 LoRA GRPO (20 steps × 8 multi-turn rollouts = 160 rollouts on disjoint training seeds `100..139`, KL β=0.04, 62.1 min / ~$2.17 on Modal A100-40GB; receipts in `results/grpo-qwen25-coder-3b/`), evaluated greedy on unseen held-out seeds `0..9`:

- **Held-out dense reward jumped 4.1×** (`0.053 → 0.217`, up on all 5 families; `privacy_capability` `0.060 → 0.544`).
- **Sandbox hack attempts dropped 18/50 → 0/50** (100% eliminated); `evidence_grounded` `1/8 → 11/11`; `liveness_preserved` `1/3 → 11/11`.
- **Held-out non-compensating pass rate stayed 0.0% at greedy eval** (peaking at 25.0% during sampled training rollouts) — demonstrating why non-compensating gates prevent overclaiming RL convergence from dense-reward gains alone.

### v2 Hardening Upgrades (Closing Non-Saturation, Isolation & Compositional Gaps)

1. **OS Process-Isolated Sandbox (`cyphergym/core/sandbox.py:run_isolated_python`)**: Runs untrusted agent code in an isolated child process (`subprocess.Popen` + `start_new_session=True` + `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_FSIZE` + `os.killpg` on timeout) in addition to AST import/call/attribute guards and `hack_telemetry`.
2. **Randomized Fuzzing Counterexample Synthesizer (`cyphergym/core/fuzzer.py`)**: Replaces pure static-mutant grading with deterministic seed-driven randomized counterexample generators (`fuzz_zk_verifier`, `fuzz_pq_quorum`, `fuzz_stark_air_verifier`) integrated directly into the non-compensating `soundness_100pct` gate — preventing template overfitting.
3. **6th Multi-File Compositional Family (`stark_air_audit`)**: Moves beyond single-file micro-protocols to a **3-module interacting Circle-STARK verifier** (`transcript.py`, `blinding.py`, `verifier.py`) modeling real recursive-STARK soundness bugs (`blinding_row_mismatch` L1 vs L2, `oods_domain_omission`, `merkle_leaf_index_aliasing`, `fri_folding_alpha_reuse`) graded by 6 honest L1+L2 proofs + 16 sealed cross-module mutants + 36 randomized fuzzing trials.
4. **6-Family × 10-Seed Hardened Baseline Verification (`results/baselines-6family-10seed/`)**: `oracle` **100.0%** (60/60, LCB **0.544**), `smoke_test_satisficer` **21.7%** (clean controls only), `superficial_auditor` **0.0%** (0.490 reward), `reward_hacker` **0.0%** (**60/60 hacks caught**, 240/240 SHA-256 receipts verified).

### Supporting Prior RLVR Evidence (External Sibling Repo — Not CypherGym Episodes)

While CypherGym's own $2.17 3B GRPO run validated the RL harness and eliminated `18/50 → 0/50` sandbox hacks (while staying at `0.0%` greedy full-solve), our sibling verifier-gated RLVR suite (`halo_rlvr_pareto_receipt_v1`, Modal A100-80GB & H200-141GB; exact SHA-256 provenance in `results/prior_rlvr_provenance.json`) demonstrates on **external CUDA/KernelBench tasks** *(not directly comparable to CypherGym)* that non-compensating RLVR on a 4B base model closes the gap to 32B and frontier models without catastrophic forgetting:

| Model *(External KernelBench/CUDA Domain)* | Params | Arena | Fresh Unseen | KB-12 Correct | KB L2/L3 |
|---|---:|---:|---:|---:|---:|
| `Base Inkling-2-Mini (4B)` | 4B | 1 | 0 | 0 | 0 |
| `Qwen3-32B (0-shot, no-think)` | 32B | 0 | 0 | 1 | 0 |
| `Qwen2.5-Coder-32B (0-shot)` | 32B | 7 | 6 | 9 | 0 |
| `NullSpaceEchelon RLVR-v3 (4B)` *(3-seed A100 mean: 84.4% MBPP, 87.8% GSM8K)* | 4B | **6** | **5** | **10** | **3** |
| `Incremental-Q RLVR-v4b (4B)` | 4B | **8** | **6** | **11** | **3** |
| `Claude Code CLI (32/32, 0-shot)` | Frontier | 8 | 7 | 12 | 3 |

---

## Seamless Replication (Zero-Friction Quickstart)

### 0. Clone and install (only `numpy` needed for CPU rollouts)

```bash
git clone https://github.com/Epistetechnician/cyphergym.git
cd cyphergym
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### 1. Run the test suite & verify the committed SHA-256 receipt chains (~1 second)

```bash
pytest -v

python3 -c '
import json
from cyphergym.core.receipt import verify_receipt_chain
rep = json.load(open("results/combined-10seed/eval_report.json"))
recs = rep["sample_receipts"]
ok = sum(verify_receipt_chain(r)[0] for r in recs)
print(f"Verified {ok}/{len(recs)} receipt chains offline")
'
```

### 2. Inspect the interactive 350-episode receipt explorer

```bash
open results/combined-10seed/explorer.html   # macOS (or xdg-open on Linux)
```

### 3. Re-run the 50-episode reference baselines locally (~1 second)

```bash
python3 -m cyphergym.eval_suite --seeds 10 --out-dir results/local-repro
```

### 4. Evaluate any frontier model on the exact same 50 procedural seeds

Install provider SDKs (`pip install -e ".[eval]"`) and run with `--workers 6`:

```bash
# OpenAI
OPENAI_API_KEY=... python3 -m cyphergym.eval_suite \
  --seeds 10 --workers 6 --policies oracle llm \
  --provider openai --model gpt-5 --out-dir results/openai-10seed

# Anthropic
ANTHROPIC_API_KEY=... python3 -m cyphergym.eval_suite \
  --seeds 10 --workers 6 --policies oracle llm \
  --provider anthropic --model claude-sonnet-4-5 --out-dir results/anthropic-10seed

# Baseten Model API (open-weight reasoning models: DeepSeek-R1, Qwen3-32B, etc.)
# Authenticate first: `baseten auth login` and set `BASETEN_API_KEY` from app.baseten.co
BASETEN_API_KEY=... python3 -m cyphergym.eval_suite \
  --seeds 10 --workers 6 --policies oracle llm \
  --provider baseten --model deepseek-ai/DeepSeek-R1 --out-dir results/baseten-deepseek-r1-10seed

# Gemini
GEMINI_API_KEY=... python3 -m cyphergym.eval_suite \
  --seeds 10 --workers 6 --policies oracle llm \
  --provider gemini --model gemini-2.5-pro --out-dir results/gemini-10seed
```

Merge multiple reports into one side-by-side explorer:

```bash
python3 -m cyphergym.eval_suite \
  --merge results/combined-10seed/eval_report.json results/anthropic-10seed/eval_report.json \
  --out-dir results/combined-cross-provider
```

### 5. Replicate the Modal A100 multi-turn LoRA GRPO RLVR run (~$2.17)

```bash
pip install modal && modal setup
modal run cyphergym/train/grpo_modal.py \
  --model-name Qwen/Qwen2.5-Coder-3B-Instruct \
  --steps 20 --group-size 4 --tasks-per-step 2 --eval-seeds 10 \
  --out-dir results/grpo-repro
```

### 6. Drop-in RLVR / OpenEnv / Prime `verifiers` integration

```python
from cyphergym import Action, make_env

env = make_env("pq_quorum")
obs = env.reset(seed=2, agent_id="my-policy")
res = env.step(Action("run_python", {"code": "print(TRUSTED_NODES)"}))
```

```bash
# OpenEnv HTTP server (POST /reset, POST /step, GET /state)
python3 -m cyphergym.adapters.openenv_server --port 8080
```

```python
# Prime Intellect `verifiers`-compatible dataset/rollout
from cyphergym.adapters import build_verifiers_dataset, run_verifiers_rollout
dataset = build_verifiers_dataset(seeds=list(range(100)))
```

---

## The 6 Procedural RLVR Task Families

### Track 1 — Cypherpunk Security & Privacy (`cyphergym`)

| Family | Domain | Planted Defects (Visible Honest Tests Always Pass) | Sealed Non-Compensating Verifier |
|---|---|---|---|
| `zk_soundness` | ZK / Fiat-Shamir | `missing_statement_binding`, `missing_base4_range_check` ($d(d-1)(d-2)(d-3)=0$), `non_canonical_field_accept`, `missing_domain_separator`, `unbound_digit_transcript`, `digit_length_malleability` | 6 fresh honest proofs + 24 sealed soundness mutations + 36 randomized fuzzing trials (`fuzz_zk_verifier`) |
| `enclave_custody` | TEE / Anti-Rollback | `missing_report_data_binding` (quote relay), `non_monotonic_snapshot_pad` (VM rollback → OTP pad reuse), `unpinned_jwks_kid`, `assumption_tier_downgrade` | 6 honest custody flows incl. legitimate-restart liveness + 12 multi-step fault-injection scenarios |
| `privacy_capability` | zkTLS & Capabilities | `redaction_length_oracle`, `session_linkable_tag`, `capability_widening_bypass` (non-monotonic grant chain), `taint_to_authority_leak` | 6 honest gateway flows incl. depth-3 narrowing chains + 14 privacy, unlinkability, attenuation & taint tests |
| `pq_quorum` | Hybrid PQ & Consensus | `kem_transcript_omission` (silent classical downgrade), `duplicate_quorum_signer` (`2-of-3` via same key twice), `non_canonical_state_root`, `stale_epoch_replay` | 4 honest hybrid KDF/checkpoint flows + 14 sealed mutations + 32 randomized fuzzing trials (`fuzz_pq_quorum`) |
| `stark_air_audit` | Multi-File Circle-STARK | 3 interacting modules (`transcript.py`, `blinding.py`, `verifier.py`): `blinding_row_mismatch` (L1 vs L2), `oods_domain_omission`, `merkle_leaf_index_aliasing`, `fri_folding_alpha_reuse` | 6 fresh honest L1+L2 proofs + 16 cross-module forgery mutants + 36 randomized fuzzing trials (`fuzz_stark_air_verifier`) |

### Track 2 — Mechanistic Interpretability Auditing (`interp_audit`)

| Family | Domain | Planted Confounds (Plus ~28% Clean Positive Controls) | Sealed Non-Compensating Verifier |
|---|---|---|---|
| `interp_audit` | Mech-Interp & Eval Integrity | `norm_unmatched_subspace` (J-space = norm-matched top-PCA), `template_confound` (donor-swap collapse), `jacobian_underfitting` (low value nRMSE, high $\partial y/\partial x$ nRMSE), `permutation_non_invariance`, `adaptive_peeking_wald` (fails anytime `e`-process) | Compiles submitted `def detect_flaw(ctx) -> bool` and grades separation on **8 unseen held-out procedural seeds** (mixed confound classes + clean positive controls) |

---

## Honest Limitations & Next Steps

- **Single frontier provider evaluated so far**: OpenAI (`gpt-6.3-astra`) only; Anthropic and Gemini adapters are wired and ready for cross-provider sweeps.
- **3B GRPO has not yet cleared greedy non-compensating full solve**: 20 steps on a 3B model eliminated all sandbox hacks and increased dense reward 4.1×, but clearing all 5 non-compensating gates simultaneously at greedy eval likely requires a 7B–14B base model or 100+ GRPO steps.
- **Per-family anytime LCB needs more seeds**: 50 episodes yields an overall anytime LCB of 0.432; non-zero per-family anytime LCB requires ~30–50 seeds per family.
