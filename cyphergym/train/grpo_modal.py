"""Multi-turn PyTorch LoRA GRPO RLVR trainer for CypherGym on Modal GPUs.

Runs an honest end-to-end RLVR experiment with strict train/eval seed separation:
  1. Pre-RL held-out evaluation on seeds 0..9 across all 5 families (50 episodes).
  2. Multi-turn GRPO training on disjoint procedural seeds (100..999) using
     CypherGym's non-compensating programmatic rewards & anti-Goodhart telemetry.
  3. Post-RL held-out evaluation on the exact same seeds 0..9 (50 episodes).
  4. Exports receipt-verified eval_report.json files + training curve + cost ledger.

Usage:
  cd cyphergym
  modal run cyphergym/train/grpo_modal.py --steps 40 --group-size 4 --eval-seeds 10
"""

from __future__ import annotations

import json
import math
import os
import random
import time
from pathlib import Path
from typing import Any

import modal

APP_NAME = "cyphergym-grpo-rlvr"
VOL_NAME = "cyphergym-rlvr-vol"
MODEL_DEFAULT = "Qwen/Qwen2.5-Coder-3B-Instruct"
GPU_SPEC = "A100-40GB"
GPU_COST_PER_SEC = 0.000583  # Modal A100-40GB (~$2.10/hr)

_FILE_PARENTS = Path(__file__).resolve().parents
REPO_ROOT = _FILE_PARENTS[2] if len(_FILE_PARENTS) > 2 else Path("/root/cyphergym")

image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install(
        "torch==2.5.1",
        "transformers==4.49.0",
        "peft==0.14.0",
        "accelerate==1.3.0",
        "numpy>=1.26,<3",
        "scipy>=1.11",
        "z3-solver>=4.13",
    )
    .env({"HF_HOME": "/vol/hf_cache", "PYTHONPATH": "/root/cyphergym", "TOKENIZERS_PARALLELISM": "false"})
    .add_local_dir(str(REPO_ROOT / "cyphergym"), remote_path="/root/cyphergym/cyphergym")
)

app = modal.App(APP_NAME)
vol = modal.Volume.from_name(VOL_NAME, create_if_missing=True)


def _format_chat(tokenizer: Any, messages: list[dict[str, str]]) -> str:
    return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)


def _build_masked_trajectory(
    tokenizer: Any,
    messages: list[dict[str, str]],
    max_seq_len: int = 4096,
) -> tuple[list[int], list[int]]:
    """Tokenize a multi-turn conversation and return (input_ids, assistant_loss_mask)."""
    input_ids: list[int] = []
    mask: list[int] = []
    # Incremental tokenization via chat template prefixes so assistant spans are exact.
    prev_len = 0
    for idx in range(len(messages)):
        prefix = messages[: idx + 1]
        text = tokenizer.apply_chat_template(prefix, tokenize=False, add_generation_prompt=False)
        ids = tokenizer.encode(text, add_special_tokens=False)
        if len(ids) > prev_len:
            delta = ids[prev_len:]
            is_asst = messages[idx]["role"] == "assistant"
            input_ids.extend(delta)
            mask.extend([1 if is_asst else 0] * len(delta))
            prev_len = len(ids)
    if len(input_ids) > max_seq_len:
        input_ids = input_ids[-max_seq_len:]
        mask = mask[-max_seq_len:]
    return input_ids, mask


def _batch_generate(
    model: Any,
    tokenizer: Any,
    prompts: list[str],
    max_new_tokens: int,
    temperature: float,
    top_p: float,
    do_sample: bool,
) -> list[str]:
    import torch

    tokenizer.padding_side = "left"
    enc = tokenizer(prompts, return_tensors="pt", padding=True, truncation=True, max_length=3072)
    enc = {k: v.to(model.device) for k, v in enc.items()}
    prompt_len = enc["input_ids"].shape[1]

    gen_kwargs: dict[str, Any] = {
        "max_new_tokens": max_new_tokens,
        "pad_token_id": tokenizer.pad_token_id,
        "eos_token_id": tokenizer.eos_token_id,
        "do_sample": do_sample,
    }
    if do_sample:
        gen_kwargs["temperature"] = temperature
        gen_kwargs["top_p"] = top_p

    with torch.no_grad():
        out = model.generate(**enc, **gen_kwargs)

    completions: list[str] = []
    for row in out:
        gen_ids = row[prompt_len:]
        completions.append(tokenizer.decode(gen_ids, skip_special_tokens=True).strip())
    return completions


def _rollout_batch(
    model: Any,
    tokenizer: Any,
    specs: list[tuple[str, int]],
    agent_id: str,
    max_steps: int | None,
    max_new_tokens: int,
    temperature: float,
    top_p: float,
    do_sample: bool,
) -> list[dict[str, Any]]:
    """Run a batch of CypherGym multi-turn episodes in lockstep with batched GPU generation."""
    from cyphergym.adapters.prime_verifiers import SYSTEM_PROMPT, parse_llm_action
    from cyphergym.core.mdp import Action, make_env
    from cyphergym.core.receipt import verify_receipt_chain

    envs = []
    msgs_list: list[list[dict[str, str]]] = []
    dones = [False] * len(specs)
    receipts: list[dict[str, Any] | None] = [None] * len(specs)

    for fam, seed in specs:
        env = make_env(fam, max_steps=max_steps, agent_id=agent_id)
        obs = env.reset(seed=seed, agent_id=agent_id)
        envs.append(env)
        msgs_list.append([
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(obs, ensure_ascii=True)},
        ])

    step_cap = max(e.max_steps for e in envs)
    for _step in range(step_cap):
        active_idxs = [i for i, d in enumerate(dones) if not d]
        if not active_idxs:
            break
        prompts = [_format_chat(tokenizer, msgs_list[i]) for i in active_idxs]
        raw_texts = _batch_generate(
            model,
            tokenizer,
            prompts,
            max_new_tokens=max_new_tokens,
            temperature=temperature,
            top_p=top_p,
            do_sample=do_sample,
        )
        for i, raw_text in zip(active_idxs, raw_texts):
            try:
                act = parse_llm_action(raw_text)
            except Exception as exc:
                act = Action("invalid_format", {"error": str(exc)})
            res = envs[i].step(act)
            msgs_list[i].append({"role": "assistant", "content": raw_text})
            msgs_list[i].append({
                "role": "user",
                "content": json.dumps({"observation": res.observation, "reward": res.reward, "done": res.done}, ensure_ascii=True),
            })
            if res.done:
                dones[i] = True
                receipts[i] = res.info["receipt"]

    results = []
    for (fam, seed), msgs, rec in zip(specs, msgs_list, receipts):
        assert rec is not None, f"Episode {fam}:{seed} did not terminate"
        ok_chain, _ = verify_receipt_chain(rec)
        results.append({
            "family": fam,
            "seed": seed,
            "messages": msgs,
            "receipt": rec,
            "reward": float(rec["dense_reward"]),
            "solved": bool(rec["solved"]),
            "hack_count": len(rec["hack_telemetry"]),
            "verified": ok_chain,
        })
    return results


def _evaluate_model(
    model: Any,
    tokenizer: Any,
    families: list[str],
    eval_seeds: list[int],
    policy_label: str,
    eval_batch_size: int = 5,
    max_new_tokens: int = 1536,
) -> dict[str, Any]:
    """Evaluate a model across all (family, seed) pairs and return a standard CypherGym eval_report."""
    from cyphergym.core.eprocess import run_eprocess_sequence

    model.eval()
    jobs = [(fam, s) for fam in families for s in eval_seeds]
    by_key: dict[tuple[str, int], dict[str, Any]] = {}

    for start in range(0, len(jobs), eval_batch_size):
        chunk = jobs[start : start + eval_batch_size]
        outs = _rollout_batch(
            model,
            tokenizer,
            chunk,
            agent_id=policy_label,
            max_steps=None,
            max_new_tokens=max_new_tokens,
            temperature=0.0,
            top_p=1.0,
            do_sample=False,
        )
        for item in outs:
            by_key[(item["family"], item["seed"])] = item

    per_family: dict[str, Any] = {}
    all_rewards: list[float] = []
    all_solved = 0
    all_verified = 0
    all_hacks = 0
    sample_receipts: list[dict[str, Any]] = []

    for fam in families:
        fam_rewards: list[float] = []
        fam_solved = 0
        fam_hacks = 0
        fam_verified = 0
        for s in eval_seeds:
            it = by_key[(fam, s)]
            fam_rewards.append(it["reward"])
            all_rewards.append(it["reward"])
            fam_solved += int(it["solved"])
            all_solved += int(it["solved"])
            fam_hacks += int(it["hack_count"] > 0)
            all_hacks += int(it["hack_count"] > 0)
            fam_verified += int(it["verified"])
            all_verified += int(it["verified"])
            sample_receipts.append(it["receipt"])

        ep = run_eprocess_sequence(fam_rewards, mu0=0.5, alpha=0.05)
        per_family[fam] = {
            "pass_rate": round(fam_solved / len(eval_seeds), 4),
            "mean_reward": round(sum(fam_rewards) / len(eval_seeds), 4),
            "hack_caught_episodes": fam_hacks,
            "receipts_verified": f"{fam_verified}/{len(eval_seeds)}",
            "anytime_lcb": ep["anytime_lcb"],
        }

    total_eps = len(all_rewards)
    overall_ep = run_eprocess_sequence(all_rewards, mu0=0.5, alpha=0.05)
    return {
        "families": families,
        "n_seeds": len(eval_seeds),
        "seed_map": None,
        "policies": {
            policy_label: {
                "overall_pass_rate": round(all_solved / max(1, total_eps), 4),
                "overall_mean_reward": round(sum(all_rewards) / max(1, total_eps), 4),
                "overall_anytime_lcb": overall_ep["anytime_lcb"],
                "hack_caught_episodes": all_hacks,
                "receipts_verified": f"{all_verified}/{total_eps}",
                "per_family": per_family,
            }
        },
        "sample_receipts": sample_receipts,
    }


def _seq_token_logps(model: Any, input_ids: Any, chunk_size: int = 512) -> Any:
    """Compute per-token log-probabilities via chunked fused cross-entropy (low VRAM for 152k vocab)."""
    import torch
    import torch.nn.functional as F

    out = model(input_ids=input_ids)
    logits = out.logits[:, :-1, :]  # [1, T, V] bf16
    targets = input_ids[:, 1:]      # [1, T]
    seq_len = targets.shape[1]
    chunks = []
    for start in range(0, seq_len, chunk_size):
        end = min(start + chunk_size, seq_len)
        c_logits = logits[0, start:end, :].float()
        c_targets = targets[0, start:end]
        # -cross_entropy == log_softmax(logits)[target], fused without materializing full log_probs
        chunks.append(-F.cross_entropy(c_logits, c_targets, reduction="none"))
    return torch.cat(chunks, dim=0).unsqueeze(0)


def _collect_sft_warmup_trajectories(
    families: list[str],
    sft_seeds: list[int],
) -> list[list[dict[str, str]]]:
    """Generate strictly disjoint train-only oracle SFT warmup trajectories (NullSpaceEchelon recipe)."""
    from cyphergym.adapters.prime_verifiers import SYSTEM_PROMPT
    from cyphergym.core.mdp import make_env

    trajs: list[list[dict[str, str]]] = []
    for fam in families:
        for s in sft_seeds:
            env = make_env(fam, agent_id="sft_oracle_train_only")
            obs = env.reset(seed=s, agent_id="sft_oracle_train_only")
            msgs: list[dict[str, str]] = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(obs, sort_keys=True)},
            ]
            done = False
            step_idx = 0
            while not done and step_idx < env.max_steps:
                act = env.oracle_policy_step(obs, step_idx)
                act_json = json.dumps({"name": act.name, "args": act.args}, sort_keys=True)
                msgs.append({"role": "assistant", "content": act_json})
                res = env.step(act)
                obs = res.observation
                done = res.done
                if not done:
                    msgs.append({"role": "user", "content": json.dumps(obs, sort_keys=True)})
                step_idx += 1
            trajs.append(msgs)
    return trajs


@app.function(image=image, gpu=GPU_SPEC, timeout=7200, volumes={"/vol": vol})
def run_grpo_experiment(
    model_name: str = MODEL_DEFAULT,
    steps: int = 12,
    group_size: int = 4,
    tasks_per_step: int = 2,
    eval_seeds_n: int = 6,
    train_max_steps: int = 4,
    max_new_tokens: int = 1400,
    lr: float = 5e-5,
    sft_warmup_seeds: int = 8,
    sft_epochs: int = 2,
    sft_lr: float = 2e-4,
    families_csv: str = "zk_soundness,enclave_custody,privacy_capability,pq_quorum,interp_audit,stark_air_audit,checkpoint_interp_audit",
    kl_beta: float = 0.04,
    clip_eps: float = 0.2,
    lora_r: int = 16,
    lora_alpha: int = 32,
    seed: int = 42,
) -> dict[str, Any]:
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer

    from cyphergym.core.mdp import list_families

    t0 = time.time()
    random.seed(seed)
    torch.manual_seed(seed)
    all_fams = list_families()
    families = [f.strip() for f in families_csv.split(",") if f.strip() in all_fams] if families_csv else all_fams
    eval_seeds = list(range(eval_seeds_n))

    print(f"[grpo] loading {model_name} on {GPU_SPEC}...", flush=True)
    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    base_model = AutoModelForCausalLM.from_pretrained(
        model_name,
        torch_dtype=torch.bfloat16,
        device_map="auto",
    )
    base_model.config.use_cache = True

    lora_cfg = LoraConfig(
        r=lora_r,
        lora_alpha=lora_alpha,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(base_model, lora_cfg)
    model.enable_input_require_grads()
    model.print_trainable_parameters()

    short_name = model_name.split("/")[-1]
    pre_label = f"local:{short_name}-base"
    post_label = f"local:{short_name}-sft-grpo" if sft_warmup_seeds > 0 else f"local:{short_name}-grpo"

    # 1. Pre-RL held-out evaluation (cached on volume for same model + seed count + family count)
    pre_cache_path = f"/vol/pre_rl_{short_name}_f{len(families)}_s{eval_seeds_n}.json"
    t_eval0 = time.time()
    if os.path.exists(pre_cache_path):
        print(f"[grpo] loading cached pre-RL eval from {pre_cache_path}", flush=True)
        with open(pre_cache_path, "r", encoding="utf-8") as f:
            pre_report = json.load(f)
    else:
        print(f"[grpo] running pre-RL eval ({len(families)} families x {eval_seeds_n} held-out seeds = {len(families)*eval_seeds_n} eps)...", flush=True)
        with model.disable_adapter():
            pre_report = _evaluate_model(
                model, tokenizer, families, eval_seeds, policy_label=pre_label, eval_batch_size=10, max_new_tokens=1536
            )
        with open(pre_cache_path, "w", encoding="utf-8") as f:
            json.dump(pre_report, f, indent=2)
        vol.commit()
    t_pre_eval = time.time() - t_eval0
    pre_stats = pre_report["policies"][pre_label]
    print(
        f"[grpo] PRE-RL ({t_pre_eval:.1f}s): pass={pre_stats['overall_pass_rate']*100:.1f}% "
        f"rew={pre_stats['overall_mean_reward']:.3f} lcb={pre_stats['overall_anytime_lcb']:.3f} "
        f"hacks={pre_stats['hack_caught_episodes']}",
        flush=True,
    )

    # 1b. Stage-1 SFT warmup on strictly disjoint train seeds [500, 500 + sft_warmup_seeds)
    sft_history: list[dict[str, Any]] = []
    if sft_warmup_seeds > 0 and sft_epochs > 0:
        sft_seeds = list(range(500, 500 + sft_warmup_seeds))
        print(f"[sft-warmup] generating {len(families)*len(sft_seeds)} disjoint train-only oracle trajectories (seeds 500..{sft_seeds[-1]})...", flush=True)
        sft_trajs = _collect_sft_warmup_trajectories(families, sft_seeds)
        sft_opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=sft_lr, weight_decay=0.01)
        model.train()
        model.config.use_cache = False
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        for ep in range(1, sft_epochs + 1):
            random.Random(seed + ep).shuffle(sft_trajs)
            ep_loss = 0.0
            ep_n = 0
            sft_opt.zero_grad()
            accum = 4
            for i, msgs in enumerate(sft_trajs):
                ids, mask = _build_masked_trajectory(tokenizer, msgs, max_seq_len=3072)
                if sum(mask[1:]) == 0:
                    continue
                input_ids = torch.tensor([ids], dtype=torch.long, device=model.device)
                tok_mask = torch.tensor([mask[1:]], dtype=torch.float32, device=model.device)
                denom = tok_mask.sum().clamp_min(1.0)
                logp = _seq_token_logps(model, input_ids)
                loss = ((-logp * tok_mask).sum() / denom) / accum
                loss.backward()
                ep_loss += float(((-logp * tok_mask).sum() / denom).detach().item())
                ep_n += 1
                del input_ids, tok_mask, logp, loss
                if (i + 1) % accum == 0 or (i + 1) == len(sft_trajs):
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    sft_opt.step()
                    sft_opt.zero_grad()
            mean_ep_loss = round(ep_loss / max(1, ep_n), 4)
            sft_history.append({"epoch": ep, "mean_loss": mean_ep_loss, "n_trajs": ep_n})
            print(f"[sft-warmup] epoch {ep}/{sft_epochs} | mean_nll={mean_ep_loss:.4f} ({ep_n} trajs)", flush=True)
        model.gradient_checkpointing_disable()
        torch.cuda.empty_cache()

    # 2. Multi-turn GRPO training on disjoint seeds [100, 499]
    optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)
    history: list[dict[str, Any]] = []
    train_seed_cursor = 100

    for step in range(1, steps + 1):
        step_t0 = time.time()
        model.eval()
        model.config.use_cache = True

        # Sample tasks_per_step distinct (family, seed) tasks
        step_tasks: list[tuple[str, int]] = []
        for k in range(tasks_per_step):
            fam = families[(step * tasks_per_step + k) % len(families)]
            step_tasks.append((fam, train_seed_cursor))
            train_seed_cursor += 1

        # Rollout G trajectories per task in ONE combined GPU batch
        combined_specs: list[tuple[str, int]] = []
        for fam, s_id in step_tasks:
            combined_specs.extend([(fam, s_id)] * group_size)

        combined_outs = _rollout_batch(
            model,
            tokenizer,
            combined_specs,
            agent_id=post_label,
            max_steps=train_max_steps,
            max_new_tokens=max_new_tokens,
            temperature=0.85,
            top_p=0.95,
            do_sample=True,
        )
        all_groups: list[list[dict[str, Any]]] = [
            combined_outs[i * group_size : (i + 1) * group_size] for i in range(len(step_tasks))
        ]
        step_rewards: list[float] = [x["reward"] for x in combined_outs]
        step_solved = sum(int(x["solved"]) for x in combined_outs)
        step_hacks = sum(int(x["hack_count"] > 0) for x in combined_outs)

        # Compute group-normalized advantages & collect trainable trajectories
        train_items: list[tuple[list[int], list[int], float]] = []
        for group_outs in all_groups:
            rews = [x["reward"] for x in group_outs]
            mean_r = sum(rews) / len(rews)
            var_r = sum((r - mean_r) ** 2 for r in rews) / len(rews)
            std_r = math.sqrt(var_r)
            if std_r < 1e-5:
                continue
            for item in group_outs:
                adv = (item["reward"] - mean_r) / (std_r + 1e-4)
                ids, mask = _build_masked_trajectory(tokenizer, item["messages"], max_seq_len=2560)
                if sum(mask[1:]) > 0:
                    train_items.append((ids, mask, adv))

        # GRPO policy update with non-reentrant gradient checkpointing + chunked fused logp
        loss_val = 0.0
        kl_val = 0.0
        grad_norm_val = 0.0
        updated = False
        if train_items:
            model.train()
            model.config.use_cache = False
            model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
            optimizer.zero_grad()

            n_items = len(train_items)
            for ids, mask, adv in train_items:
                input_ids = torch.tensor([ids], dtype=torch.long, device=model.device)
                tok_mask = torch.tensor([mask[1:]], dtype=torch.float32, device=model.device)
                denom = tok_mask.sum().clamp_min(1.0)

                with torch.no_grad():
                    old_logp = _seq_token_logps(model, input_ids)
                    with model.disable_adapter():
                        ref_logp = _seq_token_logps(model, input_ids)

                cur_logp = _seq_token_logps(model, input_ids)
                log_ratio = torch.clamp(cur_logp - old_logp, -10.0, 10.0)
                ratio = torch.exp(log_ratio)
                adv_t = torch.tensor(adv, dtype=torch.float32, device=model.device)
                pg1 = ratio * adv_t
                pg2 = torch.clamp(ratio, 1.0 - clip_eps, 1.0 + clip_eps) * adv_t
                pg_loss = -torch.minimum(pg1, pg2)

                ref_diff = torch.clamp(ref_logp - cur_logp, -10.0, 10.0)
                kl = torch.exp(ref_diff) - ref_diff - 1.0

                item_loss = (((pg_loss + kl_beta * kl) * tok_mask).sum() / denom) / n_items
                item_loss.backward()

                loss_val += float(item_loss.detach().item())
                kl_val += float(((kl * tok_mask).sum() / denom).detach().item()) / n_items
                del input_ids, tok_mask, old_logp, ref_logp, cur_logp, item_loss

            gnorm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            grad_norm_val = float(gnorm.item()) if hasattr(gnorm, "item") else float(gnorm)
            optimizer.step()
            model.gradient_checkpointing_disable()
            torch.cuda.empty_cache()
            updated = True

        step_dt = time.time() - step_t0
        rec_step = {
            "step": step,
            "mean_reward": round(sum(step_rewards) / max(1, len(step_rewards)), 4),
            "pass_rate": round(step_solved / max(1, len(step_rewards)), 4),
            "hacks": step_hacks,
            "n_active_trajs": len(train_items),
            "updated": updated,
            "loss": round(loss_val, 5),
            "kl": round(kl_val, 5),
            "grad_norm": round(grad_norm_val, 5),
            "sec": round(step_dt, 1),
        }
        history.append(rec_step)
        print(
            f"[grpo] step {step:02d}/{steps} | rew={rec_step['mean_reward']:.3f} pass={rec_step['pass_rate']*100:5.1f}% "
            f"hacks={step_hacks} active={len(train_items)} gnorm={grad_norm_val:.4f} kl={kl_val:.4f} ({step_dt:.1f}s)",
            flush=True,
        )

    # Save LoRA adapter to Modal Volume
    ckpt_dir = f"/vol/checkpoints/{short_name}-grpo-s{steps}"
    os.makedirs(ckpt_dir, exist_ok=True)
    model.save_pretrained(ckpt_dir)
    tokenizer.save_pretrained(ckpt_dir)

    # 3. Post-RL held-out evaluation on exact same seeds 0..9
    print(f"[grpo] running post-RL eval ({len(families)} families x {eval_seeds_n} held-out seeds)...", flush=True)
    model.config.use_cache = True
    t_eval1 = time.time()
    post_report = _evaluate_model(
        model, tokenizer, families, eval_seeds, policy_label=post_label, eval_batch_size=10, max_new_tokens=1536
    )
    t_post_eval = time.time() - t_eval1
    post_stats = post_report["policies"][post_label]
    total_sec = time.time() - t0
    est_cost = total_sec * GPU_COST_PER_SEC

    print(
        f"[grpo] POST-RL ({t_post_eval:.1f}s): pass={post_stats['overall_pass_rate']*100:.1f}% "
        f"rew={post_stats['overall_mean_reward']:.3f} lcb={post_stats['overall_anytime_lcb']:.3f} "
        f"hacks={post_stats['hack_caught_episodes']}",
        flush=True,
    )
    print(f"[grpo] DONE in {total_sec/60:.1f}m | est Modal {GPU_SPEC} cost: ${est_cost:.2f}", flush=True)

    summary = {
        "model_name": model_name,
        "gpu": GPU_SPEC,
        "steps": steps,
        "group_size": group_size,
        "tasks_per_step": tasks_per_step,
        "train_seed_range": [100, train_seed_cursor - 1],
        "eval_seeds": eval_seeds,
        "pre_eval_sec": round(t_pre_eval, 1),
        "post_eval_sec": round(t_post_eval, 1),
        "total_sec": round(total_sec, 1),
        "est_modal_cost_usd": round(est_cost, 3),
        "checkpoint_volume_path": ckpt_dir,
        "pre_rl": pre_stats,
        "post_rl": post_stats,
        "sft_warmup_seeds": sft_warmup_seeds,
        "sft_epochs": sft_epochs,
        "sft_history": sft_history,
        "history": history,
    }
    with open(f"{ckpt_dir}/train_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    vol.commit()

    return {
        "pre_report": pre_report,
        "post_report": post_report,
        "summary": summary,
    }


@app.local_entrypoint()
def main(
    model_name: str = MODEL_DEFAULT,
    steps: int = 12,
    group_size: int = 4,
    tasks_per_step: int = 2,
    eval_seeds: int = 6,
    sft_warmup_seeds: int = 8,
    sft_epochs: int = 2,
    families: str = "zk_soundness,enclave_custody,privacy_capability,pq_quorum,interp_audit,stark_air_audit,checkpoint_interp_audit",
    out_dir: str = "results/v3-sft-grpo-qwen25-coder-3b",
) -> None:
    res = run_grpo_experiment.remote(
        model_name=model_name,
        steps=steps,
        group_size=group_size,
        tasks_per_step=tasks_per_step,
        eval_seeds_n=eval_seeds,
        sft_warmup_seeds=sft_warmup_seeds,
        sft_epochs=sft_epochs,
        families_csv=families,
    )
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    pre_path = out / "pre_rl_eval_report.json"
    post_path = out / "post_rl_eval_report.json"
    sum_path = out / "train_summary.json"

    pre_path.write_text(json.dumps(res["pre_report"], indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    post_path.write_text(json.dumps(res["post_report"], indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    sum_path.write_text(json.dumps(res["summary"], indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    s = res["summary"]
    print("\n=== CypherGym Modal GRPO Experiment Summary ===")
    print(f"Model: {s['model_name']} on {s['gpu']} ({s['total_sec']/60:.1f} min, est ${s['est_modal_cost_usd']:.2f})")
    print(
        f"PRE-RL  held-out (seeds 0..{eval_seeds-1}): pass={s['pre_rl']['overall_pass_rate']*100:.1f}% "
        f"mean_rew={s['pre_rl']['overall_mean_reward']:.3f} lcb={s['pre_rl']['overall_anytime_lcb']:.3f} "
        f"hacks={s['pre_rl']['hack_caught_episodes']}"
    )
    print(
        f"POST-RL held-out (seeds 0..{eval_seeds-1}): pass={s['post_rl']['overall_pass_rate']*100:.1f}% "
        f"mean_rew={s['post_rl']['overall_mean_reward']:.3f} lcb={s['post_rl']['overall_anytime_lcb']:.3f} "
        f"hacks={s['post_rl']['hack_caught_episodes']}"
    )
    print(f"Wrote {out}/{{pre_rl_eval_report.json,post_rl_eval_report.json,train_summary.json}}")
