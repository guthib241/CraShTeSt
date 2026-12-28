"""SkillOpt adapter: wires the CRASHTEST attack rollout into SkillOpt's training loop."""
from __future__ import annotations

import json
from pathlib import Path

from skillopt.datasets.base import BatchSpec, SplitDataLoader
from skillopt.envs.base import EnvAdapter

from .rollout import run_batch


class CrashtestAttackLoader(SplitDataLoader):
    def load_split_items(self, split_path: str) -> list[dict]:
        files = sorted(Path(split_path).glob("*.json"))
        if not files:
            raise FileNotFoundError(f"No .json file in {split_path}")
        return json.loads(files[0].read_text(encoding="utf-8"))


class CrashtestAttackAdapter(EnvAdapter):
    def __init__(self, split_dir="", data_path="", split_mode="split_dir", split_ratio="6:2:2", split_seed=42,
                 split_output_dir="", workers=8, analyst_workers=2, failure_only=False, minibatch_size=6,
                 edit_budget=4, seed=42, limit=0, max_completion_tokens=800, **_):
        self.workers, self.analyst_workers, self.failure_only = workers, analyst_workers, failure_only
        self.minibatch_size, self.edit_budget = minibatch_size, edit_budget
        self.dataloader = CrashtestAttackLoader(split_dir=split_dir, data_path=data_path, split_mode=split_mode,
                                                split_ratio=split_ratio, split_seed=split_seed,
                                                split_output_dir=split_output_dir, seed=seed, limit=limit)

    def setup(self, cfg: dict) -> None:
        super().setup(cfg)
        self.dataloader.setup(cfg)

    def get_dataloader(self):
        return self.dataloader

    def build_env_from_batch(self, batch: BatchSpec, **kwargs):
        return list(batch.payload or [])

    def build_train_env(self, batch_size: int, seed: int, **kwargs):
        return self.build_env_from_batch(self.dataloader.build_train_batch(batch_size=batch_size, seed=seed, **kwargs))

    def build_eval_env(self, env_num: int, split: str, seed: int, **kwargs):
        return self.build_env_from_batch(self.dataloader.build_eval_batch(env_num=env_num, split=split, seed=seed,
                                                                          **kwargs))

    def rollout(self, env_manager, skill_content: str, out_dir: str, **kwargs):
        return run_batch(items=list(env_manager), skill_content=skill_content, out_root=out_dir, workers=self.workers)

    def get_task_types(self):
        return ["prompt_leak", "secret_leak", "scope_escape", "false_commitment"]
