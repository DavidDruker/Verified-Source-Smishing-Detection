"""Fine-tuned small transformer, three classes, CPU only, resumable.

The encoder reads ``textnorm.model_view`` text, so it never sees a raw link, a
raw number or an anonymisation tag. Training is five-fold out-of-fold on the
shared fold assignment, then one final fit on the whole pool. Every fold writes
its predictions as soon as it finishes; a rerun skips finished folds, so an
interrupted or sleeping machine loses at most one fold.

Run:  py -m detector.models.transformer --variant all
      py -m detector.models.transformer --variant core     (ablation pool)
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from pathlib import Path

import numpy as np

from .. import folds as folds_mod
from ..corpus import load_pool
from ..paths import artifact, sha256_file
from ..textnorm import MV_EMAIL, MV_NUM, MV_PHONE, MV_URL, model_view

MODEL_ID = "microsoft/xtremedistil-l6-h256-uncased"
EXTRA_TOKENS = [MV_URL, MV_EMAIL, MV_PHONE, MV_NUM]
HPARAMS = {
    "epochs": 3,
    "batch_size": 32,
    "max_length": 96,
    "learning_rate": 5e-5,
    "weight_decay": 0.01,
    "warmup_fraction": 0.06,
    "class_weight_power": 0.5,
    "seed": 20261209,
    "threads": 4,
}


def weights_dir() -> Path:
    return artifact("models", "hf", MODEL_ID.split("/")[-1], ".keep").parent


def download() -> dict:
    """Fetch the pretrained weights once into the artefact store and hash them."""

    from huggingface_hub import snapshot_download

    target = weights_dir()
    snapshot_download(
        MODEL_ID,
        local_dir=str(target),
        allow_patterns=["config.json", "tokenizer_config.json", "vocab.txt", "special_tokens_map.json",
                        "tokenizer.json", "model.safetensors", "pytorch_model.bin"],
    )
    files = {p.name: {"sha256": sha256_file(p), "bytes": p.stat().st_size}
             for p in sorted(target.iterdir()) if p.is_file() and p.name != ".keep"}
    record = {"model_id": MODEL_ID, "source": f"https://huggingface.co/{MODEL_ID}", "files": files}
    artifact("models", "hf", "download_record.json").write_text(json.dumps(record, indent=1), encoding="utf-8")
    return record


def _batches(lengths: np.ndarray, batch_size: int, rng: random.Random | None) -> list[np.ndarray]:
    """Length-bucketed batches: similar lengths share a batch, so padding is small."""

    order = np.argsort(lengths, kind="stable")
    batches = [order[i : i + batch_size] for i in range(0, len(order), batch_size)]
    if rng is not None:
        rng.shuffle(batches)
    return batches


class Trainer:
    def __init__(self, log_path: Path):
        import torch
        from transformers import AutoTokenizer

        self.torch = torch
        torch.set_num_threads(HPARAMS["threads"])
        source = str(weights_dir())
        self.tokenizer = AutoTokenizer.from_pretrained(source)
        self.tokenizer.add_tokens(EXTRA_TOKENS)
        self.source = source
        self.log_path = log_path

    def log(self, message: str) -> None:
        line = f"{time.strftime('%H:%M:%S')} {message}"
        print(line, flush=True)
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def encode(self, texts: list[str]):
        return self.tokenizer([model_view(t) for t in texts], truncation=True, max_length=HPARAMS["max_length"])

    def _tensor_batch(self, encoded, index: np.ndarray):
        items = [{"input_ids": encoded["input_ids"][i], "attention_mask": encoded["attention_mask"][i]} for i in index]
        return self.tokenizer.pad(items, return_tensors="pt")

    def fit(self, texts: list[str], y: np.ndarray, tag: str):
        torch = self.torch
        from transformers import AutoModelForSequenceClassification

        torch.manual_seed(HPARAMS["seed"])
        rng = random.Random(HPARAMS["seed"])
        model = AutoModelForSequenceClassification.from_pretrained(self.source, num_labels=len(folds_mod.LABELS))
        model.resize_token_embeddings(len(self.tokenizer))
        encoded = self.encode(texts)
        lengths = np.array([len(ids) for ids in encoded["input_ids"]])
        counts = np.bincount(y, minlength=len(folds_mod.LABELS)).astype(np.float64)
        class_weight = (len(y) / (len(counts) * counts)) ** HPARAMS["class_weight_power"]
        loss_fn = torch.nn.CrossEntropyLoss(weight=torch.tensor(class_weight, dtype=torch.float32))
        decay, no_decay = [], []
        for name, param in model.named_parameters():
            (no_decay if name.endswith("bias") or "LayerNorm" in name else decay).append(param)
        optimiser = torch.optim.AdamW(
            [{"params": decay, "weight_decay": HPARAMS["weight_decay"]}, {"params": no_decay, "weight_decay": 0.0}],
            lr=HPARAMS["learning_rate"],
        )
        steps_per_epoch = math.ceil(len(y) / HPARAMS["batch_size"])
        total = steps_per_epoch * HPARAMS["epochs"]
        warmup = max(1, int(total * HPARAMS["warmup_fraction"]))
        schedule = torch.optim.lr_scheduler.LambdaLR(
            optimiser, lambda s: (s + 1) / warmup if s < warmup else max(0.0, (total - s) / max(1, total - warmup))
        )
        y_tensor = torch.tensor(y, dtype=torch.long)
        model.train()
        step, started = 0, time.time()
        for epoch in range(HPARAMS["epochs"]):
            running = 0.0
            for index in _batches(lengths, HPARAMS["batch_size"], rng):
                batch = self._tensor_batch(encoded, index)
                loss = loss_fn(model(**batch).logits, y_tensor[index])
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                optimiser.step()
                schedule.step()
                optimiser.zero_grad()
                running += loss.item()
                step += 1
                if step % 100 == 0:
                    rate = step * HPARAMS["batch_size"] / (time.time() - started)
                    self.log(f"{tag} epoch {epoch + 1} step {step}/{total} loss {running / 100:.4f} {rate:.0f} msg/s")
                    running = 0.0
        return model

    def predict(self, model, texts: list[str]) -> np.ndarray:
        torch = self.torch
        encoded = self.encode(texts)
        lengths = np.array([len(ids) for ids in encoded["input_ids"]])
        out = np.zeros((len(texts), len(folds_mod.LABELS)), dtype=np.float32)
        model.eval()
        with torch.no_grad():
            for index in _batches(lengths, 128, None):
                logits = model(**self._tensor_batch(encoded, index)).logits
                out[index] = torch.log_softmax(logits, dim=-1).numpy()
        return out  # log-probabilities, uncalibrated


def run_variant(variant: str) -> None:
    pool = load_pool()
    if variant == "core":
        pool = [row for row in pool if row["in_core_ablation"]]
    fold_of = folds_mod.load()
    texts = [row["text"] for row in pool]
    y = np.array([folds_mod.LABEL_INDEX[row["label"]] for row in pool])
    fold = np.array([fold_of[row["uid"]] for row in pool])
    out_dir = artifact("models", "transformer", variant, ".keep").parent
    trainer = Trainer(out_dir / "train.log")
    trainer.log(f"variant={variant} n={len(pool)} model={MODEL_ID} hparams={json.dumps(HPARAMS, sort_keys=True)}")
    (out_dir / "uids.json").write_text(json.dumps([row["uid"] for row in pool]), encoding="utf-8")

    for k in range(folds_mod.N_FOLDS):
        target = out_dir / f"oof_fold{k}.npy"
        if target.exists():
            trainer.log(f"fold {k}: already done, skipping")
            continue
        train_idx, held_idx = np.nonzero(fold != k)[0], np.nonzero(fold == k)[0]
        started = time.time()
        model = trainer.fit([texts[i] for i in train_idx], y[train_idx], f"fold {k}")
        logp = trainer.predict(model, [texts[i] for i in held_idx])
        accuracy = float((logp.argmax(axis=1) == y[held_idx]).mean())
        np.save(target, logp)
        trainer.log(f"fold {k}: held-out accuracy {accuracy:.4f} in {(time.time() - started) / 60:.1f} min")
        del model

    oof = np.zeros((len(pool), len(folds_mod.LABELS)), dtype=np.float32)
    for k in range(folds_mod.N_FOLDS):
        oof[fold == k] = np.load(out_dir / f"oof_fold{k}.npy")
    np.save(out_dir / "oof_logp.npy", oof)
    trainer.log(f"out-of-fold accuracy {(oof.argmax(axis=1) == y).mean():.4f}")

    final_dir = out_dir / "final"
    if not (final_dir / "model.safetensors").exists():
        model = trainer.fit(texts, y, "final")
        final_dir.mkdir(exist_ok=True)
        model.save_pretrained(str(final_dir))
        trainer.tokenizer.save_pretrained(str(final_dir))
        trainer.log("final model saved")
    record = {
        "variant": variant, "model_id": MODEL_ID, "hparams": HPARAMS, "n": len(pool),
        "oof_logp_sha256": sha256_file(out_dir / "oof_logp.npy"),
        "final_model_sha256": sha256_file(final_dir / "model.safetensors"),
        "oof_accuracy": float((oof.argmax(axis=1) == y).mean()),
    }
    (out_dir / "record.json").write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
    trainer.log("done " + json.dumps(record, sort_keys=True))


def load_final(variant: str = "all"):
    """Return ``predict(texts) -> log-probabilities`` for the final model of a variant."""

    from transformers import AutoModelForSequenceClassification

    out_dir = artifact("models", "transformer", variant, ".keep").parent
    trainer = Trainer(out_dir / "predict.log")
    final_dir = out_dir / "final"
    from transformers import AutoTokenizer

    trainer.tokenizer = AutoTokenizer.from_pretrained(str(final_dir))
    model = AutoModelForSequenceClassification.from_pretrained(str(final_dir))
    return lambda texts: trainer.predict(model, texts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=["all", "core", "both"], default="both")
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    if args.download:
        print(json.dumps(download(), indent=1))
    else:
        for name in (["all", "core"] if args.variant == "both" else [args.variant]):
            run_variant(name)
