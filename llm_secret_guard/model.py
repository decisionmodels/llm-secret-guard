"""Decision-model layer: scores candidate windows with a small fine-tuned encoder exported to ONNX.

Falls back to the rule verdict when no model is installed (pattern-only mode).
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import urllib.parse
import urllib.request

import numpy as np

MODEL_FILES = ("model.onnx", "tokenizer.json", "prefilter.npz", "guard.json", "NOTICE.txt")
MANIFEST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model_manifest.json")


class FetchError(Exception):
    """fetch-model failed; nothing was installed."""


def load_manifest(path: str | None = None) -> dict:
    with open(path or MANIFEST_PATH, encoding="utf-8") as f:
        return json.load(f)


def model_fingerprint(model_dir: str | None) -> str:
    """Short id of the installed model for cache naming: sha256 of the first 1 MB of model.onnx plus its size."""
    p = os.path.join(model_dir or "", "model.onnx")
    if not model_dir or not os.path.exists(p):
        return ""
    with open(p, "rb") as f:
        h = hashlib.sha256(f.read(1 << 20))
    h.update(str(os.path.getsize(p)).encode())
    return h.hexdigest()[:10]


def _check_url(url: str) -> str:
    u = urllib.parse.urlparse(url)
    loopback = u.hostname in ("127.0.0.1", "localhost", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and loopback):
        raise FetchError("--url must be https:// (plain http only for 127.0.0.1/localhost)")
    return url.rstrip("/")


def _stream_to_tmp(src, dest_dir: str, name: str, spec: dict) -> str:
    """Copy a binary stream into a temp file in dest_dir while hashing; verify size and SHA-256; return the temp path."""
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", suffix=".part", dir=dest_dir)
    h, n, want = hashlib.sha256(), 0, int(spec["bytes"])
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                n += len(chunk)
                if n > want:
                    raise FetchError(f"{name}: larger than the {want} bytes listed in the manifest, rejected")
                h.update(chunk)
                out.write(chunk)
        if n != want:
            raise FetchError(f"{name}: size {n} does not match the manifest ({want}), rejected")
        if h.hexdigest() != spec["sha256"].lower():
            raise FetchError(f"{name}: SHA-256 does not match the manifest, rejected")
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return tmp


def _file_ok(path: str, spec: dict) -> bool:
    try:
        if os.path.getsize(path) != int(spec["bytes"]):
            return False
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest() == spec["sha256"].lower()
    except OSError:
        return False


def fetch_model(dest: str, manifest: dict, url: str | None = None, from_dir: str | None = None, force: bool = False,
                log=print) -> list[str]:
    """Install the model files into `dest` (mode 0700). Every file is verified against the manifest (SHA-256 and size)
    before anything is moved into place; a failure leaves the existing installation untouched."""
    files = manifest.get("files") or {}
    base = None
    if not from_dir:
        base = url or manifest.get("base_url")
        if not base:
            raise FetchError("no download location is configured in this build; use --from DIR or --url")
        base = _check_url(base)
    if not files:
        raise FetchError("this build has no model manifest (version %r): there is nothing to verify the files against"
                         % manifest.get("version"))
    parent = os.path.dirname(dest.rstrip("/")) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    os.chmod(dest, 0o700)
    staged: dict[str, str] = {}
    try:
        for name, spec in files.items():
            if os.path.basename(name) != name:
                raise FetchError(f"manifest entry {name!r} is not a plain file name")
            target = os.path.join(dest, name)
            if os.path.exists(target) and not force:
                if _file_ok(target, spec):
                    log(f"{name}: already installed and verified")
                    continue
                raise FetchError(f"{name}: a different file is already installed; use --force to replace it")
            if from_dir:
                src_path = os.path.join(from_dir, name)
                if not os.path.exists(src_path):
                    raise FetchError(f"{name}: not found in {from_dir}")
                with open(src_path, "rb") as src:
                    staged[name] = _stream_to_tmp(src, dest, name, spec)
            else:
                req = urllib.request.Request(f"{base}/{urllib.parse.quote(name)}", headers={"User-Agent": "llm-secret-guard"})
                try:
                    with urllib.request.urlopen(req, timeout=60) as src:
                        staged[name] = _stream_to_tmp(src, dest, name, spec)
                except OSError as e:
                    raise FetchError(f"{name}: download failed ({type(e).__name__})") from None
            log(f"{name}: downloaded and verified ({spec['bytes']} bytes)")
        for name, tmp in staged.items():
            os.chmod(tmp, 0o644)
            os.replace(tmp, os.path.join(dest, name))
        staged.clear()
    finally:
        for tmp in staged.values():
            if os.path.exists(tmp):
                os.unlink(tmp)
    return list(files)


class Scorer:
    def __init__(self, model_dir: str | None, threads: int = 4, maxlen: int = 128, batch: int = 32):
        self.ok = False
        self.maxlen, self.batch = maxlen, batch
        if not model_dir or not os.path.exists(os.path.join(model_dir, "model.onnx")):
            return
        import onnxruntime as ort
        from tokenizers import Tokenizer
        so = ort.SessionOptions()
        so.intra_op_num_threads = threads
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(os.path.join(model_dir, "model.onnx"), so, providers=["CPUExecutionProvider"])
        self.tok = Tokenizer.from_file(os.path.join(model_dir, "tokenizer.json"))
        # The exported tokenizer.json carries padding settings. With them, encode_batch pads every text to the longest
        # one in the call and the pad tokens were counted as real input (bug found 5 Dec 2026: a harmless candidate
        # scored 0.00 alone and 0.999 next to a longer one). score() pads itself with a correct attention mask.
        self.tok.no_padding()
        self.tok.enable_truncation(maxlen)
        meta = {}
        if os.path.exists(os.path.join(model_dir, "guard.json")):
            meta = json.load(open(os.path.join(model_dir, "guard.json")))
        self.meta = meta
        self.temperature = float(meta.get("temperature", 1.0))
        if "window" in meta:
            from . import detect
            detect.WIN[:] = meta["window"]
        if "maxlen" in meta:
            self.maxlen = int(meta["maxlen"])
            self.tok.enable_truncation(self.maxlen)
        self.inputs = [i.name for i in self.sess.get_inputs()]
        self.ok = True

    def score(self, texts: list[str]) -> list[float]:
        if not texts:
            return []
        # sort by length so batches pad little; the attention mask comes from the unpadded token count (the tokenizer
        # has padding switched off in __init__, see there)
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        res = [0.0] * len(texts)
        for b in range(0, len(order), self.batch):
            idx = order[b:b + self.batch]
            encs = self.tok.encode_batch([texts[i] for i in idx])
            L = max(len(e.ids) for e in encs)
            ids = np.zeros((len(idx), L), dtype=np.int64)
            att = np.zeros((len(idx), L), dtype=np.int64)
            for j, e in enumerate(encs):
                ids[j, :len(e.ids)] = e.ids
                att[j, :len(e.ids)] = 1
            feed = {"input_ids": ids, "attention_mask": att}
            feed = {k: v for k, v in feed.items() if k in self.inputs}
            logits = self.sess.run(None, feed)[0].astype(np.float64) / self.temperature
            z = logits - logits.max(-1, keepdims=True)
            p = np.exp(z)[:, 1] / np.exp(z).sum(-1)
            for j, i in enumerate(idx):
                res[i] = float(p[j])
        return res


if __name__ == "__main__":
    import sys
    s = Scorer(sys.argv[1])
    t = time.time()
    print(s.score(["API_KEY = [[ sk-proj-abc ]] # prod", "image digest [[ sha256:00ff ]]"]), time.time() - t)
