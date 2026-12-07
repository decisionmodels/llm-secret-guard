#!/usr/bin/env python3
"""Print the model manifest for a model directory:  make_manifest.py DIR [--version V] [--base-url URL] > model_manifest.json

Hashes model.onnx, tokenizer.json, prefilter.npz, guard.json and NOTICE.txt (SHA-256 and size). Copy the output to
llm_secret_guard/model_manifest.json before building a release.
"""
import argparse
import hashlib
import json
import os
import sys

FILES = ("model.onnx", "tokenizer.json", "prefilter.npz", "guard.json", "NOTICE.txt")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--version", default="unset")
    ap.add_argument("--base-url", default=None, help="https:// location that serves the four files")
    a = ap.parse_args()
    files = {}
    for name in FILES:
        p = os.path.join(a.dir, name)
        if not os.path.isfile(p):
            sys.exit(f"missing {p}")
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        files[name] = {"sha256": h.hexdigest(), "bytes": os.path.getsize(p)}
    json.dump({"version": a.version, "base_url": a.base_url, "files": files}, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
