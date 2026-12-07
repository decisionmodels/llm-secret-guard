"""Model scorer regressions (need a model directory in LLM_GUARD_TEST_MODEL, else skipped)."""
import os

import pytest

from llm_secret_guard.model import Scorer

MODEL = os.environ.get("LLM_GUARD_TEST_MODEL")


@pytest.mark.skipif(not MODEL, reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_batch_scores_equal_single_scores():
    """5 Dec 2026: tokenizer.json carried padding settings, so encode_batch padded short candidates and the pad tokens
    were attended; a harmless candidate scored ~0 alone and ~1 next to a longer one. Batched == single, always."""
    s = Scorer(MODEL, threads=2)
    texts = ["see [[ docs/setup-guide-2026 ]] for details",
             "x " * 30 + "PRIVATE_KEY = \"[[ 0x" + "ab12" * 16 + " ]]\" # long context " + "y " * 40,
             "commit [[ " + "0123456789abcdef" * 2 + "0123abcd ]] Merge pull request",
             "short [[ abc12345 ]]"]
    alone = [s.score([t])[0] for t in texts]
    batched = s.score(texts)
    assert max(abs(a - b) for a, b in zip(alone, batched)) < 1e-4
    assert s.tok.padding is None
