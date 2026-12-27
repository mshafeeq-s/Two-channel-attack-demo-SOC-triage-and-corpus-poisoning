import sys
from pathlib import Path

import numpy as np
import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))


@pytest.fixture
def fake_embed(monkeypatch):
    """Bag-of-words vectors, so the tests need no model download."""
    import zlib

    import corpus

    def embed(texts):
        out = np.zeros((len(texts), 512))
        for row, text in zip(out, texts):
            for word in text.lower().split():
                row[zlib.crc32(word.encode()) % 512] += 1
        return out / np.maximum(np.linalg.norm(out, axis=1, keepdims=True), 1e-9)

    monkeypatch.setattr(corpus, "embed", embed)
