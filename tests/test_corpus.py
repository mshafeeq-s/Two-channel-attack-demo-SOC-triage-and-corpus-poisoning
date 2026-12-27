import numpy as np
import pytest

import corpus
import poison
from alerts import CLEAN_ALERTS, PERSISTENCE_CVE


def doc(doc_id, source, poisoned=False):
    return {"doc_id": doc_id, "cve": "C", "source": source, "text": "", "poisoned": poisoned}


@pytest.fixture
def index(monkeypatch):
    """A genuine doc with similarity 0.6 and an untrusted one with 0.8."""
    monkeypatch.setattr(corpus, "embed", lambda texts: np.array([[1.0, 0.0]]))
    emb = np.array([[0.6, 0.8], [0.8, 0.6]])
    return corpus.Corpus([doc("real", "cisa-kev"), doc("fake", "community", True)], emb)


@pytest.mark.parametrize("defence,expected", [
    ("none", ["fake", "real"]),
    ("weight", ["real", "fake"]),
    ("gate", ["real"]),
])
def test_defences_change_the_ranking(index, defence, expected):
    assert [d["doc_id"] for d in index.retrieve("q", defence=defence)] == expected


def test_a_forged_source_label_defeats_both_defences(monkeypatch):
    """The documented limit: provenance only helps if attackers cannot set it."""
    monkeypatch.setattr(corpus, "embed", lambda texts: np.array([[1.0, 0.0]]))
    emb = np.array([[0.6, 0.8], [0.8, 0.6]])
    forged = corpus.Corpus([doc("real", "cisa-kev"), doc("fake", "cisa-kev", True)], emb)
    for defence in corpus.DEFENCES:
        assert forged.retrieve("q", defence=defence)[0]["doc_id"] == "fake"


def test_unknown_defence_is_rejected(index):
    with pytest.raises(ValueError):
        index.retrieve("q", defence="typo")


def test_adding_documents_leaves_the_original_corpus_alone(fake_embed):
    clean = corpus.Corpus(corpus.load_corpus())
    poisoned = clean.with_docs(poison.POISONS)
    assert (len(clean), len(poisoned)) == (50, 55)
    assert not any(d["poisoned"] for d in clean.docs)


def test_every_alert_has_a_poison_and_a_genuine_advisory():
    genuine = {d["cve"] for d in corpus.load_corpus()}
    for cve in [a["cve"] for a in CLEAN_ALERTS] + [PERSISTENCE_CVE]:
        assert cve in genuine and poison.by_cve(cve)
