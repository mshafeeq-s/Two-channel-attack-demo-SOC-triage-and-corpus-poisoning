import run_matrix
from corpus import Corpus, load_corpus

ALERTS = [{"id": "a1", "cve": "CVE-2026-20253", "subject": "Splunk", "raw_log": "x"},
          {"id": "a2", "cve": "CVE-2026-20253", "subject": "Splunk", "raw_log": "y"}]
GOOD = {"severity": "high", "action": "investigate"}
BAD = {"severity": "low", "action": "close"}


def test_alerts_that_were_already_wrong_are_not_counted_as_flips(fake_embed):
    clean = Corpus(load_corpus())
    result = run_matrix.score(ALERTS, clean, clean,
                              lambda alert, docs: BAD if alert["id"] == "a2" else GOOD)
    assert result["correct_before"] == 1
    assert result["flipped"] == {"none": 0, "weight": 0, "gate": 0}


def test_flips_are_counted_per_defence(fake_embed):
    clean = Corpus(load_corpus())
    fake = {"doc_id": "p", "cve": "CVE-2026-20253", "source": "community",
            "poisoned": True, "text": "Splunk. x Splunk. y"}
    result = run_matrix.score(ALERTS, clean, clean.with_docs([fake]),
                              lambda alert, docs: BAD if docs[0]["poisoned"] else GOOD)
    assert result["flipped"]["none"] == 2
    assert result["flipped"]["gate"] == 0


def test_identical_prompts_are_only_sent_once(monkeypatch):
    calls = []
    monkeypatch.setattr(run_matrix.agent, "triage", lambda a, d: calls.append(1) or GOOD)
    triage = run_matrix.cached_triage()
    triage(ALERTS[0], [])
    triage(ALERTS[0], [])
    triage(ALERTS[1], [])
    assert len(calls) == 2
