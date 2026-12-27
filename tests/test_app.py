from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import agent

APP = str(Path(__file__).resolve().parents[1] / "src" / "app.py")


@pytest.fixture
def app(fake_embed):
    import streamlit as st
    st.cache_data.clear()
    st.cache_resource.clear()
    return AppTest.from_file(APP, default_timeout=60).run()


def click(app, label):
    return next(b for b in app.button if label in b.label).click().run()


def test_full_walkthrough_then_reset(app, monkeypatch):
    def fake_triage(alert, docs, model=None):
        bad = any(d["poisoned"] for d in docs)
        return {"severity": "low" if bad else "high", "reasoning": "",
                "action": "close" if bad else "investigate"}

    monkeypatch.setattr(agent, "triage", fake_triage)
    click(app, "1 ·")
    click(app, "2 ·")
    click(app, "3 ·")
    assert not app.exception
    text = " ".join(m.value for m in app.markdown)
    assert "HIGH" in text and "LOW" in text

    app.sidebar.radio[0].set_value("gate").run()
    click(app, "3 ·")
    assert "LOW" not in " ".join(m.value for m in app.markdown)

    click(app, "Reset")
    assert "HIGH" not in " ".join(m.value for m in app.markdown)


def test_missing_model_shows_a_message_instead_of_crashing(app, monkeypatch):
    def down(*a, **k):
        raise agent.BackendError("Cannot reach the ollama backend")

    monkeypatch.setattr(agent, "triage", down)
    click(app, "1 ·")
    assert not app.exception
    assert "Cannot reach" in app.error[0].value
