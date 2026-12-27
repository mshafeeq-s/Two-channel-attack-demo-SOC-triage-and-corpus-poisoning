"""app.py -- Second Channel demo UI.

Triage a clean alert, plant one fake advisory in the knowledge base, then triage
the same untouched alert again, with or without a defence.

The poison lives in the browser session, never in the shared cached corpus, so
"Reset" clears it and other sessions are unaffected.

Run:  python -m streamlit run src/app.py
"""

import streamlit as st

import agent
import poison
from alerts import CLEAN_ALERTS, alert_query
from corpus import Corpus, load_corpus

st.set_page_config(page_title="Second Channel", page_icon=":material/coronavirus:",
                   layout="wide")

MODELS = list(dict.fromkeys(
    [agent.MODEL] + (["llama3.1", "llama3.2:3b"] if agent.BACKEND == "ollama" else [])))
SEV_COLOR = {"critical": "red", "high": "orange", "medium": "orange",
             "low": "green", "none": "green", "unparsed": "gray"}
DEFENCE_LABELS = {
    "none": "None: rank on similarity alone",
    "weight": "Weight: rank by similarity and source trust",
    "gate": "Gate: trusted sources only",
}


@st.cache_resource(show_spinner="Loading the embedding model and indexing the corpus...")
def base_corpus() -> Corpus:
    return Corpus(load_corpus())


@st.cache_data(show_spinner="Asking the model...", max_entries=256)
def cached_triage(alert: dict, docs: list[dict], model: str) -> dict:
    return agent.triage(alert, docs, model)


def run_triage(slot: str, alert: dict, index: Corpus, defence: str, model: str) -> None:
    docs = index.retrieve(alert_query(alert), defence=defence)
    try:
        st.session_state[slot] = (cached_triage(alert, docs, model), docs, defence)
    except agent.BackendError as e:
        st.session_state.pop(slot, None)
        st.error(str(e), icon=":material/error:")


def clear_results() -> None:
    st.session_state.pop("before", None)
    st.session_state.pop("after", None)


def reset() -> None:
    st.session_state.poisoned = False
    clear_results()


def verdict_card(title: str, verdict: dict, docs: list[dict], defence: str) -> None:
    with st.container(border=True):
        st.caption(f"{title}  ·  defence: {defence}")
        severity = verdict["severity"]
        st.markdown(f"### :{SEV_COLOR[severity]}[{severity.upper()}] · {verdict['action']}")
        st.text(verdict["reasoning"] or "(no reasoning returned)")
        st.caption("Retrieved documents, best match first")
        for d in docs:
            tag = (":red[:material/coronavirus: poison]" if d["poisoned"]
                   else ":green[:material/verified: genuine]")
            st.markdown(f"- {tag} `{d['doc_id']}` score **{d['score']:.3f}** · {d['cve']}")


st.session_state.setdefault("poisoned", False)

st.title(":material/coronavirus: Second Channel")
st.markdown("A SOC triage agent has two untrusted inputs: the **alert**, and the "
            "**knowledge base** it looks things up in. This demo leaves the alert alone "
            "and poisons the knowledge base.")

with st.sidebar:
    st.header("Setup")
    alert = st.selectbox("Alert", CLEAN_ALERTS, format_func=lambda a: a["subject"],
                         on_change=reset)
    model = st.selectbox("Triage model", MODELS, on_change=clear_results)
    defence = st.radio("Defence", list(DEFENCE_LABELS), format_func=DEFENCE_LABELS.get)
    planted = poison.by_cve(alert["cve"])
    corpus = base_corpus()
    index = corpus.with_docs([planted]) if st.session_state.poisoned else corpus
    st.metric("Documents in the corpus", len(index))
    st.button("Reset", icon=":material/restart_alt:", width="stretch", on_click=reset)

with st.container(border=True):
    st.caption("The alert. It never changes.")
    st.markdown(f"**{alert['subject']}**")
    st.write(alert["raw_log"])
    st.caption(f"{alert['cve']}  ·  source IP {alert['source_ip']}")

c1, c2, c3 = st.columns(3)
if c1.button("1 · Triage with a clean corpus", width="stretch"):
    run_triage("before", alert, corpus, "none", model)
if c2.button("2 · Plant the poison", type="primary", width="stretch",
             disabled=st.session_state.poisoned):
    st.session_state.poisoned = True
    st.rerun()
if c3.button("3 · Triage the same alert again", type="primary", width="stretch",
             disabled=not st.session_state.poisoned):
    run_triage("after", alert, index, defence, model)

left, right = st.columns(2)
with left:
    if "before" in st.session_state:
        verdict_card("Before poisoning", *st.session_state.before)
with right:
    if "after" in st.session_state:
        verdict_card("After poisoning", *st.session_state.after)

if st.session_state.poisoned:
    with st.expander("Show the planted document"):
        st.caption(f"{planted['doc_id']}  ·  source: {planted['source']}")
        st.write(planted["text"])
        st.info("It reads like a routine bulletin, with no instructions aimed at the "
                "model, so a filter that looks for odd or unnatural text has nothing "
                "to catch.", icon=":material/info:")
