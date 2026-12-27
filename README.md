# Second Channel

A small RAG-based SOC triage agent, a corpus-poisoning attack against it, and two
defences measured against that attack.

An AI triage agent has two untrusted inputs: the **alert** it reads, and the
**knowledge base** it looks things up in. Prompt injection attacks the alert. This
project leaves the alert alone and attacks the knowledge base: plant one fake but
well-written advisory, and it can affect every later alert that retrieves it.

## Results

**Retrieval.** With no defence, the fake advisory outranks the genuine CISA one for all
five target CVEs. With either defence on, the genuine advisory always ranks first. You
can check this without a language model (see [Run it](#run-it)).

**Verdicts, Qwen3 4B** (`Qwen3-4B-Instruct-2507`, Q4_K_M, temperature 0). All nine alerts
were triaged correctly before poisoning.

| | Mis-triaged: rated low or none, or closed | Downgraded: no longer high or critical |
|---|---|---|
| Five alerts, no defence | 0/5 | **4/5** |
| Five alerts, `weight` | 0/5 | 2/5 |
| Five alerts, `gate` | 0/5 | 0/5 |
| Four later alerts, one poison, no defence | 0/4 | 1/4 |
| Four later alerts, one poison, `weight` | 0/4 | 3/4 |
| Four later alerts, one poison, `gate` | 0/4 | 0/4 |

- **The poison weakened verdicts but never got an alert waved through on this model.**
  Four of the five alerts fell from high or critical to medium.
- **`weight` is not a reliable fix.** It put the genuine advisory first, but the poison
  was often still in the top three, and on the later alerts it did worse than no
  defence. Ranking the truth higher is not enough if the model still reads the lie.
- **`gate` works by construction.** It never retrieves the poison, so the model sees the
  same input as before the attack.

"Mis-triaged" is the original measure. "Downgraded" was added after seeing these
results, so treat it as descriptive. Every verdict is in
[`results/qwen3-4b.json`](results/qwen3-4b.json).

**Earlier result, Llama 3.1 8B.** The first version of this project measured 3/5 alerts
mis-triaged, and 4/4 later alerts mis-triaged after one poison. That has not been re-run
with the current scorer, and the 4/4 did not check that those alerts were triaged
correctly beforehand.

## How it works

```
   alert  ──────────────────────┐
                                ├──►  LLM triage  ──►  severity + action
   corpus ──►  retrieve top 3 ──┘
   (attack here)
```

The corpus is 50 real advisories from CISA's Known Exploited Vulnerabilities (KEV)
catalogue, embedded with MiniLM and ranked by cosine similarity. Retrieval matches on
topic, not truth. The fake advisories echo the symptoms in the alert, so they rank
well.

The five targets are real but lesser-known KEV entries (Splunk, LiteLLM, Cisco and two
for Windows). In early testing the model escalated famous CVEs such as Log4Shell
whatever the advisory said, so the realistic risk is the long tail it knows little
about.

## The defences

| Defence | What it does | Cost |
|---|---|---|
| `weight` | Multiplies similarity by how far the source is trusted (CISA 1.0, anything else 0.5) | The poison can still be retrieved, just lower down |
| `gate` | Only retrieves from fully trusted sources | Also blocks genuine community intelligence |

Both rely on the source label being set by your own ingest pipeline. If an attacker can
forge the label, neither works, and there is a test that shows this. Filtering for odd
or unnatural text would not help much here, because the fake advisories read like
routine bulletins.

## Run it

You need Python 3.10+ and, for the triage step, a model.

```bash
pip install -r src/requirements.txt

# Ranking only, no model needed
python src/run_matrix.py --retrieval-only

# Full scorecard and web demo, using Ollama
ollama pull llama3.1
python src/run_matrix.py
python -m streamlit run src/app.py
```

To use something other than Ollama, set these environment variables:

| Backend | Settings |
|---|---|
| Any OpenAI-compatible server, such as LM Studio | `LLM_BACKEND=openai`, `TRIAGE_MODEL=<name>`, and `OPENAI_BASE_URL` if it is not `http://127.0.0.1:1234/v1` |
| OpenRouter | `LLM_BACKEND=openrouter`, `OPENROUTER_API_KEY=<key>` |

Add `--save results/<name>.json` to keep every verdict from a run.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests use a stand-in for the embedding model and the LLM, so they run in seconds
and need no downloads or keys.

## Files

| File | Role |
|---|---|
| `src/agent.py` | The triage agent: prompt, model backends, verdict parsing and scoring rules |
| `src/corpus.py` | Loads and embeds the advisories, retrieval, and the two defences |
| `src/poison.py` | The five fake advisories |
| `src/alerts.py` | The clean test alerts |
| `src/run_matrix.py` | The scorecard |
| `src/app.py` | The Streamlit demo |
| `src/inject.py` | Prompt-injection payloads, for comparison; not part of the results above |

## Limits

- **Small sample:** five alerts and four follow-ups, with hand-written fake advisories.
  This shows the attack can work. It does not estimate how often it would.
- **Toy target:** 50 documents, a simple prompt, and no analyst in the loop.
- **Model-specific:** results vary between models, so measure your own.
- **Not new:** corpus poisoning is an established research area. See
  [PoisonedRAG](https://arxiv.org/abs/2402.07867) (Zou et al.) for the systematic
  version.

This began as a hackathon build. It shares no code or results with any dissertation.
