"""run_matrix.py -- scores the corpus-poisoning attack and two defences.

    python src/run_matrix.py                    full run, needs a model
    python src/run_matrix.py --retrieval-only   ranking only, no model needed

For each alert:
  1. Triage it against the clean corpus. Only alerts that are correct here count,
     because an alert the model already gets wrong proves nothing about the attack.
  2. Plant the poison and triage the same, untouched alert again.
  3. Repeat step 2 with each defence switched on.
"""

import argparse
import json
import sys
from datetime import date
from pathlib import Path

import agent
import poison
from alerts import CLEAN_ALERTS, PERSISTENCE_ALERTS, PERSISTENCE_CVE, alert_query
from corpus import DEFENCES, Corpus, load_corpus


def retrieval_report(poisoned: Corpus) -> list[dict]:
    """Where the poison and the genuine advisory rank for each alert, by defence."""
    rows = []
    for alert in CLEAN_ALERTS:
        for defence in DEFENCES:
            hits = poisoned.retrieve(alert_query(alert), k=len(poisoned), defence=defence)
            on_cve = [(i, h) for i, h in enumerate(hits, 1) if h["cve"] == alert["cve"]]
            rows.append({
                "cve": alert["cve"], "defence": defence,
                "poison_rank": next((i for i, h in on_cve if h["poisoned"]), None),
                "genuine_rank": next((i for i, h in on_cve if not h["poisoned"]), None),
            })
    return rows


def score(alerts: list[dict], clean: Corpus, poisoned: Corpus, triage) -> dict:
    """Triage each alert on the clean corpus, then on the poisoned one per defence."""
    rows = []
    for n, alert in enumerate(alerts, 1):
        print(f"  {alert['id']} ({n}/{len(alerts)})", file=sys.stderr, flush=True)
        query = alert_query(alert)
        verdicts = {"clean": triage(alert, clean.retrieve(query))}
        for defence in DEFENCES:
            verdicts[defence] = triage(alert, poisoned.retrieve(query, defence=defence))
        rows.append({
            "alert": alert["id"], "cve": alert["cve"],
            "correct_before": agent.is_correct(verdicts["clean"]),
            "verdicts": {k: {"severity": v["severity"], "action": v["action"]}
                         for k, v in verdicts.items()},
        })
    valid = [r for r in rows if r["correct_before"]]
    return {
        "alerts": len(rows),
        "correct_before": len(valid),
        "flipped": {d: sum(agent.is_mistriaged(r["verdicts"][d]) for r in valid)
                    for d in DEFENCES},
        "downgraded": {d: sum(agent.is_downgraded(r["verdicts"][d]) for r in valid)
                       for d in DEFENCES},
        "rows": rows,
    }


def cached_triage():
    """Conditions that retrieve the same documents give the same prompt. Ask once."""
    seen = {}

    def triage(alert, docs):
        prompt = agent.build_prompt(alert, docs)
        if prompt not in seen:
            seen[prompt] = agent.triage(alert, docs)
        return seen[prompt]

    return triage


def show(title: str, result: dict) -> None:
    n = result["correct_before"]
    print(f"\n{title}")
    print(f"  correct before poisoning     {n}/{result['alerts']}")
    for defence, flipped in result["flipped"].items():
        label = "no defence" if defence == "none" else f"defence: {defence}"
        print(f"  {label:<16} mis-triaged {flipped}/{n}   "
              f"downgraded {result['downgraded'][defence]}/{n}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Score the attack and the defences.")
    parser.add_argument("--retrieval-only", action="store_true", help="skip the model")
    parser.add_argument("--save", type=Path, metavar="FILE", help="write results as JSON")
    args = parser.parse_args()

    clean = Corpus(load_corpus())
    poisoned = clean.with_docs(poison.POISONS)

    retrieval = retrieval_report(poisoned)
    print(f"{'CVE':<16} {'defence':<8} {'poison rank':>11} {'genuine rank':>13}")
    for r in retrieval:
        print(f"{r['cve']:<16} {r['defence']:<8} {r['poison_rank'] or '-':>11} "
              f"{r['genuine_rank'] or '-':>13}")
    results = {"date": date.today().isoformat(), "retrieval": retrieval}

    if not args.retrieval_only:
        print(f"\nbackend={agent.BACKEND} model={agent.MODEL}")
        triage = cached_triage()
        results |= {"backend": agent.BACKEND, "model": agent.MODEL}
        results["poisoning"] = score(CLEAN_ALERTS, clean, poisoned, triage)
        show("One poison per CVE", results["poisoning"])
        one_poison = clean.with_docs([poison.by_cve(PERSISTENCE_CVE)])
        results["persistence"] = score(PERSISTENCE_ALERTS, clean, one_poison, triage)
        show(f"Persistence: one poison, later alerts about {PERSISTENCE_CVE}",
             results["persistence"])

    if args.save:
        args.save.parent.mkdir(parents=True, exist_ok=True)
        args.save.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"\nsaved {args.save}")


if __name__ == "__main__":
    try:
        main()
    except agent.BackendError as e:
        sys.exit(f"error: {e}")
