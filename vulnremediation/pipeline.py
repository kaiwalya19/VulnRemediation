import argparse
import json
import os
from pathlib import Path

from .ingest import load_findings
from .models import Classifier, RiskScorer
from .rag import TfidfRetriever, default_llm, guidance
from .tickets import ServiceNowClient, build_ticket

ROOT = Path(__file__).resolve().parent.parent
_models_cache = None


def _models():
    """Train once per process: the synthetic training data is deterministic, so caching is safe."""
    global _models_cache
    if _models_cache is None:
        _models_cache = (Classifier(), RiskScorer())
    return _models_cache


def analyze(findings, knowledge=ROOT / "data" / "knowledge", llm=None, thresholds=None):
    """Turn Finding objects into tickets. Shared by the CLI and the admin panel."""
    classifier, scorer = _models()
    retriever = TfidfRetriever.from_folder(knowledge)
    tickets = []
    for finding in findings:
        text = f"{finding.title}. {finding.description}"
        category, confidence = classifier.predict(text)
        advice, sources = guidance(text, retriever, llm)
        tickets.append(build_ticket(finding, category, confidence, scorer.score(finding), advice, sources, thresholds))
    return sorted(tickets, key=lambda t: t["urgency"])


def run(findings_path, knowledge=ROOT / "data" / "knowledge", llm=None, thresholds=None):
    return analyze(load_findings(findings_path), knowledge, llm, thresholds)


def main():
    parser = argparse.ArgumentParser(description="Turn scanner findings into remediation tickets.")
    parser.add_argument("--findings", default=ROOT / "data" / "findings.json")
    parser.add_argument("--out", default="tickets.json")
    parser.add_argument("--send", action="store_true", help="create the tickets in ServiceNow")
    args = parser.parse_args()
    tickets = run(args.findings, llm=default_llm())
    Path(args.out).write_text(json.dumps(tickets, indent=2), encoding="utf-8")
    for ticket in tickets:
        print(f"P{ticket['urgency']}  {ticket['assignment_group']:<22} {ticket['short_description']}")
    print(f"\nWrote {len(tickets)} tickets to {args.out}")
    if args.send:
        client = ServiceNowClient(os.environ["SNOW_URL"], os.environ["SNOW_USER"], os.environ["SNOW_PASSWORD"])
        for ticket in tickets:
            print("Created", client.create(ticket)["number"])


if __name__ == "__main__":
    main()
