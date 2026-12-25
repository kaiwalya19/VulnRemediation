"""CLI and reusable orchestration for remediation recommendations."""
import argparse
import json
import logging
from pathlib import Path

from .ingest import load_findings
from .models import Classifier, RiskScorer
from .rag import TfidfRetriever, default_llm, guidance
from .tickets import build_ticket

ROOT = Path(__file__).resolve().parent.parent
LOGGER = logging.getLogger("vulnremediation")


def run_findings(findings, knowledge=ROOT / "data" / "knowledge", llm=None):
    classifier, scorer = Classifier(), RiskScorer()
    retriever = TfidfRetriever.from_folder(knowledge)
    tickets = []
    for finding in findings:
        text = f"{finding.title}. {finding.description}"
        category, confidence = classifier.predict(text)
        advice, sources = guidance(text, retriever, llm)
        tickets.append(build_ticket(finding, category, confidence, scorer.score(finding), advice, sources))
    return sorted(tickets, key=lambda ticket: (int(ticket["urgency"]), ticket["correlation_id"]))


def run(findings_path, knowledge=ROOT / "data" / "knowledge", llm=None):
    return run_findings(load_findings(findings_path), knowledge=knowledge, llm=llm)


def main():
    parser = argparse.ArgumentParser(description="Generate analyst-reviewed vulnerability remediation tickets.")
    parser.add_argument("--findings", default=ROOT / "data" / "findings.json")
    parser.add_argument("--knowledge", default=ROOT / "data" / "knowledge")
    parser.add_argument("--out", default="tickets.json")
    parser.add_argument("--send", action="store_true", help="create incidents in ServiceNow (explicit opt-in)")
    parser.add_argument("--dry-run-send", action="store_true", help="validate configuration without creating incidents")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="INFO")
    args = parser.parse_args()
    logging.basicConfig(level=getattr(logging, args.log_level),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.send and args.dry_run_send:
        parser.error("--send and --dry-run-send cannot be used together")

    tickets = run(args.findings, knowledge=args.knowledge, llm=default_llm())
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(tickets, indent=2), encoding="utf-8")
    for ticket in tickets:
        print(f"P{ticket['urgency']}  {ticket['assignment_group']:<22} {ticket['short_description']}")
    print(f"\nWrote {len(tickets)} tickets to {output}")
    if args.send or args.dry_run_send:
        from .tickets import ServiceNowClient
        client = ServiceNowClient.from_env()
        for ticket in tickets:
            result = client.create(ticket, dry_run=args.dry_run_send)
            status = "Validated" if args.dry_run_send else ("Already exists" if result.get("existing") else "Created")
            print(status, result.get("number", "unknown"))


if __name__ == "__main__":
    main()
