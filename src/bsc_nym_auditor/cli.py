"""CLI entrypoint for bsc_nym_auditor (audit & build-dashboard)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .dashboard import render_index_html, render_routing_report_html, write_routing_report_markdown
from .routing_policy import audit_receipt


def cmd_audit(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    receipt = json.loads(report_path.read_text(encoding="utf-8-sig"))
    policy = audit_receipt(receipt, fail_mode=args.fail_mode)
    out = {
        "passed": policy.passed,
        "fail_mode": policy.fail_mode,
        "checks": policy.checks,
        "violations": policy.violations,
        "rpc_summaries": policy.rpc_summaries,
    }
    print(json.dumps(out, indent=2))
    return 0 if policy.passed else 1


def cmd_build_dashboard(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    docs_dir = Path(args.docs_dir)
    md_path = Path(args.md)
    receipt = json.loads(report_path.read_text(encoding="utf-8-sig"))
    policy = audit_receipt(receipt, fail_mode=args.fail_mode)

    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "index.html").write_text(render_index_html(receipt, policy), encoding="utf-8")
    (docs_dir / "routing-report.html").write_text(render_routing_report_html(receipt, policy), encoding="utf-8")
    write_routing_report_markdown(receipt, policy, md_path)

    print(
        json.dumps(
            {
                "passed": policy.passed,
                "index_html": str(docs_dir / "index.html"),
                "routing_report_html": str(docs_dir / "routing-report.html"),
                "routing_report_md": str(md_path),
            },
            indent=2,
        )
    )
    return 0 if policy.passed else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bsc-nym-auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Verify Routing Report structure, Ed25519 signature, and BSC RPC integrity")
    p_audit.add_argument("--report", default="docs/live_routing_report.json")
    p_audit.add_argument("--fail-mode", default="closed", choices=["closed", "open"])
    p_audit.set_defaults(func=cmd_audit)

    p_dash = sub.add_parser("build-dashboard", help="Render docs/index.html, docs/routing-report.html, and ROUTING_REPORT.md")
    p_dash.add_argument("--report", default="docs/live_routing_report.json")
    p_dash.add_argument("--docs-dir", default="docs")
    p_dash.add_argument("--md", default="ROUTING_REPORT.md")
    p_dash.add_argument("--fail-mode", default="closed", choices=["closed", "open"])
    p_dash.set_defaults(func=cmd_build_dashboard)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
