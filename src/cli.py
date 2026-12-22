"""CLI entrypoint (`k8s-harden`) for Kubernetes Pod Security Standards auditing."""
from __future__ import annotations

import argparse
import json
import sys

from src import __version__
from src.core.parser import parse_k8s_file
from src.engine.auditor import SEVERITY_RANK, K8sManifestAuditor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="k8s-harden", description="Kubernetes Pod & Deployment Security Hardener")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--input", "-i", required=True, help="Path to Kubernetes YAML manifest")
    parser.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-level", choices=["low", "medium", "high", "critical", "none"], default="high")
    args = parser.parse_args(argv)

    workloads = parse_k8s_file(args.input)
    findings = K8sManifestAuditor.audit(workloads)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(json.dumps({"file": args.input, "workload_count": len(workloads), "finding_count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    elif fmt == "sarif":
        print(json.dumps(K8sManifestAuditor.to_sarif(findings, args.input), indent=2))
    else:
        print(f"Kubernetes Security Audit ({args.input} — {len(workloads)} workload(s))")
        if not findings:
            print("  PASSED: 0 Pod Security Standard violations found.")
        else:
            for f in findings:
                print(f"  [{f.severity:8s}] {f.rule_id} ({f.workload}:{f.container}) {f.message}")

    if args.fail_level != "none":
        min_r = SEVERITY_RANK[args.fail_level.upper()]
        if any(SEVERITY_RANK[f.severity] >= min_r for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
