"""Comprehensive unit and CLI E2E tests for k8s-manifest-hardener."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.parser import parse_k8s_file
from src.engine.auditor import K8sManifestAuditor


def test_audits_insecure_and_hardened_k8s_deployments():
    bad = K8sManifestAuditor.audit(parse_k8s_file("examples/insecure-deployment.yaml"))
    ids = {f.rule_id for f in bad}
    assert {"K8S001", "K8S002", "K8S003", "K8S004", "K8S005", "K8S006", "K8S007", "K8S008", "K8S009"}.issubset(ids)

    good = K8sManifestAuditor.audit(parse_k8s_file("examples/hardened-deployment.yaml"))
    assert good == []


def test_k8s_harden_cli_exit_codes_json_and_sarif():
    p_bad = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/insecure-deployment.yaml", "--json"], capture_output=True, text=True)
    assert p_bad.returncode == 1
    assert json.loads(p_bad.stdout)["finding_count"] == 9

    p_sarif = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/insecure-deployment.yaml", "--format", "sarif", "--fail-level", "none"], capture_output=True, text=True, check=True)
    assert json.loads(p_sarif.stdout)["version"] == "2.1.0"

    p_ok = subprocess.run([sys.executable, "-m", "src.cli", "--input", "examples/hardened-deployment.yaml", "--fail-level", "low"], capture_output=True, text=True, check=True)
    assert "PASSED" in p_ok.stdout


def test_k8s_cli_inprocess_coverage():
    from src.cli import main as cli_main

    assert cli_main(["--input", "examples/insecure-deployment.yaml"]) == 1
    assert cli_main(["--input", "examples/insecure-deployment.yaml", "--json", "--fail-level", "none"]) == 0
    assert cli_main(["--input", "examples/insecure-deployment.yaml", "--format", "sarif", "--fail-level", "none"]) == 0
    assert cli_main(["--input", "examples/hardened-deployment.yaml", "--fail-level", "low"]) == 0
