"""Kubernetes Pod Security Standards static auditor (K8S001–K8S008)."""
from __future__ import annotations

from typing import Any

from src.core.parser import K8sFinding, WorkloadManifest

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"})


class K8sManifestAuditor:
    @staticmethod
    def audit(workloads: list[WorkloadManifest]) -> list[K8sFinding]:
        findings: list[K8sFinding] = []
        for wl in workloads:
            wlabel = f"{wl.kind}/{wl.name}"
            if wl.host_network or wl.host_pid:
                findings.append(K8sFinding("K8S001", "CRITICAL", wlabel, "*", "Pod shares hostNetwork or hostPID namespace", "Set hostNetwork: false and hostPID: false."))
            if wl.automount_service_account_token:
                findings.append(K8sFinding("K8S002", "LOW", wlabel, "*", "Service account token is auto-mounted by default", "Set automountServiceAccountToken: false unless workload calls the K8s API."))

            for c in wl.containers:
                if c.privileged:
                    findings.append(K8sFinding("K8S003", "CRITICAL", wlabel, c.name, "Container runs with privileged: true", "Remove privileged: true from securityContext."))
                if c.allow_privilege_escalation is not False:
                    findings.append(K8sFinding("K8S004", "HIGH", wlabel, c.name, "Container does not disable allowPrivilegeEscalation", "Set securityContext.allowPrivilegeEscalation: false."))
                if not c.run_as_non_root:
                    findings.append(K8sFinding("K8S005", "HIGH", wlabel, c.name, "Container does not enforce runAsNonRoot: true", "Set securityContext.runAsNonRoot: true."))
                if not c.read_only_root_filesystem:
                    findings.append(K8sFinding("K8S006", "MEDIUM", wlabel, c.name, "Container root filesystem is writable", "Set securityContext.readOnlyRootFilesystem: true."))
                bad_caps = sorted({cap.upper() for cap in c.added_caps} & DANGEROUS_CAPS)
                if bad_caps:
                    findings.append(K8sFinding("K8S007", "CRITICAL", wlabel, c.name, f"Container grants dangerous Linux capabilities: {', '.join(bad_caps)}", "Drop ALL capabilities and avoid privileged Linux caps."))
                if not (c.has_cpu_limit and c.has_memory_limit):
                    findings.append(K8sFinding("K8S008", "MEDIUM", wlabel, c.name, "Container is missing explicit CPU and/or memory limits", "Define resources.limits.cpu and resources.limits.memory."))
                if c.image and (":latest" in c.image or ":" not in c.image):
                    findings.append(K8sFinding("K8S009", "HIGH", wlabel, c.name, f"Container uses unpinned image '{c.image}'", "Pin container image to an explicit version tag or digest."))
        return findings

    @staticmethod
    def to_sarif(findings: list[K8sFinding], target_file: str) -> dict[str, Any]:
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "k8s-manifest-hardener", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": lvl.get(f.severity, "warning"),
                            "message": {"text": f"[{f.workload}:{f.container}] {f.message} ({f.remediation})"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_file}}}],
                        }
                        for f in findings
                    ],
                }
            ],
        }
