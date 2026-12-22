"""Domain-specific incident response playbook lookup and Markdown brief renderer for k8s-manifest-hardener."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1611': PlaybookStep('T1611', 'Eliminate Container Escape Vectors', 'Remove privileged: true, hostNetwork, hostPID, and dangerous capabilities (SYS_ADMIN/NET_ADMIN).'),
    'T1610': PlaybookStep('T1610', 'Enforce Restricted Pod Security', 'Set runAsNonRoot: true, allowPrivilegeEscalation: false, and readOnlyRootFilesystem: true.'),
    'T1525': PlaybookStep('T1525', 'Pin Immutable Container Images', 'Replace :latest tags with explicit version tags or SHA-256 image digests.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
