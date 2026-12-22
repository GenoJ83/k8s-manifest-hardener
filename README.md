# Kubernetes Pod & Deployment Security Hardener

[![CI](https://github.com/GenoJ83/k8s-manifest-hardener/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/k8s-manifest-hardener/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/k8s-manifest-hardener/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency Kubernetes YAML static security scanner** that enforces **Kubernetes Restricted Pod Security Standards** (`K8S001`–`K8S009`) across Deployments and Pods, exporting **SARIF 2.1.0** for GitHub Code Scanning and CI gates.

---

## Architecture

```mermaid
flowchart LR
    YAML["Kubernetes YAML Manifests"] --> Parser["parse_k8s_yaml() (Zero-Dep Parser)"]
    Parser --> Engine["K8sManifestAuditor (K8S001–K8S009)"]
    Engine --> Table["Terminal Report"]
    Engine --> Sarif["SARIF 2.1.0 / JSON"]
    Engine --> Gate["CI Severity Exit Gate (--fail-level)"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/k8s-manifest-hardener.git
cd k8s-manifest-hardener
pip install -e ".[dev]"

# Audit insecure manifest (exits 1)
python -m src.cli --input examples/insecure-deployment.yaml

# Verify hardened manifest passes (exits 0)
python -m src.cli --input examples/hardened-deployment.yaml --fail-level low

# Export SARIF 2.1.0
python -m src.cli --input examples/insecure-deployment.yaml --format sarif --fail-level none
```

## Pod Security Rule Catalog (`K8S001`–`K8S009`)

| Rule ID | Severity | Check |
|---|---|---|
| `K8S001` | `CRITICAL` | `hostNetwork: true` or `hostPID: true` |
| `K8S002` | `LOW` | `automountServiceAccountToken` left enabled |
| `K8S003` | `CRITICAL` | Container runs with `privileged: true` |
| `K8S004` | `HIGH` | `allowPrivilegeEscalation: false` not enforced |
| `K8S005` | `HIGH` | `runAsNonRoot: true` not enforced |
| `K8S006` | `MEDIUM` | `readOnlyRootFilesystem: true` not set |
| `K8S007` | `CRITICAL` | Dangerous Linux capabilities added (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `ALL`) |
| `K8S008` | `MEDIUM` | Missing explicit CPU and memory limits |
| `K8S009` | `HIGH` | Unpinned container image tag (`:latest` or untagged) |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `k8s-manifest-hardener` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
