"""Zero-dependency Kubernetes Deployment/Pod YAML security attribute parser."""
from __future__ import annotations

import pathlib
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class K8sFinding:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    workload: str
    container: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ContainerSpec:
    name: str
    image: str = ""
    privileged: bool = False
    allow_privilege_escalation: bool | None = None
    run_as_non_root: bool = False
    read_only_root_filesystem: bool = False
    has_cpu_limit: bool = False
    has_memory_limit: bool = False
    added_caps: list[str] = field(default_factory=list)


@dataclass
class WorkloadManifest:
    kind: str = "Deployment"
    name: str = "unnamed"
    host_network: bool = False
    host_pid: bool = False
    automount_service_account_token: bool = True
    containers: list[ContainerSpec] = field(default_factory=list)


def _unquote(v: str) -> str:
    s = v.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def parse_k8s_yaml(text: str) -> list[WorkloadManifest]:
    """Parses one or more YAML documents (separated by ---) into WorkloadManifest objects."""
    docs = [d for d in text.split("\n---") if d.strip()]
    workloads: list[WorkloadManifest] = []

    for doc in docs:
        wl = WorkloadManifest()
        in_metadata = False
        in_containers = False
        in_limits = False
        in_caps_add = False
        cur: ContainerSpec | None = None

        for raw in doc.splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped == "---":
                continue
            indent = len(raw) - len(raw.lstrip(" "))

            if indent == 0 and stripped.startswith("kind:"):
                wl.kind = _unquote(stripped.split(":", 1)[1])
                in_metadata = False
                continue
            if indent == 0 and stripped == "metadata:":
                in_metadata = True
                continue
            if in_metadata and indent > 0 and stripped.startswith("name:") and wl.name == "unnamed":
                wl.name = _unquote(stripped.split(":", 1)[1])
                in_metadata = False
                continue

            if stripped.startswith("hostNetwork:"):
                wl.host_network = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped.startswith("hostPID:"):
                wl.host_pid = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped.startswith("automountServiceAccountToken:"):
                wl.automount_service_account_token = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped == "containers:":
                in_containers = True
                in_limits = False
                in_caps_add = False
                continue

            if not in_containers:
                continue

            if stripped.startswith("- name:"):
                cur = ContainerSpec(name=_unquote(stripped.split(":", 1)[1]))
                wl.containers.append(cur)
                in_limits = False
                in_caps_add = False
                continue
            if cur is None:
                continue

            if stripped.startswith("image:"):
                cur.image = _unquote(stripped.split(":", 1)[1])
            elif stripped.startswith("privileged:"):
                cur.privileged = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped.startswith("allowPrivilegeEscalation:"):
                cur.allow_privilege_escalation = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped.startswith("runAsNonRoot:"):
                cur.run_as_non_root = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped.startswith("readOnlyRootFilesystem:"):
                cur.read_only_root_filesystem = _unquote(stripped.split(":", 1)[1]).lower() == "true"
            elif stripped == "limits:":
                in_limits = True
                in_caps_add = False
            elif stripped == "requests:":
                in_limits = False
            elif stripped.startswith("add:"):
                in_caps_add = True
                inline = stripped.split(":", 1)[1].strip()
                if inline.startswith("[") and inline.endswith("]"):
                    for item in inline[1:-1].split(","):
                        c = _unquote(item)
                        if c:
                            cur.added_caps.append(c)
                    in_caps_add = False
            elif in_caps_add and stripped.startswith("- "):
                cur.added_caps.append(_unquote(stripped[2:]))
            elif in_limits and stripped.startswith("cpu:"):
                cur.has_cpu_limit = True
            elif in_limits and stripped.startswith("memory:"):
                cur.has_memory_limit = True
        workloads.append(wl)
    return workloads


def parse_k8s_file(path: str | pathlib.Path) -> list[WorkloadManifest]:
    return parse_k8s_yaml(pathlib.Path(path).read_text(encoding="utf-8"))
