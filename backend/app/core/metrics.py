import threading
from collections import defaultdict


class MetricsRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self._decisions: dict[str, int] = defaultdict(int)

    def observe_http(self, method: str, path: str, status_code: int) -> None:
        parts = ["{id}" if (len(p) == 36 and p.count("-") == 4) else p for p in path.split("/")]
        norm = "/".join(parts) or "/"
        with self._lock:
            self._requests[(method, norm, status_code)] += 1

    def observe_firewall(self, action: str) -> None:
        with self._lock:
            self._decisions[action] += 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP promptshield_http_requests_total Total HTTP requests",
            "# TYPE promptshield_http_requests_total counter",
        ]
        with self._lock:
            for (m, p, s), c in sorted(self._requests.items()):
                lines.append(f'promptshield_http_requests_total{{method="{m}",path="{p}",status="{s}"}} {c}')
            lines.extend([
                "# HELP promptshield_firewall_decisions_total Firewall decisions by action",
                "# TYPE promptshield_firewall_decisions_total counter",
            ])
            for action, c in sorted(self._decisions.items()):
                lines.append(f'promptshield_firewall_decisions_total{{action="{action}"}} {c}')
        return "\n".join(lines) + "\n"


metrics_registry = MetricsRegistry()
