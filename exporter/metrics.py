from __future__ import annotations

from collections import deque
from threading import Lock
from typing import Dict, Iterable, Tuple

from prometheus_client import Counter, Gauge

AWS_SECURITY_EVENTS_TOTAL = Counter(
    "aws_security_events_total",
    "Total number of security events detected",
    ["event_type", "severity"],
)
AWS_ROOT_LOGIN_ATTEMPTS_TOTAL = Counter(
    "aws_root_login_attempts_total",
    "Number of root account login attempts",
)
AWS_FAILED_AUTH_TOTAL = Counter(
    "aws_failed_auth_total",
    "Number of failed authentication attempts",
    ["source_ip"],
)
AWS_IAM_CHANGES_TOTAL = Counter(
    "aws_iam_changes_total",
    "Number of IAM policy change events",
    ["change_type"],
)
AWS_SECURITY_GROUP_CHANGES_TOTAL = Counter(
    "aws_security_group_changes_total",
    "Number of security group change events",
)
AWS_ACTIVE_ALERTS_GAUGE = Gauge(
    "aws_active_alerts_gauge",
    "Count of active alerts by severity",
    ["severity"],
)
AWS_SECURITY_EVENT_INFO = Gauge(
    "aws_security_event_info",
    "Recent security events for dashboard table",
    ["event_type", "severity", "timestamp", "source_ip", "user"],
)

_SEVERITIES = ("critical", "high", "medium")
_MAX_RECENT_EVENTS = 20
_recent_events: deque[Tuple[str, str, str, str, str]] = deque()
_recent_lock = Lock()


def update_metrics(events: Iterable[dict]) -> None:
    counts: Dict[str, int] = {severity: 0 for severity in _SEVERITIES}

    for event in events:
        event_type = event.get("event_type", "unknown")
        severity = event.get("severity", "medium")

        AWS_SECURITY_EVENTS_TOTAL.labels(event_type=event_type, severity=severity).inc()

        if event_type == "root_login":
            AWS_ROOT_LOGIN_ATTEMPTS_TOTAL.inc()
        elif event_type == "failed_auth":
            source_ip = event.get("source_ip") or "unknown"
            AWS_FAILED_AUTH_TOTAL.labels(source_ip=source_ip).inc()
        elif event_type == "iam_policy_change":
            change_type = event.get("change_type") or event.get("event_name") or "unknown"
            AWS_IAM_CHANGES_TOTAL.labels(change_type=change_type).inc()
        elif event_type == "security_group_change":
            AWS_SECURITY_GROUP_CHANGES_TOTAL.inc()

        counts[severity] = counts.get(severity, 0) + 1
        _record_recent_event(event)

    set_active_alerts(counts)


def set_active_alerts(counts: Dict[str, int]) -> None:
    for severity in _SEVERITIES:
        AWS_ACTIVE_ALERTS_GAUGE.labels(severity=severity).set(counts.get(severity, 0))


def _record_recent_event(event: dict) -> None:
    labels = (
        event.get("event_type", "unknown"),
        event.get("severity", "medium"),
        event.get("timestamp", "unknown"),
        event.get("source_ip", "unknown"),
        event.get("user", "unknown"),
    )

    with _recent_lock:
        AWS_SECURITY_EVENT_INFO.labels(*labels).set(1)
        _recent_events.append(labels)

        while len(_recent_events) > _MAX_RECENT_EVENTS:
            old_labels = _recent_events.popleft()
            try:
                AWS_SECURITY_EVENT_INFO.remove(*old_labels)
            except ValueError:
                pass
