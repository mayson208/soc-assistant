"""Settings for grouping alerts into incidents, in one place so they are easy to tune.

Grouping: alerts for the same src_ip (or the same user, for rule 6) belong to
one incident if they start within ``window_hours`` of the incident's first
alert. The next alert after that opens a new incident.

Severity score (1-10), a deliberately simple formula:

    score = points of the most severe alert in the incident
          + 1 for every extra different rule (at most +3)
          capped at 9

    Any rule-3 alert (login success after failures) or rule-5a alert
    (successful root login) makes the incident critical: score 10.
    Both mean the attacker may be in.

    Label: 1-3 low, 4-6 medium, 7-9 high, 10 critical.

Examples with the default rules:
    preauth flood only (low)                                2 -> low
    brute force only (medium)                               4 -> medium
    brute force + spraying + enumeration (3 rules)          6 -> medium
    those three + failed root logins or a flood (4 rules)   7 -> high
    anything with a successful login from the attacker      10 -> critical
"""

from __future__ import annotations

CORRELATE_CONFIG: dict = {
    # An incident collects alerts that start within this many hours of its first alert.
    "window_hours": 24,
    # Alerts from these rules are grouped by user instead of by IP.
    "group_by_user_rules": ["distributed_attack_on_user"],
    # Points for an alert's own severity.
    "severity_points": {"low": 2, "medium": 4, "high": 7, "critical": 10},
    # Extra points for each additional different rule in the incident, and the most it can add.
    "extra_rule_bonus": 1,
    "max_bonus": 3,
    # Highest score without a critical alert.
    "max_non_critical_score": 9,
    # Alerts from these rules (or with severity "critical") make the incident critical.
    "critical_rules": ["success_after_failures", "root_login_success"],
    # Lowest score for each label, checked from the top down.
    "labels": [(10, "critical"), (7, "high"), (4, "medium"), (1, "low")],
}
