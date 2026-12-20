"""Settings for grouping alerts into incidents, in one place so they are easy to tune.

Grouping: alerts for the same src_ip (or the same user, for rule 6) belong to
one incident if they start within ``window_hours`` of the incident's first
alert. The next alert after that opens a new incident.

Severity score (1-10), a deliberately simple formula:

    If any alert is critical (rule 5a: root logged in; rule 3b: an IP that
    already fired rule 1, 2 or 4 logged in), the score is 10.

    Otherwise:
    score = points of the most severe alert (low 2, medium 4, high 8)
          + 1 for every extra *independent* rule, at most +2
            (context rules 5b and 7 are shown but add nothing)
          + volume bump: +2 if the evidence holds 10,000+ failed attempts,
            else +1 for 1,000+ failed attempts
            or 50+ different user names
          capped at 9

    Label: 1-3 low, 4-6 medium, 7-9 high, 10 critical.

Examples with the default rules:
    failed root logins only (5b)                         2 -> low, and noise
    brute force only                                     4 -> medium (5 with volume, 6 with 10k+)
    brute force + spraying + enumeration                 6 -> medium (7 high with volume)
    rule 3a (5+ failures, then a login)                  8 -> high
    rule 5a or 3b                                       10 -> critical
"""

from __future__ import annotations

CORRELATE_CONFIG: dict = {
    # An incident collects alerts that start within this many hours of its first alert.
    "window_hours": 24,
    # Alerts from these rules are grouped by user instead of by IP.
    "group_by_user_rules": ["distributed_attack_on_user"],
    # Points for an alert's own severity. Any critical alert makes the incident critical.
    "severity_points": {"low": 2, "medium": 4, "high": 8, "critical": 10},
    # Rules that add context to an incident but never count toward the rule bonus.
    "context_rules": ["root_login_attempt", "preauth_disconnect_flood"],
    # Extra points for each additional independent rule, and the most it can add.
    "extra_rule_bonus": 1,
    "max_bonus": 2,
    # Volume bump: +1 when the evidence holds this many failed attempts or user names.
    "volume_bump": 1,
    "volume_min_attempts": 1000,
    "volume_min_users": 50,
    # Bigger volume bump: +2 instead of +1 at this many failed attempts.
    "volume_big_bump": 2,
    "volume_big_attempts": 10_000,
    # Highest score without a critical alert.
    "max_non_critical_score": 9,
    # An incident made only of these rules is background noise (noise = 1).
    "noise_rules": ["root_login_attempt"],
    # MITRE id added when "Too many authentication failures" lines are attached as evidence.
    "max_auth_mitre": "T1110.001",
    # Lowest score for each label, checked from the top down.
    "labels": [(10, "critical"), (7, "high"), (4, "medium"), (1, "low")],
}
