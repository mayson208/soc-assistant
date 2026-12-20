"""Rule-based detection: find suspicious activity in stored events. No AI."""

from soc.detect.alerts import Alert, events_frame, load_alerts, save_alerts
from soc.detect.config import RULES_CONFIG
from soc.detect.rules import RULES, run_all_rules

__all__ = ["Alert", "RULES", "RULES_CONFIG", "detect", "events_frame", "load_alerts", "run_all_rules", "save_alerts"]


def detect(conn) -> list[Alert]:
    """Run all rules on the events in ``conn`` and save the alerts. Returns them."""
    alerts = run_all_rules(events_frame(conn))
    save_alerts(conn, alerts)
    return alerts
