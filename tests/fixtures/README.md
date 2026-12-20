Hand-written test fixtures. Not LogHub data.
IP addresses use the documentation ranges (203.0.113.0/24, 198.51.100.0/24, 2001:db8::/32).

- `attack_scenario.log`: root brute force ending in a successful root login, plus password spraying.
- `multi_stage_attack.log`: one IP (203.0.113.77) does user enumeration then brute force + spraying
  (one incident), another IP brute-forces at the same time (separate incident), and 203.0.113.77
  returns 3 hours later (separate incident).
