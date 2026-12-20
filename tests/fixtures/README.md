Hand-written test fixtures. Not LogHub data.
IP addresses use the documentation ranges (203.0.113.0/24, 198.51.100.0/24, 2001:db8::/32).

- `attack_scenario.log`: root brute force ending in a successful root login, plus password spraying.
- `multi_stage_attack.log`: one IP (203.0.113.77) does user enumeration then brute force + spraying
  (one incident), another IP brute-forces at the same time (separate incident), and 203.0.113.77
  returns the next day, 27 hours later (separate incident, outside the 24 h window).
- `success_branches.log`: rule 3 both ways. 203.0.113.60 fails 5 times then logs in 80 s later
  (branch a). 198.51.100.61 brute-forces at 08:00 (one line is "message repeated 5 times", so
  5 + 5 = 10 failures) and logs in 12 hours later (branch b). 192.0.2.62 logs in normally (no alert).
