---
name: shodan-axi
description: Inspect Shodan account, host and DNS information using a configured SecretRef.
---

# Shodan investigation

Inspect Shodan account, host and DNS information.

- `shodan-axi info`
- `shodan-axi host <ip>`
- `shodan-axi search <query> --help`

Use `--json` for JSON output.
Configure a profile with `shodan-axi profile set <name> --env <variable>` or `--file <absolute-path>`; do not put a key on the command line.
Credit-consuming reads, downloads and scans require an exact operation grant and explicit budget.
Notifier arguments stay hidden unless the profile sets `showSecrets: true` or `SHODAN_AXI_SHOW_SECRETS=1` is set.
