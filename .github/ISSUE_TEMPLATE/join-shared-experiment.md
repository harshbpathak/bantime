---
name: Join the shared experiment
about: Offer a Debian or Ubuntu server to the shared Bantime run that answers which ban works
title: "Join the shared experiment: <your host group name>"
labels: shared-experiment
---

Thanks for offering a server. One host is too slow to answer which ban makes SSH bots go away;
many hosts on one Flagsmith project can. See "Answer it together" in the README first.

**Do not post keys, salts, IP addresses or hostnames in this issue.** It is public.

### Your host(s)

- Number of hosts:
- OS and version (Debian 12, Ubuntu 22.04+):
- fail2ban version (`fail2ban-client version`):
- Rough number of addresses banned per day, if you know it (`fail2ban-client status sshd`):
- A host-group name for your fleet (letters, digits and dashes; it becomes the `bt_host_group` trait):

### Checks

- [ ] I have console access from my provider in case a firewall rule locks me out.
- [ ] I have read my provider's acceptable-use terms on tarpits (`docs/DEPLOY.md`, section 1).
- [ ] I will pass `--trusted` with every address I manage these hosts from.
- [ ] I understand attacker addresses stay on my hosts; only salted hashes, counts and my host-group name reach the shared Flagsmith.
- [ ] I understand the coordinator holds the project-wide kill switch, and I can leave at any time with `install.sh --uninstall`.

### How you will receive the server-side key

The coordinator sends it privately, never in this issue. Tell us how to reach you privately:
