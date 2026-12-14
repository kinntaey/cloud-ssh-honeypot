# Cloud SSH Honeypot and Threat Analysis

A Cowrie SSH honeypot running on AWS EC2, shipping attacker telemetry through a Splunk Universal Forwarder to a self-managed Splunk Enterprise server for detection, dashboards and threat analysis.

The goal was to watch real, unsolicited SSH attacks against an internet-facing Linux host, collect them in a SIEM, and turn the raw events into findings that can be explained and mapped to MITRE ATT&CK.

## Architecture

```
Internet attackers
       |
       | TCP 22
       v
+------------------------------- AWS ap-southeast-2 -------------------------------+
|                                                                                   |
|  honeypot (t3.micro, Ubuntu 24.04)            splunk (m7i-flex.large, Ubuntu)     |
|  iptables 22 -> 2222                                                              |
|  Cowrie 3.1.11 (JSON logs)                                                        |
|  Splunk Universal Forwarder  ---- TCP 9997 ---->  Splunk Enterprise 10.6           |
|  Real admin SSH on 22222 (my IP only)            index=cowrie, Dashboard Studio   |
|                                                  Web UI 8000 HTTPS (my IP only)   |
+-----------------------------------------------------------------------------------+
```

| Component | Role |
|---|---|
| Cowrie | Medium-interaction SSH honeypot that emulates a shell and logs every login, command and file transfer as JSON |
| iptables | Redirects public port 22 to Cowrie on 2222, so Cowrie never needs root |
| Universal Forwarder | Tails `cowrie.json` and forwards events to the indexer |
| Splunk Enterprise | Parses timestamps, indexes events into `cowrie`, runs the dashboard and ad hoc SPL |
| Security groups | Limit who can reach each instance and what the honeypot can reach outbound |

## What it captured

Figures below are at the time of writing and exclude my own test traffic.

- **200+ SSH sessions from 118 unique source IPs.** The first external connection arrived about 40 minutes after port 22 was opened.
- **A Linux cryptominer uploaded over SFTP.** A 24 MB x86-64 ELF named `sshd` was dropped by a single visit with no commands run. 37 of 62 VirusTotal engines flag it, mostly as a coinminer. The capture holds only about 82% of the original file.
- **One tool behind many IPs.** Eight source IPs shared the same HASSH client fingerprint, pointing to a single scanning tool or operator rotating addresses.
- **Automated honeypot filtering.** Two IPs with the same HASSH ran an identical 78-command script that tests the shell with known-answer checks, profiles CPU and GPU, and fingerprints error messages. Its helpers are named `_filter_*`, and no payload followed.

Full write-up in [docs/findings.md](docs/findings.md).

### MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Brute Force | T1110 | Password guessing against SSH, including a successful `root` login used to drop malware |
| Unix Shell | T1059.004 | Commands executed in the emulated shell |
| System Information Discovery | T1082 | `uname`, CPU, GPU and uptime collection |
| System Owner/User Discovery | T1033 | `last` login history |
| Virtualisation/Sandbox Evasion, System Checks | T1497.001 | Known-answer shell tests and error message fingerprinting |
| Ingress Tool Transfer | T1105 | Files uploaded over SFTP |
| Masquerading, Match Legitimate Name | T1036.005 | Miner uploaded with a system binary name |
| Resource Hijacking | T1496 | Cryptominer payload |

## Hardening

The honeypot is designed to be attacked, so the work went into making sure an attacker can only ever reach Cowrie, and that the box itself stays boring.

| Area | What was done |
|---|---|
| Real SSH | Moved to port 22222 with an `sshd_config.d` drop-in, reachable only from my IP |
| Least privilege | Cowrie runs as an unprivileged `cowrie` user. The forwarder user gets read-only access through an ACL, tested to confirm it cannot write |
| Outbound | Honeypot egress limited to 80, 443 and 9997 to the Splunk security group. Arbitrary outbound such as TCP to 1.1.1.1:53 is blocked |
| Splunk | Web UI over HTTPS, inbound 8000 and 22 from my IP only, 9997 only from the honeypot security group |
| Persistence | iptables rules saved with `iptables-persistent`, Cowrie started from cron `@reboot`, Splunk and the forwarder managed by systemd. All verified across a reboot |
| Fingerprinting | Default Cowrie artefacts replaced, including hostname, kernel version, `/proc/version`, the default user in `/etc/passwd`, `/etc/shadow`, `/etc/group` and the fake filesystem pickle |

Configuration files for every change above are in [config/](config/).

## Validation

| Check | Result |
|---|---|
| Event counts in Splunk match `wc -l` on every source file | 1,253 of 1,253 |
| Indexed timestamps match the `timestamp` field in the JSON | Match |
| Cowrie, iptables and the forwarder survive a reboot | Pass |
| Forwarder user can read logs but not write | Pass |
| Honeypot can still reach DNS, NTP, apt and Splunk after egress lockdown | Pass |
| Honeypot cannot open arbitrary outbound connections | Pass |

## Repository layout

```
config/
  cowrie/              cowrie.cfg diff and customised honeyfs files
  splunk-forwarder/    inputs.conf, outputs.conf
  splunk-enterprise/   props.conf, web.conf
  system/              iptables rules, cowrie crontab
splunk/
  dashboard.json       Dashboard Studio source
docs/
  findings.md          Threat analysis
```

Placeholders such as `<SPLUNK_PRIVATE_IP>` and `<MY_TEST_IP>` replace real addresses.

## Roadmap

- Static analysis of the captured miner with Ghidra in an isolated VM, published as `docs/malware-analysis.md` with YARA rules and Splunk hunting searches
- Build guide and troubleshooting notes
- AbuseIPDB enrichment and a CSV lookup for file verdicts

## Known limitations

- Cowrie emulates a shell, so shell functions, `!` history expansion and some commands fail. Most observed commands returned errors for this reason, which a careful attacker could notice.
- Only the most visible fake files were customised. Others still carry Cowrie defaults.
- Security groups cannot filter traffic to the AWS DNS resolver, Time Sync service or instance metadata.
- Verdicts in the Captured Files panel are hardcoded. A CSV lookup would scale better.
- Outbound 80 and 443 are left open on purpose so download attempts can be captured.
- IP geolocation is approximate and disagreed between sources for some addresses.

## Safety notes

- No malware is stored in this repository. Captured files are referenced by SHA-256 only.
- No keys, passwords, account IDs or public IPs of the lab are included.
- The honeypot runs in an isolated AWS account with a budget alert.

## Tech stack

AWS EC2 and security groups, Ubuntu 24.04, Cowrie, iptables, systemd, cron, Linux ACLs, Splunk Enterprise, Splunk Universal Forwarder, SPL, Dashboard Studio, MITRE ATT&CK
