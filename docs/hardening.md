# Hardening

A honeypot is built to be attacked, so the design question is not how to keep attackers out. It is how to make sure they only ever reach Cowrie, cannot use the host against anyone else, and cannot easily tell it is a honeypot.

## Threat model

| Risk | Control |
|---|---|
| Attacker reaches the real OS instead of Cowrie | Real SSH moved to a separate port, reachable only from my IP |
| Cowrie bug gives code execution | Cowrie runs as an unprivileged user without sudo |
| Host is used to attack or mine elsewhere | Outbound traffic limited to the ports the lab needs |
| Log shipping becomes a path into the logs | Forwarder user can read logs but not write them |
| Splunk is exposed to the internet | Web UI and SSH limited to my IP, receiving port limited to the honeypot |
| Attacker spots the honeypot and leaves | Default Cowrie artefacts replaced |
| Lab secrets leak through the repository | Keys, IPs and secrets kept out, malware referenced by hash only |

## 1. Real SSH on a separate port

Port 22 is left for attackers. Administration uses 22222, set in a drop-in file so the main `sshd_config` stays untouched.

```
# /etc/ssh/sshd_config.d/port.conf
Port 22222
```

Ubuntu 24.04 uses systemd socket activation for SSH, so the change needs a reload of the socket unit.

```bash
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
```

The security group allows 22222 from my IP only.

## 2. Cowrie without root

Binding to port 22 would need root. Instead Cowrie listens on 2222 as the `cowrie` user, and `iptables` redirects incoming 22 to it.

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo netfilter-persistent save
```

The saved rules are in [config/system/iptables.rules.v4](../config/system/iptables.rules.v4). `PREROUTING` only applies to traffic arriving from outside, so local connections to 22 are not redirected.

Cowrie starts on boot from the `cowrie` user's crontab, with the virtual environment on `PATH`. See [troubleshooting](troubleshooting.md#1-cowrie-did-not-start-after-a-reboot) for why that matters.

## 3. Least privilege for log shipping

The Universal Forwarder runs as `splunkfwd`. It needs to read Cowrie's logs, which sit under `/home/cowrie`. Rather than loosening permissions on the whole home directory, a single ACL lets `splunkfwd` traverse it.

```bash
sudo setfacl -m u:splunkfwd:x /home/cowrie
```

| Test as `splunkfwd` | Result |
|---|---|
| Read `cowrie.json` | Allowed |
| Write to the log directory | Denied |

## 4. Egress filtering

The default security group allows all outbound traffic. That was replaced with only what the honeypot needs.

| Outbound | Destination | Why |
|---|---|---|
| TCP 80 | Anywhere | Ubuntu package updates, and so attacker downloads can be captured |
| TCP 443 | Anywhere | HTTPS updates, and attacker downloads |
| TCP 9997 | `splunk-sg` only | Universal Forwarder to the indexer |

Ports 80 and 443 are a deliberate trade-off. Closing them would stop Cowrie from capturing files that attackers try to fetch.

| Check after the change | Result |
|---|---|
| Forwarder reconnects to the indexer | Pass |
| `apt update` | Pass |
| DNS through the VPC resolver | Pass |
| Time sync with chrony through Amazon Time Sync | Pass |
| Arbitrary outbound, TCP to `1.1.1.1:53` | Blocked |

Security groups cannot filter traffic to the Amazon DNS resolver, Amazon Time Sync or the instance metadata service, so those keep working regardless of the rules.

## 5. Splunk server

| Inbound | Source | Purpose |
|---|---|---|
| TCP 22 | My IP | Administration |
| TCP 8000 | My IP | Splunk Web |
| TCP 9997 | `honeypot-sg` | Forwarded events |

Using a security group as the source for 9997 means the rule keeps working if the honeypot's address changes.

Splunk Web is served over HTTPS with Splunk's self-signed certificate. See [config/splunk-enterprise/web.conf](../config/splunk-enterprise/web.conf). Splunk and the forwarder run as their own users under systemd and start on boot.

## 6. Reducing honeypot fingerprints

Cowrie's defaults are well known, and scanners check for them. The most visible ones were replaced so the host looks like an ordinary Debian cloud server.

| Default | Replaced with | Where |
|---|---|---|
| Hostname `svr04` | `web-prod-02` | `cowrie.cfg` |
| Default kernel strings | A real Debian cloud kernel, `6.1.0-38-cloud-amd64` | `cowrie.cfg` |
| `/proc/version` | Matching Debian kernel string | `honeyfs/proc/version` |
| User `phil` and its home directory | `deploy` | `honeyfs/etc/passwd`, `shadow`, `group` and `fs.pickle` |
| `vboxsf` group, a VirtualBox tell | Removed | `honeyfs/etc/group` |

Every change is recorded as a diff in [config/cowrie/](../config/cowrie/).

**What this does not fix.** Cowrie emulates a shell, so known-answer tests and error message checks still expose it. [Finding 3](findings.md#finding-3-scripted-honeypot-detection) shows a bot doing exactly that. This is a limit of medium-interaction honeypots.

## 7. Account and repository hygiene

- The AWS root account uses MFA and the account has a budget alert.
- Each server has its own key pair, so one leaked key does not open the others.
- The repository holds no keys, passwords, account IDs or real addresses. Placeholders such as `<SPLUNK_PRIVATE_IP>` and `<MY_TEST_IP>` are used instead, and the tree is searched for secrets before each commit.
- Captured malware stays on the honeypot and is referenced by hash only.
