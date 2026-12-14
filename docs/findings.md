# Findings

Threat analysis of traffic captured by the Cowrie honeypot. All figures are at the time of writing.

## Method

- Every Cowrie JSON event was forwarded to Splunk and indexed into `index=cowrie`.
- Traffic from `127.0.0.1` and my own test IP was excluded from every search and panel. An early version of the analysis read my own test logins as attacker behaviour, which is why this filter matters.
- Captured files were hashed by Cowrie on arrival and looked up by SHA-256 only. No sample was executed.
- IP geolocation comes from Splunk `iplocation` and is treated as approximate.

## Overview

| Metric | Value |
|---|---|
| SSH sessions | 200+ |
| Unique source IPs | 118 |
| Login attempts | 15 |
| Unique files captured | 2 |
| Time to first external connection | About 40 minutes after port 22 was opened |

Most connections never attempted a login. They opened a session, exchanged SSH keys and left, which fits large-scale scanners that only map which hosts answer on port 22.

## Finding 1. SSH worm with an embedded cryptominer dropped over SFTP

| Field | Value |
|---|---|
| Session | `72237da28daa` |
| Source IP | `183.92.151.73` |
| Credentials | `root` / `ubuntu` |
| HASSH | `98ddc5604ef6a1006a2b49a58759fbe6` |
| Method | SFTP upload, no shell commands |
| SHA-256 | `e60d7a3c7b85036f7b63c754c9d3f41b7c0e7a4029a4876d59685eb17392d204` |
| Size | 24,838,144 bytes |
| Type | ELF 64-bit x86-64 |
| Kaspersky OpenTIP | Malware, `HEUR:Trojan.Linux.Miner.gen` |

The attacker's Go-based client logged in with a weak root password, uploaded a single binary named `sshd`, and the connection dropped about five minutes later, at the same moment the upload was recorded. The IP was not seen again.

| Reputation | Value |
|---|---|
| VirusTotal | 37 of 62 engines, labels miner, trojan and PUA, family labels multiverze and abminer, first submitted 2023-12-12 |
| Kaspersky | `HEUR:Trojan.Linux.Miner.gen` |
| Microsoft | `Trojan:Linux/Multiverze!rfn` |
| ESET | `Linux/CoinMiner.ABF` |
| MD5 | `6d6f196d147c989c3600f60bc557d4f5` |
| SHA-1 | `aa01cead8cfa6bd5b63f6b5736956bd3260c4ae1` |

**The capture is truncated.** `readelf` shows the program and section headers describe a file of 30,304,472 bytes, the same number that appears in AhnLab's detection name `CoinMiner/Linux.Agent.30304472`. The captured file is 24,838,144 bytes, exactly 379 blocks of 64 KiB.

| Region | Status in the capture |
|---|---|
| Code segment (`R E`) | Complete |
| Read-only data segment (about 27 MB) | About 81% present |
| Writable data, `DYNAMIC` and section header table | Missing |

Without the `DYNAMIC` segment the loader cannot link the binary, so this copy cannot run. The code is intact, so static analysis is still possible. The five minute gap suggests the client gave up on a slow transfer, but this is an inference. The same truncated hash has been on VirusTotal since 2023, so other sensors appear to have captured the same cut.

**What the binary is.** Static analysis in Ghidra showed it is not just a miner. It is a self-spreading Go SSH worm that guesses SSH passwords, copies itself to new hosts over SFTP as `sshd`, persists as a `systemd-worker` service, reports to a Discord webhook and runs an embedded, unmodified XMRig 6.16.4 from memory. That explains the session above. The upload was the worm's own spreading routine, and `183.92.151.73` is probably another infected host rather than the operator. Full report in [malware-analysis.md](malware-analysis.md).

**Why it matters.** No commands were needed. An exposed SSH service with a guessable root password is enough to be turned into mining capacity and into a new launch point for the worm.

**Detection.** YARA rules, Splunk hunting searches and IOCs from the analysis are in [detection/](../detection/) and [ioc/](../ioc/).

## Finding 2. One tool behind eight IPs

| Field | Value |
|---|---|
| HASSH | `e54ef3ec27fe1fea7ab64d3fa05359fd` |
| Source IPs | 8 |
| Sessions | 9 |

HASSH fingerprints the SSH client from the algorithms it offers during key exchange. Different IPs with the same HASSH are very likely running the same client software, and often the same campaign.

**Why it matters.** Blocking by IP alone would have treated this as eight unrelated sources. Grouping by HASSH shows one actor or toolkit rotating through addresses.

**Limitation.** HASSH identifies client software, not a person. Popular libraries share fingerprints, so a match is a strong lead rather than proof.

## Finding 3. Scripted honeypot detection

| Field | Value |
|---|---|
| Example session | `b8b8d03861c2` (from `195.178.110.227`) |
| Source IPs | `195.178.110.227`, `92.118.39.77` |
| HASSH | `2ec37a7cc8daf20b10e1ad6221061ca5` (shared) |
| Commands | 78, all within about 19 seconds |

Both IPs ran the same script with the same client fingerprint. Reading all 78 commands of the example session in order, the script works in four stages.

**Stage 1. Shell sanity checks.** Two rounds of tiny tests with answers the bot already knows.

| Check | What it tests |
|---|---|
| `$((397*922+55))` | Arithmetic expansion |
| `$$` | Process ID |
| `set -- arg1 arg2` then `$#\|$1\|$2` | Positional parameters |
| A one line shell function | Function support |

A real shell returns the right answers instantly. An emulator that gets any of them wrong gives itself away.

**Stage 2. Shell and utility discovery.** The script loops through 17 shell paths (`sh`, `bash`, `dash`, `ash`, `busybox sh`, `ksh` and `zsh`, each with and without full paths). In each one it defines two helper functions and looks for eight basic utilities (`uname`, `true`, `cat`, `sort`, `head`, `tail`, `wc`, `date`). Every attempt is wrapped in unique `check_<hash>_begin` and `check_<hash>_end` markers so the output can be parsed reliably over SSH.

**Stage 3. Host profiling.** One large script collects

- OS and kernel (`uname -s -v -n -m`), architecture, uptime and CPU count
- CPU model and GPU details from `lspci`, filtering for `vga` and `nvidia`
- Login history from `last`

**Stage 4. Shell behaviour fingerprint.** Inside the same script, a block labelled `SHELL_BEHAVIOR` captures

- the error text for running a missing file (`./xxxxxx`)
- the error text for a missing command (`xxxxxx`)
- whether a script can be written, made executable, run and deleted

The write and run test uses a two line script that only echoes `xxxxxx`. Its content is the same as the benign script in Finding 4.

**Assessment.** Several signs point to honeypot and sandbox filtering rather than plain reconnaissance.

- Checks with known answers (Stage 1) exist only to catch broken emulation.
- Exact error messages (Stage 4) differ between real shells and emulators.
- The helper functions and output variables are literally named `_filter_*` and `filter_output`.

Cowrie does not support shell functions, so Stages 1 and 2 largely failed. No payload was delivered afterwards, which is consistent with the host being filtered out.

The GPU check suggests the operator is also sizing hosts for mining, which fits the miner seen in Finding 1, although the two came from different IPs and fingerprints and cannot be linked directly.

Geolocation for `195.178.110.227` disagreed between sources (Bulgaria, Netherlands and the United Kingdom), which is typical of hosting and VPN ranges.

**Response.** Default Cowrie artefacts were removed to make the host harder to fingerprint. See the Hardening section of the [README](../README.md#hardening). Stage 1 and Stage 4 would still expose the emulator, which is a known limit of medium-interaction honeypots.

## Finding 4. Bot shell test script

| Field | Value |
|---|---|
| SHA-256 | `af77b643964afd794460d28ab8a11b0ec8790cd5463abfde126613a4f3bccd32` |
| Content | A two line Bash script that only echoes a fixed string |

The script is harmless on its own. Bots upload and run something like this to confirm they can write and execute files before sending a real payload.

## Emulation gaps

Of 343 commands run in the emulated shell, 324 failed. Cowrie does not support everything a real shell does, including shell functions and `!` history expansion. A careful attacker can use these failures to spot the honeypot. This is a trade-off of medium-interaction honeypots, not a misconfiguration.

## MITRE ATT&CK

| Technique | ID | Where it was seen |
|---|---|---|
| Brute Force | T1110 | Password guessing, including the successful `root` login in Finding 1 |
| Unix Shell | T1059.004 | Commands in the emulated shell |
| System Information Discovery | T1082 | `uname`, CPU, GPU and uptime collection in Finding 3 |
| System Owner/User Discovery | T1033 | `last` login history in Finding 3 |
| Virtualisation/Sandbox Evasion, System Checks | T1497.001 | Known-answer shell tests and error message fingerprinting in Finding 3 |
| Ingress Tool Transfer | T1105 | SFTP upload in Finding 1 and the test script in Finding 4 |
| Masquerading, Match Legitimate Name | T1036.005 | Miner named as `sshd` in Finding 1 |
| Resource Hijacking | T1496 | Cryptominer in Finding 1 |

## Next steps

- Enrich source IPs with AbuseIPDB through its API.
- Replace hardcoded verdicts with a CSV lookup.
- Validate the Splunk hunting searches against the live index.
- Obtain a complete copy of the sample to recover the password list, pool and wallet.
