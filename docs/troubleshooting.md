# Troubleshooting

Problems hit while building and running the honeypot, what caused them, and how each fix was verified.

| # | Area | Problem |
|---|---|---|
| 1 | Linux | Cowrie did not start after a reboot |
| 2 | Linux | Moving the SSH port on Ubuntu 24.04 needs more than `sshd_config` |
| 3 | Linux | Log searches returned nothing the next day |
| 4 | Cowrie | Test logins with common passwords were rejected |
| 5 | Cowrie | Renaming the fake user needs more than `honeyfs` |
| 6 | Cowrie | Kernel version disagreed between commands |
| 7 | Analysis | My own test traffic was mistaken for attacker behaviour |
| 8 | Splunk | Dashboard panels ignored the time picker |
| 9 | Splunk | Exported `web.conf` contained generated settings and a secret |
| 10 | AWS | SSH to a new instance timed out |

## 1. Cowrie did not start after a reboot

**Symptom.** After a reboot, `iptables` and the forwarder were back but nothing was listening on port 2222. The cron `@reboot` entry existed and produced no error.

**Cause.** Cron runs jobs with a minimal environment. The `cowrie` launcher calls `twistd`, which lives in the Python virtual environment, so it was not on cron's `PATH`. The job also discarded its output, so the failure was silent.

**How it was found.** The cron environment was reproduced by hand.

```bash
sudo -u cowrie env -i PATH=/usr/bin:/bin sh -c 'cd /home/cowrie/my-honeypot && cowrie start'
```

This raised `FileNotFoundError` from `os.execvp` for `twistd`.

**Fix.** Put the virtual environment first on `PATH` inside the crontab entry and keep the output in a log file. See [config/system/cowrie-crontab.txt](../config/system/cowrie-crontab.txt).

**Verified.** After a reboot the system boot, cron start and Cowrie start times lined up within ten seconds, and port 2222 was listening.

## 2. Moving the SSH port on Ubuntu 24.04 needs more than sshd_config

**Pitfall.** Adding `Port 22222` in a drop-in under `/etc/ssh/sshd_config.d/` and restarting `sshd` is not enough on its own.

**Cause.** Ubuntu 24.04 starts SSH through systemd socket activation, so the listening port belongs to `ssh.socket`, not only to `sshd_config`.

**Fix.**

```bash
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
```

**Verified.** `ss -tlnp` showed 22222 only, and a new session on 22222 worked before the old one was closed.

## 3. Log searches returned nothing the next day

**Symptom.** A `grep` over `cowrie.json` that worked the day before returned no login events.

**Cause.** Cowrie rotates logs daily into files such as `cowrie.json.2026-12-11`. The search only covered the current file. A second issue was that a wildcard run through `sudo grep` is expanded by the unprivileged shell first, and that shell cannot list the `cowrie` directory.

**Fix.** Search every rotated file, and let a root shell expand the wildcard.

```bash
sudo sh -c 'grep -h login /home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*'
```

## 4. Test logins with common passwords were rejected

**Symptom.** Logging in to Cowrie as `root` with `123456` failed.

**Cause.** Cowrie's default user database accepts most passwords for `root` but explicitly denies a few, including `root`, `123456` and anything matching `honeypot`.

**Fix.** None needed. Testing used a different password, and the rules were left as they are because they mimic a real host that rejects the most obvious guesses.

## 5. Renaming the fake user needs more than honeyfs

**Pitfall.** Editing `/etc/passwd` in `honeyfs` changes what `cat` shows, but the default home directory `/home/phil` would still appear in `ls /home`.

**Cause.** `honeyfs` only supplies file contents. The directory tree, names and metadata come from `fs.pickle`, and a `honeyfs` file is only served if its path already exists in the pickle.

**Fix.** Copy the pickle, edit it with Cowrie's `fsctl`, and point `cowrie.cfg` at the copy.

```bash
fsctl custom/fs.pickle
mv /home/phil /home/deploy
```

**Verified.** `ls /home` and `cat /etc/passwd` inside a Cowrie session showed the new user consistently.

## 6. Kernel version disagreed between commands

**Symptom.** After changing `kernel_version` and `kernel_build_string` in `cowrie.cfg`, `uname -a` showed the new kernel but `cat /proc/version` still showed the default.

**Cause.** `uname` reads the config, while `/proc/version` is a file served from `honeyfs`. A mismatch like this is an easy honeypot tell.

**Fix.** Add a matching [config/cowrie/honeyfs/proc/version](../config/cowrie/honeyfs/proc/version).

## 7. My own test traffic was mistaken for attacker behaviour

**Symptom.** Early analysis showed odd random passwords that looked like bots checking for a honeypot.

**Cause.** They were my own test logins from my home IP and from `127.0.0.1`. The conclusion was wrong and was withdrawn.

**Fix.** Every search and dashboard panel now excludes local and test traffic.

```
NOT src_ip IN ("127.0.0.1", "<MY_TEST_IP>")
```

**Lesson.** Separate test traffic from real traffic before drawing conclusions from honeypot data.

## 8. Dashboard panels ignored the time picker

**Symptom.** Changing the dashboard time range did not change the single value panels.

**Cause.** In Dashboard Studio, each data source keeps its own time range unless it is set to use the shared input.

**Fix.** Set each data source's time range to the global time input so every search uses `$global_time.earliest$` and `$global_time.latest$`. See [splunk/dashboard.json](../splunk/dashboard.json).

## 9. Exported web.conf contained generated settings and a secret

**Symptom.** The `[settings]` stanza had been appended to the end of `web.conf`, so the plan was to export from that line to the end of the file. The export contained dozens of `[expose:...]` stanzas and an encrypted `sslPassword`.

**Cause.** Splunk rewrote `web.conf` when it restarted. It moved `[settings]` to the top and added `sslPassword` when HTTPS was enabled.

**Fix.** The repository copy keeps only the two lines that were actually changed. Before every commit the repository is searched for secrets and addresses.

```bash
grep -rnE 'sslPassword|\$8\$|BEGIN .*PRIVATE' .
```

**Lesson.** Never assume a config file looks the way you left it. Applications rewrite their own files.

## 10. SSH to a new instance timed out

**Symptom.** `ssh` to a freshly launched instance hung and then timed out.

**Cause.** Choosing "My IP" for the inbound rule picked up the Mac's IPv6 address, while the connection was made over IPv4. AWS also refuses to change an existing IPv6 rule into an IPv4 one.

**Fix.** Delete the rule and create a new SSH rule with the IPv4 `/32` address.

**How it was found.** `ssh -v -o ConnectTimeout=10` showed the TCP connection timing out before any SSH exchange, which points to network filtering rather than keys or the SSH service.
