# Setup

How the lab was built, in the order it was done. Versions are the ones used here. Commands assume Ubuntu 24.04 and an `ubuntu` admin user. Replace placeholders in angle brackets with your own values.

> Running a honeypot invites real attacks. Use a dedicated AWS account, set a budget alert, and read [hardening.md](hardening.md) before exposing anything.

## Overview

| Step | Machine |
|---|---|
| 1. Prepare the AWS account | Console |
| 2. Launch the honeypot instance | Console |
| 3. Move admin SSH off port 22 | Honeypot |
| 4. Install and customise Cowrie | Honeypot |
| 5. Redirect port 22 to Cowrie | Honeypot |
| 6. Start Cowrie on boot | Honeypot |
| 7. Launch the Splunk instance and install Splunk Enterprise | Splunk |
| 8. Install the Universal Forwarder | Honeypot |
| 9. Import the dashboard | Splunk Web |
| 10. Lock down outbound traffic | Console |

## 1. Prepare the AWS account

- Enable MFA on the root user.
- Create a budget with an email alert.
- Work in one region. This lab used `ap-southeast-2` (Sydney).

## 2. Launch the honeypot instance

| Setting | Value |
|---|---|
| AMI | Ubuntu Server 24.04 LTS, x86 |
| Type | `t3.micro` |
| Key pair | New ED25519 key, used only for this server |
| Security group | `honeypot-sg` |

Start with two inbound rules.

| Port | Source | Purpose |
|---|---|---|
| 22 | My IP | Temporary admin access until step 3 |
| 22222 | My IP | Admin SSH after step 3 |

## 3. Move admin SSH off port 22

```bash
echo 'Port 22222' | sudo tee /etc/ssh/sshd_config.d/port.conf
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
```

Open a second session on 22222 before closing the first. Then change the port 22 rule in `honeypot-sg` to allow `0.0.0.0/0`, ready for Cowrie.

## 4. Install and customise Cowrie

Install Cowrie 3.1.11 into a Python virtual environment as a dedicated `cowrie` user, following the [official Cowrie installation guide](https://docs.cowrie.org/en/latest/INSTALL.html). In this lab the install lives in `/home/cowrie/my-honeypot` with the virtual environment in `cowrie-env`.

Then apply the customisations in [config/cowrie/](../config/cowrie/).

1. Copy `cowrie.cfg.dist` to `cowrie.cfg` and apply [cowrie.cfg.diff](../config/cowrie/cowrie.cfg.diff). This sets the hostname, kernel strings, `honeyfs` path and custom filesystem pickle.
2. Copy the files under [honeyfs/](../config/cowrie/honeyfs/) into the Cowrie `honeyfs` directory.
3. Copy the default `fs.pickle` to `custom/fs.pickle` and rename the default user's home directory with `fsctl`.

```bash
fsctl custom/fs.pickle
mv /home/phil /home/deploy
```

Restart Cowrie and check that it listens on 2222.

```bash
sudo ss -tlnp | grep 2222
```

## 5. Redirect port 22 to Cowrie

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo apt install -y iptables-persistent
sudo netfilter-persistent save
```

Test from another machine with `ssh root@<HONEYPOT_PUBLIC_IP>`. You should land in Cowrie's fake shell, and the session should appear in `cowrie.json`.

## 6. Start Cowrie on boot

Add the entry from [cowrie-crontab.txt](../config/system/cowrie-crontab.txt) to the `cowrie` user's crontab with `sudo crontab -u cowrie -e`. The explicit `PATH` is required. Reboot once and confirm Cowrie is back.

## 7. Launch the Splunk instance and install Splunk Enterprise

| Setting | Value |
|---|---|
| AMI | Ubuntu Server 24.04 LTS, x86 |
| Type | `m7i-flex.large` (2 vCPU, 8 GiB) |
| Security group | `splunk-sg` |

| Inbound | Source |
|---|---|
| 22 | My IP |
| 8000 | My IP |
| 9997 | `honeypot-sg` |

Download the Splunk Enterprise 10.6 `.deb` from splunk.com (a free account is required) and install it.

```bash
sudo dpkg -i splunk-<version>-linux-amd64.deb
sudo -u splunk /opt/splunk/bin/splunk start --accept-license
sudo -u splunk /opt/splunk/bin/splunk enable listen 9997
sudo -u splunk /opt/splunk/bin/splunk add index cowrie
sudo -u splunk /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo systemctl start Splunkd
```

Copy [props.conf](../config/splunk-enterprise/props.conf) into `/opt/splunk/etc/system/local/`. It makes Splunk read the event time from Cowrie's `timestamp` field in UTC.

To serve Splunk Web over HTTPS, add the `[settings]` stanza from [web.conf](../config/splunk-enterprise/web.conf) to `/opt/splunk/etc/system/local/web.conf`. Append to the existing file rather than replacing it. Restart Splunk after both changes.

## 8. Install the Universal Forwarder

On the honeypot, install the Universal Forwarder 10.6 `.deb` the same way. It runs as `splunkfwd` under the `SplunkForwarder` service.

Copy [inputs.conf](../config/splunk-forwarder/inputs.conf) and [outputs.conf](../config/splunk-forwarder/outputs.conf) into `/opt/splunkforwarder/etc/system/local/`, replacing `<SPLUNK_PRIVATE_IP>` with the Splunk server's private IP. Using the private IP keeps the traffic inside the VPC.

Give the forwarder read access to the logs without opening up the whole home directory.

```bash
sudo setfacl -m u:splunkfwd:x /home/cowrie
```

Restart the forwarder and check the connection.

```bash
sudo systemctl restart SplunkForwarder
sudo ss -tnp | grep 9997
```

In Splunk Web, `index=cowrie | stats count by source` should match `wc -l` on each `cowrie.json` file.

## 9. Import the dashboard

In Splunk Web go to **Dashboards**, create a new **Dashboard Studio** dashboard, open **Source**, and paste [dashboard.json](../splunk/dashboard.json). Replace `<MY_TEST_IP>` with the address you test from, or remove it from the searches.

## 10. Lock down outbound traffic

Replace the default allow-all outbound rule on `honeypot-sg` with the three rules in [hardening.md](hardening.md#4-egress-filtering), then rerun the checks listed there.
