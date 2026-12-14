# Splunk hunting queries (Cowrie)

**Status: UNVERIFIED.** None of these searches has been run against the real Splunk index. They were written against the Cowrie JSON schema (`index=cowrie sourcetype=cowrie:json`; fields `eventid`, `src_ip`, `session`, `shasum`, `filename`, `destfile`, `hassh`, `input`). Field extraction, time ranges and thresholds must be validated in Splunk before use.

Background. The sample is a Go SSH worm. Infected hosts log in with a small username list and an 82-entry password list, open SFTP, write `./<random dir>/sshd`, and run `chmod +x ./<dir>/sshd; nohup ./<dir>/sshd … &` over an `exec` channel. In Cowrie session `72237da28daa` the bot logged in as `root`/`ubuntu`, ran no interactive command and uploaded `sshd` by SFTP (hash `e60d7a3c…d204`). The client banner was `SSH-2.0-Go` with HASSH `98ddc5604ef6a1006a2b49a58759fbe6`.

## Q1. Exact hash match (high confidence)

```spl
index=cowrie sourcetype=cowrie:json eventid="cowrie.session.file_upload" OR eventid="cowrie.session.file_download"
    shasum="e60d7a3c7b85036f7b63c754c9d3f41b7c0e7a4029a4876d59685eb17392d204"
| table _time session src_ip eventid filename destfile shasum
```

## Q2. Upload of a file named `sshd` (catches rebuilt variants)

```spl
index=cowrie sourcetype=cowrie:json eventid="cowrie.session.file_upload"
| eval fname=lower(coalesce(filename, destfile))
| where match(fname, "(^|/)sshd$")
| stats count min(_time) as first max(_time) as last values(shasum) as hashes dc(shasum) as variants by src_ip
| convert ctime(first) ctime(last)
| sort - count
```

## Q3. Full kill chain per session (login, Go client, `sshd` upload)

```spl
index=cowrie sourcetype=cowrie:json
    (eventid="cowrie.login.success" OR eventid="cowrie.client.version" OR eventid="cowrie.client.kex" OR eventid="cowrie.session.file_upload")
| eval go_client=if(eventid="cowrie.client.version" AND like(version, "SSH-2.0-Go%"), 1, 0)
| eval go_hassh=if(hassh="98ddc5604ef6a1006a2b49a58759fbe6", 1, 0)
| eval sshd_upload=if(eventid="cowrie.session.file_upload" AND match(lower(coalesce(filename, destfile)), "(^|/)sshd$"), 1, 0)
| eval login=if(eventid="cowrie.login.success", 1, 0)
| stats max(go_client) as go_client max(go_hassh) as go_hassh max(login) as login max(sshd_upload) as sshd_upload
        values(username) as user values(password) as pass values(shasum) as shasum min(_time) as start max(_time) as end
        by session src_ip
| where login=1 AND sshd_upload=1
| eval duration_s=round(end-start, 1)
| convert ctime(start) ctime(end)
| table start end duration_s session src_ip user pass go_client go_hassh shasum
```

Note. The `version` field name for `cowrie.client.version` depends on the Cowrie release. Adjust it if the banner is stored elsewhere.

## Q4. Propagation command run over `exec` (if the bot gets that far)

```spl
index=cowrie sourcetype=cowrie:json eventid="cowrie.command.input"
| where match(input, "chmod \+x \./[^ ;]+/sshd") OR match(input, "nohup \./[^ ;]+/sshd")
| table _time session src_ip input
```

## Q5. Bot username list seen in failed logins (lower confidence)

The worm tries the usernames `root`, `user`, `ubuntu`, `debian`, `admin` and the pairs `pi`/`raspberry`, `ftp`/`ftp` (built in function `0x6bc120`). Many bots share these, so use this only for ranking.

```spl
index=cowrie sourcetype=cowrie:json (eventid="cowrie.login.failed" OR eventid="cowrie.login.success")
    username IN ("root","user","ubuntu","debian","admin","pi","ftp")
| stats dc(username) as users count as attempts values(hassh) as hassh by src_ip
| where users>=3
| sort - attempts
```

## Q6. HASSH plus Go banner (pivot, high false-positive rate)

```spl
index=cowrie sourcetype=cowrie:json hassh="98ddc5604ef6a1006a2b49a58759fbe6"
| stats count dc(session) as sessions values(src_ip) as src min(_time) as first max(_time) as last
| convert ctime(first) ctime(last)
```

Any Go `x/crypto/ssh` client can produce this HASSH. Use it with Q2 or Q3, not alone.

## Q7. Known source IP

```spl
index=cowrie sourcetype=cowrie:json src_ip="183.92.151.73"
| stats count values(eventid) as events by session
```
