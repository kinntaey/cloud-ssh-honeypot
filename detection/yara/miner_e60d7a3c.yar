/*
  YARA rules for honeypot sample e60d7a3c7b85036f7b63c754c9d3f41b7c0e7a4029a4876d59685eb17392d204
  Author: portfolio analysis (static only). Date: 2026-12-14
  Tested with YARA 4.5.0 against the sample and /usr/bin + /usr/sbin (see WORKLOG Phase C).
  All string offsets are file offsets in the sample (VA = offset + 0x400000).
*/

import "elf"

rule Linux_GoSSHWorm_Miner_Dropper_e60d7a3c
{
    meta:
        description = "Go SSH worm / fake sshd that embeds Base64 XMRig and a second miner, reports to a Discord webhook and persists as systemd-worker"
        sha256 = "e60d7a3c7b85036f7b63c754c9d3f41b7c0e7a4029a4876d59685eb17392d204"
        reference_family_labels = "VT labels multiverze, abminer (not independently confirmed)"
        confidence = "high for this build; medium for siblings"
        date = "2026-12-14"
    strings:
        // Discord webhook id (file 0x35a713)
        $c2_webhook  = "discord.com/api/webhooks/960954050583613549/" ascii
        // lock file (file 0x34a3e1)
        $lock        = "/tmp/.jpecggmkwmcssjj" ascii
        // systemd persistence (file 0x34e25f, 0x359588)
        $svc1        = "ExecStart=/bin/systemd-worker" ascii
        $svc2        = "systemctl enable systemd-worker.service" ascii
        // fake sshd shell gate (file 0x3574f1)
        $human       = "Please type \"I am human\" to prove that you are human: " ascii
        // P2P commands (file 0x34a4dd, 0x35357d, 0x353c12)
        $p2p1        = "^(sharepeer)(\\s)(.*)$" ascii
        $p2p2        = "^(sharerigconfig)(\\s)" ascii
        $p2p3        = "^(shareupdateinfo)(\\s)" ascii
        // config struct tags
        $cfg1        = "json:\"xmrig_poolAddr\"" ascii
        $cfg2        = "json:\"nbminer_poolAddr\"" ascii
        // Go type names
        $go1         = "*main._rig_config" ascii
        $go2         = "attackqueue *[]main.credential" ascii
        // propagation command fragments (file 0x3467ec, 0x345785)
        $spread1     = "chmod +x ./" ascii
        $spread2     = "nohup ./" ascii
    condition:
        uint32(0) == 0x464c457f and
        (
            $c2_webhook or
            4 of ($lock, $svc1, $svc2, $human, $p2p*, $cfg*, $go*) or
            (2 of ($p2p*, $cfg*, $go*) and all of ($spread*))
        )
}

rule Linux_ELF_Embeds_Base64_XMRig
{
    meta:
        description = "ELF that carries a Base64-encoded ELF and XMRig-style launch configuration. Heuristic hunting rule"
        sha256 = "e60d7a3c7b85036f7b63c754c9d3f41b7c0e7a4029a4876d59685eb17392d204"
        confidence = "medium (heuristic)"
        date = "2026-12-14"
    strings:
        // Base64 of "\x7fELF\x02\x01\x01" (64-bit LE ELF header), as found at file 0x375aa1 and 0xc6d0fb
        $b64elf  = "f0VMRgIBAQ" ascii
        $xm1     = "xmrig" ascii nocase
        $xm2     = "--nicehash" ascii
        $memfd   = "/proc/self/fd/%d" ascii
    condition:
        uint32(0) == 0x464c457f and
        #b64elf >= 1 and
        filesize > 2MB and
        2 of ($xm1, $xm2, $memfd)
}
