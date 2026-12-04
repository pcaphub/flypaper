# flypaper

Turn a cheap Linux VPS into a honeypot that feeds [PcapHub](https://pcaphub.com) with short, focused, deduplicated packet captures of real attacks.

One command installs the honeypots, the capture ring buffer and the collector. The collector slices every attacker session into its own small pcap, joins it with what the honeypot logged (credentials, commands, downloads), scores it, drops the repeats, writes a plain-language description, and uploads the interesting ones as private captures to your PcapHub account. PcapHub does the rest: tshark dissection, Suricata, artifacts, timeline.

Everything is open source and free of charge: [Cowrie](https://github.com/cowrie/cowrie) (SSH and Telnet, BSD-3), [Beelzebub](https://github.com/beelzebub-labs/beelzebub) (the web honeypot: its WordPress emulation answers like a real site so scanners carry on to their payload, and it logs every request with the complete body; GPL-3, binary built unmodified by this repo's CI, see `THIRD_PARTY.md`), [OpenCanary](https://github.com/thinkst/opencanary) (FTP, MySQL, MSSQL, Redis, RDP, VNC, TFTP, a banner on 445; BSD-3), `dumpcap` from Wireshark for the ring buffer, and this Go collector (MIT). No root honeypots: Cowrie gets ports 22 and 23 from systemd socket activation, OpenCanary runs with only `CAP_NET_BIND_SERVICE`, the ring buffer runs as an unprivileged user in the `wireshark` group.

## Quick start

On a fresh Ubuntu 24.04 VPS (1 vCPU, 1 GB RAM is plenty):

```sh
curl -fsSL https://raw.githubusercontent.com/pcaphub/flypaper/main/install/install.sh -o install.sh
sudo PCAPHUB_API_KEY=phk_... FLYPAPER_NAME=hel-1 bash install.sh
```

The web honeypot answers on 80 and, through an nftables redirect (`install/http-ports.sh`, `HTTP_EXTRA_PORTS`), on the other ports exploit kits sweep: 8080, 81, 8000, 8081, 8088, 8443, 8888, 9000, 7547, 2375, 9200, 5601. Captures keep the real port. `WEB_HONEYPOT=opencanary` keeps OpenCanary's login page instead of Beelzebub. The installer moves your real SSH to port 22222 (`MGMT_SSH_PORT`, key auth only), opens the honeypot ports, installs the honeypots and the collector as systemd services, and runs `flypaper check`. Read `install/install.sh` first; it is short and it is your machine.

IPv6: when the kernel has it enabled the honeypots answer on both families (Cowrie gets `[::]` sockets beside its IPv4 ones, OpenCanary binds dual-stack, Beelzebub always did) and the capture, the slicing and the address masking handle v6 traffic as they do v4. `IPV6=0` keeps everything IPv4 only. A host that has IPv6 enabled but no global address, the usual cloud default, binds the sockets and simply sees nothing; give the host an address in your provider's panel and open the same ports (ufw does, its rules cover both families). Expect little: nobody sweeps the IPv6 space, so a v6 honeypot is only found through a name that resolves to it. An existing install picks this up by re-running the installer, which is idempotent.

The API key needs only the `upload` scope (PcapHub, Settings, API Keys). A key with that scope can create private captures and edit their descriptions and nothing else, so a compromised honeypot cannot touch anything you care about.

Start in dry-run (`dry_run: true` in `/etc/flypaper/config.yaml`) for a day: the collector writes the would-be uploads to `/var/lib/flypaper/outbox` with their metadata so you can judge the selection before anything leaves the box.

## What gets uploaded

One capture is one attacker session: one source address, all the ports it touched, split where it goes quiet for five minutes. Captures are capped at 2,000 packets or 2 MB; a password spray is trimmed to its first 20 connections plus the one that logged in, so the technique is visible in 60 KB instead of 6 MB.

Deduplication is layered and measurable, because a honeypot sees the same bot thousands of times:

1. **Scenario fingerprint**, from content and never from the address: class, command sequence with volatile tokens masked (IPs, hashes, random names, ports), credential set, download hosts and normalised paths, HTTP request and payload templates. The first sighting uploads; the same scenario uploads again only after 30 days. Repeats are counted and the representative capture's description is updated with "seen 412 times from 87 addresses since ...".
2. **Family**: class + services + command verbs (or request path set). Variants of one campaign that differ only in arguments share a family, and a family gets at most 3 uploads per 30 days.
3. **Daily cap** (20), of which scans, password sprays and probes share at most 8 (**probe cap**) so a morning of scanners cannot use up the day before a shell session arrives, plus one daily **baseline** sample so plain scanning is still represented.
4. **Ratio guard**: if uploads exceed 5% of sessions over the last 7 days, the collector raises its threshold by 20 points and logs a warning instead of flooding.

`flypaper stats` prints sessions seen vs uploaded, lifetime and per class, and every description carries the collector's totals.

New techniques are caught without anyone writing a rule first: HTTP request lines and POST bodies are read straight from the packets (so a PHP-to-shell probe is seen whether or not the honeypot understands it) and completed from the web honeypot's log when a body spans several segments, a request path, command or payload template never seen on this collector adds a **novelty bonus** to the score (not for scans and password sprays, whose only payload is the protocol handshake), `select.exploit_patterns` in the config takes extra regular expressions without a rebuild, and PcapHub's Suricata pass marks signatures the collector has never produced before.

Classes, lowest to highest score: `scan-only`, `ssh-bruteforce`, `login-bruteforce` (VNC, MSSQL, MySQL, FTP, RDP password sprays), `telnet-iot` (Telnet sprays, accepted logins and bot shells), `service-probe` (including protocol commands such as Redis INFO), `ssh-login-success`, `ssh-port-forward`, `commands-executed` (Cowrie shell only), `service-exploit-attempt` (Redis and friends with a known abuse pattern), `web-exploit-attempt`, `malware-download`.

Titles say what the attacker did, in the words a visitor would search for: `Telnet IoT bot as root:xc3511: enable, system, shell, +3 more`, `Web exploit attempt on :8080: PHPUnit eval-stdin RCE (CVE-2017-9841)`, `RDP probe on :3389, connection cookie "hello"`, `Port sweep: 443, 7443, 8443, 9443, 10443`. The collector, region and date are tags and the first line of the description. Descriptions are templated from the facts (attacker-supplied credentials, commands, defanged URLs, SHA-256 of downloads) and, once PcapHub has processed the capture, extended with the Suricata signatures that fired.

## Commands

```
flypaper run          service mode, a pass every 2 minutes
flypaper once         one pass
flypaper dry-run      one pass to the outbox, no upload
flypaper check        config, paths and PcapHub reachability
flypaper stats        sessions seen vs uploaded, per class
flypaper slice F.pcap print the sessions one pcap would produce
flypaper config       show the selection settings
flypaper config daily_cap=40 probe_cap=12
                      change settings in the config file (comments kept, result validated) and restart
flypaper upgrade      install the latest release (checksum verified) and restart the service
```

## Security notes

- Nothing of yours is on the honeypot except an upload-only key. Rotate it from PcapHub if the box is ever in doubt and rebuild from the installer.
- Low-interaction only: attackers get Cowrie's emulated shell, never a real one, so your VPS does not attack others. Check your provider's acceptable use policy; low-interaction honeypots are routinely fine.
- Management traffic (your SSH port, WireGuard) is excluded from every slice, both at capture (BPF) and in the collector. Connections the honeypot opens itself (updates, DNS) are dropped too.
- Uploads are private. Promote the good ones to a public collection by hand.
- The honeypot's own address is rewritten to a documentation address (192.0.2.x, 2001:db8::x) in every uploaded capture, headers and payload text alike, so a published capture does not tell scanners where the honeypot runs. Attacker addresses are kept. `capture.keep_local_ip: true` turns this off.
- A capture deleted on PcapHub is noticed within a day and its scenario is uploaded again on the next sighting.

## Licence

MIT. See `LICENSE`.
