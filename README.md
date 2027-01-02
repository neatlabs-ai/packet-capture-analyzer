# NEATLABS™ Packet Capture Analyzer

**Drop in a packet capture. Get the findings that matter, what each one means, and what to do next.**

One Python file. Nothing to install. Nothing leaves your computer.

![Report for the built-in sample capture](docs/report.png)

## Start

You need Python 3.8 or newer.

```bash
git clone https://github.com/neatlabs-ai/packet-capture-analyzer
cd packet-capture-analyzer
python3 packet_capture_analyzer.py
```

On Windows, type `python` instead of `python3`.

The app opens in your browser. Drop in a `.pcap` or `.pcapng` file, or press **Try the sample capture**.

## What you get

Every finding has a plain-English reason it matters, a next step, and a Wireshark filter so you can check it yourself. Most also carry a MITRE ATT&CK technique.

| Area | What it looks for |
|---|---|
| Exposed logins | Passwords sent in the clear (FTP, HTTP, mail, LDAP and others), Telnet, default SNMP strings, Windows login hashes sent outside, NTLMv1 |
| Command and control | Regular check-ins to an outside address, machine-made domain names, JA3 fingerprints published for Tor, Trickbot and Emotet, ports malware often uses |
| Data leaving | Data hidden in DNS or ping, large one-sided uploads |
| Attacks in progress | Port scans, password guessing, SYN floods, ARP spoofing, LLMNR poisoning, movement between computers |
| Risky downloads | Programs fetched without encryption, scripting tools pulling files |
| Weak encryption | SSL 3, TLS 1.0 and 1.1, SMBv1 |
| Your own list | Any IP, domain, JA3 or JA4 in your watchlist |

The report also lists computers, conversations, DNS lookups, web requests, and encrypted connections with their JA4 fingerprint and whether they used post-quantum key exchange.

## Command line

```bash
python3 packet_capture_analyzer.py capture.pcap                  # summary + HTML report
python3 packet_capture_analyzer.py capture.pcap -r report.html   # choose the report name
python3 packet_capture_analyzer.py capture.pcap --json           # full results as JSON
python3 packet_capture_analyzer.py capture.pcap --csv out/ --stix iocs.json
python3 packet_capture_analyzer.py capture.pcap --watchlist bad.txt
python3 packet_capture_analyzer.py capture.pcap --fail-on high   # exit code 2, for scripts
sudo python3 packet_capture_analyzer.py --live eth0 --seconds 60 # needs tcpdump or Wireshark
python3 packet_capture_analyzer.py --demo                        # built-in sample
```

`--internal 198.51.100.0/24` treats a public range as your own network. `--help` lists everything.

## Your data

- The app listens only on your own computer, behind a one-time address.
- It makes no network requests. There are no lookups, accounts or telemetry.
- A capture dropped into the app is deleted once it has been analyzed.
- Passwords are hidden unless you ask for them with `--show-secrets`. Windows login hashes are never written out.

Reports still contain addresses, names and sites. Treat them as sensitive, and only capture networks you own or have permission to monitor.

## Limits

- It cannot read inside encrypted traffic. It works from who talked to whom, when, how much, and the handshake.
- Automated checks miss things and raise false alarms. Software that checks for updates on a timer can look like a beacon. Confirm before you block.
- Wi-Fi monitor-mode, USB and Bluetooth captures are not decoded.
- No findings does not prove a network is clean.

## Testing

```bash
python3 -m unittest discover -s tests
```

Before release, version 3 was also run over 980 public test captures from the [Zeek](https://github.com/zeek/zeek) and [Scapy](https://github.com/secdev/scapy) projects. It had no crashes, and rejected one file, which is empty. An 894,299-packet, 647 MB capture took 13 seconds and 115 MB of memory on the Linux test machine.

## What changed in version 3

Version 3 is a rewrite. It brings together this tool, [Packet Capture 2.0](https://github.com/neatlabs-ai/packet-capture-2.0) and the best ideas from [PCAP Bloodhound](https://github.com/neatlabs-ai/pcap-bloodhound).

- The desktop window is now a browser app, so it no longer needs Tk.
- The 0 to 100 risk score is gone. The report ranks findings instead.
- The JSON layout is new. Scripts that read version 1 JSON need updating. Version 1 command-line options still work.
- Packet Capture 2.0's hex viewer and display-filter box are not included. Use Wireshark for those; each finding gives you the filter.

## License

MIT. Made by Security 360, LLC DBA NEATLABS™, a Veteran-Owned Small Business. [neatlabs.ai](https://neatlabs.ai)
