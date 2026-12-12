# Snort IDS and Wireshark PCAP Analysis

Network intrusion analysis of 11 packet captures using Snort 2.9.7.0 and Wireshark: triaging IDS alerts, confirming them at the packet level, finding an attack Snort missed, and writing custom detection rules.

Completed for COMP 447 at Loyola University Chicago, Fall 2026 (Project 3, "The Network Analyst").

## Tools and setup

- **Snort 2.9.7.0** on the SEED Ubuntu VM, run offline against each capture:
  ```
  snort -c ./snort.conf -A full -k none -l ./myLogs/ -r <capture>.pcap
  ```
- **Wireshark** for Capture File Properties, Conversations, display filters and Follow TCP Stream
- **Configuration fixes:** repointed the `dynamicpreprocessor`, `dynamicengine` and `dynamicdetection` paths in `snort.conf` to where the Ubuntu package installs them. Also loaded the sfportscan preprocessor rules (GID 122) so port-scan alerts would print. Validated with `snort -T -c ./snort.conf`.

## Findings

| Capture | Snort alert | What the traffic shows |
|---|---|---|
| capture-01 | `122:5` TCP Filtered Portscan | 10.0.23.109 sent 1,000 SYN-only probes to 80.237.98.132 across 575 random ports in about 39 s. No replies came back, so the ports were filtered. |
| capture-02 | `122:21` UDP Filtered Portscan | 10.0.32.25 sent 1,000 UDP probes from fixed source port 10126 to 588 scattered destination ports. No replies came back. |
| capture-05 | `1:270` DOS Teardrop attack | Two UDP fragments from 10.1.1.1 to 129.111.30.27 with IP ID 242. The second fragment (offset 24) overlaps bytes 0–35 of the first, and Wireshark flags `BAD UDP LENGTH`. |
| capture-06 | `1:537` SMB IPC$ access | An anonymous SMB session to `\\*SMBSERVER\IPC$` opens `\pipe\browser`, then writes a 25-byte DCE/RPC message **one byte per packet** (about 8,000 writes in 32 s). That pattern hides the payload from signature matching and ties up server resources. |
| capture-07 | **None** (missed) | A client downloads `evil1.hlp`, a 14,446-byte Windows Help file containing a macro with an oversized argument, `SPC(14811135)`, and trailing `AAAA…aabbbbbbbbcccc` filler. This looks like a crafted file that probes for a buffer overflow. Catching it would need a rule on the `.hlp` request or the macro content. |

capture-04 raised no alerts, so it was not analyzed further.

## Custom detection rules

Full rule text is in [`rules/proj3.rules`](rules/proj3.rules).

| SID | Detects | Technique |
|---|---|---|
| 10005450 | TFTP write request for `rfc1350.txt` | Matches TFTP opcode `00 02` at offset 0, plus the filename |
| 10005451 | Reverse shell over port 53 | Looks for a Windows `C:\>` prompt coming from the DNS port |
| 10005452 | RADIUS Access-Accept for user `steve` | Matches code `02` in the first byte, plus the username |
| 10005453 | Kaspersky update, step 1 | Sets flowbit `kav.klb` on `RETR avp.klb`, with `noalert` |
| 10005454 | Kaspersky update, step 2 | Alerts on `RETR avp.set` only if `kav.klb` is already set in the same flow |

The last two rules use **flowbits** to detect a sequence of events rather than a single packet. That cuts down false positives from someone fetching only one of the two files.

All four alerting rules fired on their target captures (capture-08 through capture-11).

## Screenshots

**TCP port scan alert (capture-01)**
![TCP portscan](screenshots/01-tcp-portscan-alert.png)

**Teardrop alert and overlapping fragment (capture-05)**
![Teardrop alert](screenshots/02-teardrop-alert.png)
![Overlapping fragment](screenshots/03-teardrop-overlapping-fragment.png)

**Anonymous IPC$ connection and one-byte pipe writes (capture-06)**
![SMB IPC$](screenshots/04-smb-anonymous-ipc.png)
![One-byte writes](screenshots/05-smb-one-byte-pipe-writes.png)

**Custom rules and a matching alert**
![Rules](screenshots/06-custom-rules.png)
![Reverse shell alert](screenshots/07-reverse-shell-dns-alert.png)

## Takeaways

- An IDS alert is where an investigation starts. Each alert here was confirmed, or explained, in Wireshark before drawing a conclusion.
- Default rules miss things. capture-07 contained a likely malicious file and produced no alert.
- Evasion can be as simple as splitting a payload into one-byte writes. Volume and timing patterns can reveal what content matching misses.

## Files

- `rules/proj3.rules`: custom Snort rules
- `report.pdf`: full write-up with all screenshots
- `screenshots/`: selected evidence

The packet captures are course-provided and are not included.

## Disclaimer

Academic coursework, performed offline against provided captures.
