# Network Packet Analyser & Monitor

A lightweight **C++17** command-line tool that simulates network packet capture, TCP connection tracking, protocol statistics, and real-time security threat detection — built to demonstrate systems programming and networking protocol knowledge.

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | C++17 |
| Protocols | TCP/IP, UDP, ICMP, DNS |
| Concepts | TCP 3-Way Handshake, State Machine, Threat Detection |
| Build | Makefile / g++ |
| Testing | Custom Unit Test Framework (no dependencies) |

---

## Features

- **Packet Capture Simulation** — Ingests packets with src/dst IP, protocol, port, size, flag
- **TCP State Machine** — Tracks full TCP lifecycle: `SYN_SENT → SYN_RECEIVED → ESTABLISHED → FIN_WAIT → RESET`
- **Protocol Statistics** — Breakdown by TCP/UDP/ICMP with packet count, byte totals, percentage
- **Active Connection Tracking** — Per-connection packet count and byte total
- **Security Threat Detection:**
  - 🔴 **SYN Flood** — Detects excessive SYN packets from same source (threshold: 5)
  - 🟡 **Port Scan** — Detects multi-port probing from same IP
  - 🟢 **Large Packet Anomaly** — Flags packets over 1400 bytes
- **Protocol Filtering** — Filter captured packets by protocol
- **Unit Tests** — 7 built-in unit tests covering packet validation, connection keys, protocol checks, and threat thresholds

---

## Build & Run

```bash
# Clone
git clone https://github.com/Bhagyasrimaddisetty/network-packet-analyser.git
cd network-packet-analyser

# Build
make

# Run
./network_monitor
```

No external libraries needed — pure C++17 standard library only.

---

## Sample Output

```
╔═════════════════════════════════════════════════╗
║   Network Packet Analyser & Monitor  v1.0       ║
╚═════════════════════════════════════════════════╝

  CAPTURE  [PKT#001] 192.168.1.10     -> 203.0.113.5     | TCP   | Port: 80    |    60 B | SYN
  CAPTURE  [PKT#002] 203.0.113.5      -> 192.168.1.10    | TCP   | Port: 52000 |    60 B | SYN-ACK
  ...

NETWORK TRAFFIC STATISTICS
  Total Packets : 24
  Protocol Breakdown:
    TCP    | Packets: 18 | Bytes: 5420 | 75.0%
    UDP    | Packets:  4 | Bytes:  400 | 16.7%
    ICMP   | Packets:  2 | Bytes:  168 |  8.3%

SECURITY THREAT ALERTS
  [HIGH] SYN FLOOD   | SRC: 10.0.0.99   | Excessive SYN packets (7 SYNs)
  [MED ] PORT SCAN   | SRC: 172.16.0.55 | Multiple port probes (6 ports)
  [LOW ] LARGE PACKET| SRC: 10.0.0.50   | Oversized packet: 1480 bytes

UNIT TESTS
  [PASS] Packet fields set correctly
  [PASS] Packet protocol is TCP
  [PASS] Packet size in valid range
  [PASS] Connection key format correct
  [PASS] Protocol validation passes for TCP
  [PASS] Protocol validation fails for unknown
  [PASS] SYN flood detected above threshold
  Results: 7 passed, 0 failed.
```

---

## Networking Concepts Demonstrated

- **TCP/IP Stack** — IP addressing, port-based communication
- **TCP 3-Way Handshake** — SYN → SYN-ACK → ACK state transitions
- **UDP & ICMP** — Connectionless and diagnostic protocol handling
- **SYN Flood Attack** — DoS detection via SYN rate limiting
- **Port Scanning** — Intrusion detection via multi-port probe analysis

---

## Author

**Maddisetty Bhagya Sri**  
B.Tech CSE (AI/ML) — Mohan Babu University  
[LinkedIn](#) | [GitHub](https://github.com/Bhagyasrimaddisetty)
