# DPI Firewall

A real-time **Deep Packet Inspection firewall for Windows**. It sits inline on the network
path, inspects every packet as it passes through the kernel, works out which website or
application the traffic belongs to, and allows or blocks it according to your rules.

Unlike tools that analyse a saved `.pcap` capture after the fact, this intercepts **live
traffic**. Packets are held in the kernel until the engine returns a verdict, so a blocked
site genuinely fails to load.

```
Browser --> Windows TCP/IP stack --> WFP --> WinDivert driver
                                               |
                                               v
                                      +------------------+
                                      |   DPI Engine     |  parse -> inspect ->
                                      |     (Java)       |  classify -> evaluate
                                      +------------------+
                                               |
                                    +----------+----------+
                                    v                     v
                              re-inject (ALLOW)      drop + TCP RST (BLOCK)
```

---

## Table of Contents

1. [Features](#features)
2. [How It Works](#how-it-works)
3. [Background: DPI, Five-Tuples and SNI](#background-dpi-five-tuples-and-sni)
4. [Identifying Traffic](#identifying-traffic)
5. [The Rule Engine](#the-rule-engine)
6. [Quick Start](#quick-start)
7. [Project Structure](#project-structure)
8. [REST API](#rest-api)
9. [Tech Stack](#tech-stack)
10. [Troubleshooting](#troubleshooting)
11. [Known Limitations](#known-limitations)

---

## Features

**Live packet interception** — every IP packet on the machine passes through the engine via
the WinDivert kernel driver. Verdicts are returned synchronously, so nothing leaks through
while a decision is pending.

**Deep packet inspection** — identifies the destination hostname from:
- **TLS SNI** — the hostname sent in plaintext during the HTTPS handshake
- **DNS** — both queries and responses
- **HTTP Host header** — for plaintext HTTP

**TLS Client Hello reassembly** — modern Chrome and Edge send a post-quantum key share that
pushes the Client Hello past a single TCP segment, frequently landing the hostname in the
*second* segment. The engine reassembles the client byte stream so these are still
identified. Without this, most large sites are never detected at all.

**Domain-to-IP learning** — DNS answers and observed TLS handshakes are recorded, so traffic
can still be matched when the hostname is absent from the wire (Encrypted Client Hello,
resumed TLS sessions, pooled HTTP/2 connections).

**Instant connection teardown** — a blocked TCP connection is reset rather than silently
dropped, so the browser fails immediately instead of hanging for 20–30 seconds.

**Application classification** — maps hostnames to 25+ known applications (YouTube, Netflix,
Instagram, Discord, GitHub, …), including their CDN domains, so blocking `youtube.com` also
covers `googlevideo.com` and `ytimg.com`.

**Web dashboard** — React SPA served by the backend: live traffic feed over WebSocket, rule
management, statistics and packet logs.

**Persistence** — rules, logs, alerts and settings stored in SQLite and reloaded at startup.

---

## How It Works

### The journey of a packet

Every packet runs through [`PacketWorker.processPacket()`](dpi-service/src/main/java/com/bunde/pipeline/PacketWorker.java):

**1. Capture.** Two capture threads block on `WinDivertRecv()`. Each returns one packet plus
metadata (direction, interface). The packet is now *held* — removed from the network stack
until re-injected or dropped.

**2. Parse.** [`PacketParser`](dpi-service/src/main/java/com/bunde/parser/PacketParser.java)
walks the IPv4/IPv6 header, then the TCP/UDP/ICMP header, and records where the payload
begins. Loopback traffic (`127.x.x.x`, `::1`) is forwarded immediately so local services are
never disturbed.

**3. QUIC suppression.** UDP/443 is dropped. QUIC carries its Client Hello inside an
encrypted packet, so browsers are forced to fall back to TCP where the SNI is readable.

**4. Connection tracking.** The packet's five-tuple is looked up in a
[`ConnectionTracker`](dpi-service/src/main/java/com/bunde/engine/ConnectionTracker.java).
Both directions of a flow map to the same `Connection`. Once a connection is marked
`BLOCKED`, later packets are dropped on a fast path without re-inspection.

**5. Deep inspection.** If the hostname for this connection is not known yet, the engine
attempts SNI, DNS and HTTP Host extraction, then falls back to the learned IP-to-domain map.

**6. Rule evaluation.** [`RuleEngine.evaluate()`](dpi-service/src/main/java/com/bunde/engine/RuleEngine.java)
matches the packet against all enabled rules and returns a verdict. This runs for **every**
packet, with or without a hostname — address, port and protocol rules match on header fields
alone.

**7. Verdict.** `FORWARD` re-injects the packet with `WinDivertSend()`. `DROP` simply never
re-injects it. The first blocked packet of a TCP flow also triggers a RST to both endpoints.

**8. Record.** Statistics are updated, the event is logged asynchronously in batches, and the
packet is broadcast to connected dashboards over WebSocket.

### Concurrency

Two capture threads share a single WinDivert handle, and each processes its packet
synchronously in the capture loop. WinDivert holds intercepted packets in limbo until a
verdict is returned, so queuing them to a separate worker pool would only add latency to a
packet that is already paused inside the network stack.

The `RuleEngine` uses a `ReadWriteLock`: many packets are evaluated concurrently under a read
lock, while rule edits take an exclusive write lock and atomically swap in rebuilt lookup
tables.

---

## Background: DPI, Five-Tuples and SNI

### What is Deep Packet Inspection?

An ordinary firewall looks only at packet *headers* — source and destination addresses and
ports. DPI looks *inside* the payload, which is what allows a decision based on the actual
website being visited rather than just an IP address. It is the mechanism behind ISP-level
site blocking, corporate content filtering and parental controls.

### A packet's structure

Headers wrap around headers, like nesting dolls:

```
+------------------------------------------------------------+
| IP Header (20 bytes for IPv4, 40 for IPv6)                 |
| +--------------------------------------------------------+ |
| | TCP Header (20-60 bytes)                               | |
| | +----------------------------------------------------+ | |
| | | Payload - e.g. TLS Client Hello containing the SNI | | |
| | +----------------------------------------------------+ | |
| +--------------------------------------------------------+ |
+------------------------------------------------------------+
```

WinDivert delivers packets starting at the IP header — there is no Ethernet frame.

### The five-tuple

A connection is uniquely identified by five values:

| Field | Example | Meaning |
|-------|---------|---------|
| Source IP | `192.168.1.100` | Who is sending |
| Destination IP | `142.250.80.14` | Where it is going |
| Source port | `54321` | The sending application |
| Destination port | `443` | The service (443 = HTTPS) |
| Protocol | TCP (6) | TCP, UDP or ICMP |

All packets sharing a five-tuple belong to the same conversation. This matters because the
hostname appears in only *one* packet of a connection — the decision must then be remembered
and applied to every subsequent packet.

### What is SNI?

**Server Name Indication** is the reason HTTPS traffic can be identified at all. When a
browser opens `https://www.youtube.com`, the very first message of the TLS handshake — the
Client Hello — contains the hostname **in plaintext**, before encryption is negotiated. The
server needs it to know which certificate to present.

```
TLS Client Hello
|-- Client Version
|-- Random (32 bytes)
|-- Session ID
|-- Cipher Suites
+-- Extensions
    +-- server_name (type 0x0000)
        +-- "www.youtube.com"   <-- extracted here
```

So although the *content* of HTTPS is encrypted, the *destination* is not.

---

## Identifying Traffic

Hostnames are extracted in priority order, with a fallback chain for cases where the name
never appears on the wire.

### 1. TLS SNI, with reassembly

[`SniExtractor`](dpi-service/src/main/java/com/bunde/dpi/SniExtractor.java) parses the Client
Hello: it skips the record and handshake headers, the version, random, session ID, cipher
suites and compression methods, then walks the extension list looking for `server_name`.

The complication is size. A classic Client Hello fits in one TCP segment. Chrome and Edge now
offer a post-quantum key share (X25519MLKEM768) by default, producing a Client Hello of
~1700–2000 bytes — two segments. Browsers also randomise extension order, so the hostname
often lands in the second segment, which carries no TLS record header of its own and is
unparseable in isolation:

```
segment 1 (bytes    0..1460)  ->  no SNI  (extension list truncated)
segment 2 (bytes 1460..1714)  ->  no SNI  (no record header)
```

`Connection` therefore buffers the client's opening bytes (8 KB cap, validated against TCP
sequence numbers so retransmissions do not corrupt the stream) and re-parses the accumulated
data as each segment arrives.

### 2. DNS

[`DnsExtractor`](dpi-service/src/main/java/com/bunde/dpi/DnsExtractor.java) reads both
directions on port 53:

- **Queries** give the hostname being resolved, allowing a block before any connection opens.
- **Responses** give the A/AAAA records, recording which addresses serve that hostname.

Only the *answer* addresses are recorded — never the resolver's own address, which would
otherwise associate every later lookup with whichever hostname was asked for first.

### 3. HTTP Host header

For plaintext HTTP on port 80,
[`HttpHostExtractor`](dpi-service/src/main/java/com/bunde/dpi/HttpHostExtractor.java) reads
the `Host:` header directly.

### 4. IP-to-domain fallback

When none of the above yields a hostname,
[`DomainIpMapper`](dpi-service/src/main/java/com/bunde/dpi/DomainIpMapper.java) is consulted.
This catches the cases where the name is genuinely absent from the packet:

- **Encrypted Client Hello**, where the SNI itself is encrypted
- **Resumed TLS sessions**
- **Pooled HTTP/2 connections**, where one open connection serves many hostnames

### 5. Application classification

[`AppClassifier`](dpi-service/src/main/java/com/bunde/dpi/AppClassifier.java) maps hostnames
onto known applications, including their CDN domains — `googlevideo.com` and `ytimg.com` both
classify as `YOUTUBE`, `fbcdn.net` as `FACEBOOK`. A rule blocking `youtube.com` therefore also
covers the video and image CDNs that would otherwise let the page partially load.

---

## The Rule Engine

### Rule types

| Type | Matches | Example value |
|------|---------|---------------|
| `BLOCK_DOMAIN` / `ALLOW_DOMAIN` | Hostname, subdomains, `*` wildcards | `youtube.com`, `*.facebook.com` |
| `BLOCK_IP` / `ALLOW_IP` | A single address | `142.250.80.14` |
| `BLOCK_CIDR` / `ALLOW_CIDR` | An address range | `10.0.0.0/8` |
| `BLOCK_PORT` / `ALLOW_PORT` | Destination port | `8080` |
| `BLOCK_PROTOCOL` / `ALLOW_PROTOCOL` | Transport protocol | `TCP`, `UDP`, `ICMP` |
| `BLOCK_APP` / `ALLOW_APP` | Classified application | `YOUTUBE`, `NETFLIX` |

### Priority and exceptions

Rules carry a priority — **lower number wins**. ALLOW rules are evaluated ahead of BLOCK
rules, which makes "block a category, except one host" straightforward:

```
Priority  1 : ALLOW_DOMAIN  accounts.google.com    <- exception
Priority 10 : BLOCK_DOMAIN  *.google.com           <- broad block
(no match)  : default ALLOW                        <- everything else
```

The firewall is **default-allow**: traffic matching no rule passes. Only explicitly blocked
traffic is stopped.

### Matching performance

Rule evaluation runs on every packet, so it is split into two layers:

- **Fast path** — O(1) hash lookups against sets of exact addresses, hostnames, ports and
  applications. Covers the large majority of real rules.
- **Slow path** — linear scan for CIDR ranges and wildcard hostname patterns, evaluated in
  priority order, only reached when the fast path finds nothing.

Domain matching also walks the parent chain, so a rule on `youtube.com` matches
`m.youtube.com` and `www.youtube.com` without needing wildcards.

---

## Quick Start

### Prerequisites

- **Windows 10/11 (64-bit)**
- **JDK 17+**
- **Administrator privileges** — WinDivert installs a kernel driver and cannot run without them
- `WinDivert.dll` and `WinDivert64.sys` in the project root (both are included)

### Build

```powershell
cd dpi-service
.\gradlew shadowJar
```

Produces `dpi-service/build/libs/dpi-firewall-all.jar`, with the compiled dashboard bundled
inside it. Use `.\gradlew build` to also run the test suite.

To rebuild the dashboard after changing the UI:

```powershell
cd dpi-ui
npm install
npm run build
```

### Run

The simplest route — this self-elevates and sets the working directory correctly:

```powershell
.\run-firewall.ps1 -OpenDashboard
```

Or manually, from an **Administrator** PowerShell:

```powershell
cd D:\path\to\DPI
java -jar dpi-service\build\libs\dpi-firewall-all.jar --open-dashboard
```

Both details matter: the process must be **elevated**, and it must start from the **project
root**, because `WinDivert.dll` is resolved relative to the working directory.

Then open **http://localhost:9876**.

### Verify it is filtering

The startup banner should show:

```
  WFP Bridge:    Connected
  Packet Engine: Running (2 capture threads)
  Firewall:      ACTIVE
```

If it reports `OFFLINE` / `API-ONLY MODE`, the dashboard and API still work and rules still
save, but **no traffic is inspected**. The log prints the specific Windows error and its fix.

Every 10 seconds a diagnostic line is written:

```
[DIAG] total=48213, tcp=31002, udp=17211, quicDrop=2204,
       sniFound=124 (reassembled=98), dnsLearned=31, ipMapped=12
```

`sniFound` is the number to watch — if it stays at zero while you browse, hostnames are not
being identified and no domain rule can match.

### Block your first site

1. Dashboard → **Rules** → **Add Rule**
2. Type `Block Domain`, Action `Drop (BLOCK)`, Target `youtube.com`
3. Flush the DNS cache and use a **new tab** (an existing tab may reuse an open connection):

```powershell
ipconfig /flushdns
```

The site should fail immediately with a connection reset, and the log will show:

```
[FIREWALL BLOCK] 192.168.1.5:52104 -> 142.250.80.14:443 domain=www.youtube.com rule=Block YouTube
```

---

## Project Structure

```
DPI/
├── dpi-service/                     # Java backend
│   └── src/main/java/com/bunde/
│       ├── DpiFirewall.java         # Entry point, startup/shutdown sequence
│       ├── capture/                 # WinDivert interception
│       │   ├── WinDivertLibrary     #   JNA bindings to WinDivert.dll
│       │   ├── WinDivertCapture     #   Capture loop, verdicts, RST injection
│       │   └── WinDivertAddress     #   WINDIVERT_ADDRESS struct mapping
│       ├── parser/                  # IPv4/IPv6 + TCP/UDP/ICMP header parsing
│       ├── dpi/                     # Payload inspection
│       │   ├── SniExtractor         #   TLS Client Hello -> hostname
│       │   ├── DnsExtractor         #   DNS queries and A/AAAA answers
│       │   ├── HttpHostExtractor    #   HTTP Host header
│       │   ├── DomainIpMapper       #   Learned IP -> hostname cache
│       │   └── AppClassifier        #   Hostname -> application type
│       ├── engine/                  # Rules and connection state
│       │   ├── RuleEngine           #   Priority matching, fast/slow path
│       │   ├── ConnectionTracker    #   Five-tuple flow table
│       │   ├── Connection           #   Per-flow state + TLS reassembly buffer
│       │   └── CidrMatcher          #   Subnet matching
│       ├── pipeline/                # Orchestration
│       │   ├── PacketPipeline       #   Wires capture -> worker
│       │   └── PacketWorker         #   The full per-packet pipeline
│       ├── api/                     # Javalin REST + WebSocket
│       ├── database/                # SQLite repositories
│       ├── logging/                 # Async batched packet logger
│       └── stats/                   # Atomic counters, rate calculation
│
├── dpi-ui/                          # React dashboard
│   └── src/pages/
│       ├── DashboardPage.tsx        #   Live stats and charts
│       ├── RulesPage.tsx            #   Rule CRUD
│       └── TrafficPage.tsx          #   Live packet feed
│
├── WinDivert.dll                    # Native library (must stay in project root)
├── WinDivert64.sys                  # Kernel driver
├── run-firewall.ps1                 # Elevating launcher
└── dpifirewall.db                   # SQLite store (created on first run)
```

### Database

SQLite, created automatically at `dpifirewall.db` in the project root, WAL mode enabled:

| Table | Contents |
|-------|----------|
| `firewall_rules` | Rule definitions and hit counts |
| `packet_logs` | Allowed/blocked packet records |
| `alerts` | Dashboard notifications |
| `settings` | Runtime configuration |

---

## REST API

Base URL `http://localhost:9876`.

### Status

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/status` | Engine status and uptime |
| `POST` | `/api/firewall/start` | Start packet capture |
| `POST` | `/api/firewall/stop` | Stop packet capture |

### Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/rules` | List all rules by priority |
| `POST` | `/api/rules` | Create a rule |
| `PUT` | `/api/rules/{id}` | Update a rule |
| `DELETE` | `/api/rules/{id}` | Delete a rule |
| `PATCH` | `/api/rules/{id}/toggle` | Enable/disable a rule |

### Logs

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/logs` | Query packet logs |
| `DELETE` | `/api/logs` | Clear logs |
| `GET` | `/api/logs/export` | Export as CSV |

### Statistics

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/stats` | Counters and throughput |
| `GET` | `/api/stats/top-domains` | Most contacted domains |
| `GET` | `/api/stats/top-ips` | Most contacted addresses |
| `GET` | `/api/stats/top-apps` | Traffic by application |

### Settings and alerts

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/settings` | Read settings |
| `PUT` | `/api/settings/{key}` | Update a setting |
| `GET` | `/api/alerts` | List alerts |
| `POST` | `/api/alerts` | Create an alert |
| `PATCH` | `/api/alerts/{id}/read` | Mark one read |
| `POST` | `/api/alerts/read-all` | Mark all read |
| `DELETE` | `/api/alerts` | Clear alerts |

### WebSocket

`ws://localhost:9876/ws` streams live packet events (throttled), blocked-packet events
(unthrottled) and a statistics snapshot once per second.

### Creating a rule

```bash
curl -X POST http://localhost:9876/api/rules \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Block YouTube",
    "type": "BLOCK_DOMAIN",
    "action": "BLOCK",
    "value": "youtube.com",
    "priority": 100
  }'
```

---

## Tech Stack

**Backend**

| Component | Choice |
|-----------|--------|
| Language | Java 17 |
| Build | Gradle (wrapper included) + Shadow plugin |
| Packet capture | WinDivert 2.x via JNA 5.14 |
| Web server | Javalin 6.1.3 (REST + WebSocket) |
| Database | SQLite (xerial JDBC 3.45) |
| Logging | Logback 1.5 |
| Testing | JUnit 5 |

**Frontend**

| Component | Choice |
|-----------|--------|
| Framework | React 19 + TypeScript |
| Build | Vite |
| Styling | Tailwind CSS + shadcn/ui |
| Charts | Recharts |
| Routing | React Router 7 |

---

## Troubleshooting

### "WINDIVERT FAILED TO OPEN"

The log reports the Windows error code and what it means. The common ones:

| Error | Cause | Fix |
|-------|-------|-----|
| `5` | Not elevated | Run from an Administrator terminal |
| `2` | `WinDivert64.sys` missing | Both native files must be in the project root |
| `577` | Driver signature rejected | Secure Boot / test-signing policy is blocking the driver |
| `1275` | Driver blocked | Antivirus or a security policy blocked the driver |
| `654` / `1753` | Stale driver loaded | `sc delete WinDivert`, then reboot |

### A rule was added but the site still loads

- The browser may be reusing an **already-open connection** — try a new tab.
- The hostname may be **cached in DNS** — run `ipconfig /flushdns`.
- Check `sniFound` in the `[DIAG]` line. If it is zero, no hostnames are being identified.
- Confirm the banner says `Firewall: ACTIVE`, not `API-ONLY MODE`.

### Gradle: "Timeout waiting to lock journal cache"

An orphaned Gradle daemon is holding the cache lock:

```powershell
cd dpi-service
.\gradlew --stop
```

If a daemon survives, terminate the PID named in the error message.

---

## Known Limitations

**QUIC is disabled globally.** All UDP/443 is dropped while the firewall runs, regardless of
rules. This is deliberate — it forces browsers onto TCP where the SNI is readable — but it
means HTTP/3 will not work anywhere until the firewall is stopped.

**IP-based fallback can over-block.** Once DNS has taught the engine that a hostname lives at
an address, anything else sharing that address is blocked too. This is inherent to blocking by
address, and it is also what makes blocking work when the hostname is encrypted. Shared CDN
addresses are the usual place this shows up.

**Windows only.** WinDivert is a Windows kernel driver; there is no Linux or macOS path.

**No TLS interception.** The engine reads the plaintext handshake metadata only. It does not
terminate TLS or decrypt traffic, so payload contents are never visible — by design.

**Encrypted Client Hello.** When ECH is in use the hostname is genuinely encrypted, and
detection depends entirely on the DNS-learned IP mapping.

---
How to Run it
Easiest — the launcher I added:

Right-click run-firewall.ps1 → Run with PowerShell. It self-elevates (you'll get a UAC prompt), checks the WinDivert files, and starts from the correct directory.

Or from any PowerShell window:


cd D:\DPI
powershell -ExecutionPolicy Bypass -File .\run-firewall.ps1 -OpenDashboard
Manual equivalent — open PowerShell as Administrator (right-click → Run as administrator), then:


cd D:\DPI
java -jar dpi-service\build\libs\dpi-firewall-all.jar --open-dashboard

## License

Educational project. WinDivert is licensed separately under LGPLv3 / GPLv2 — see
[reqrypt.org/windivert.html](https://reqrypt.org/windivert.html).
