# TunTunnel

[English](README.md) | [فارسی](README.fa.md)

**Version `3.6.1.1`** · Check after installation: `tuntunnel --version`

A Linux terminal tool for configuring tunnels, private network carriers, and comparing transport methods across two servers. The interactive interface uses a blue terminal theme.

![TunTunnel main menu](docs/menu.png)

*Main menu captured from the script. Host-specific details were redacted.*

**3.6.1.1**

Benchmark scopes: run all profiles, one direction, or an entire engine group. BackPack is in Other; sing-box and Xray share one option.

**Quick Setup:** Use version 3.6.1.1 on both hosts. After a live paired benchmark, choose a row on Iran to install on both hosts over the existing TLS session. No link paste. `0` cancels. Review mappings before choosing. Saved reports are offline and still require manual link transfer.

**Ranking:** `OK` rows come before `Partial`. Ultra Speed favors download. Balance Speed uses download, then stability. Gaming uses the lowest p95 ping, then stability. Balance keeps its previous scoring. A partial measurement does not confirm both directions.

The watchdog checks the path and tracks service RX/TX where supported. Monitoring starts automatically with each tunnel. Legacy units without probe mappings track traffic until their configuration is reapplied. Counters include protocol overhead. Idle traffic or latency alone does not trigger a restart. Optimize previews persistent host-wide network changes; apply separately on each endpoint. Original values: `/etc/tunnel-extra/backups/network-original.conf`. Pairing tries configured IPv4 paths before IPv6. Temporary GRE requires authenticated SSH and working GRE routing. Both endpoints should use the same release.

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Create a tunnel](#create-a-tunnel)
- [Supported Protocols & Transports (v3.6.1.1)](#supported-protocols--transports-v3611)
- [Benchmark](#benchmark)
- [Management](#management)
- [Command-line reference](#command-line-reference)
- [Files and security](#files-and-security)
- [Troubleshooting](#troubleshooting)

## Main menu

| Option | Purpose |
| --- | --- |
| Find Best Tunnel Method | Compare available tunnel transports between two servers. |
| Install / Configure Tunnel | Create a tunnel or join using a setup link. |
| Spoof Tunnel Test | Test whether IP spoofing is feasible on this path (`TCP` & `ICMP`) and recommend the best transport and IP list. |
| Create Private Network | Create standalone networks using 18 methods; list and delete networks tracked by this script. |
| Tunnel Management | View and manage configured tunnels. |
| Update TunTunnel | Install the latest or a chosen release (`Latest stable version` / `Latest beta version` / `Manual version`) after SHA256 and syntax checks; keep settings and running tunnels unchanged. |
| Uninstall | Confirm removal of TunTunnel from this host after a verified local backup. |

Enter `00` at any menu prompt to return directly to the main menu. `0` goes back one step, exits at the top level, or disables auto-restart at the interval prompt.

### Install or verify this release

To select this release, open **Update TunTunnel**, choose **Manual version**, and enter `v3.6.1.1`. The command `tuntunnel update` follows the latest stable release instead. Run `tuntunnel --version` on both servers. Updating the launcher does not switch on BBRv3 or change a running tunnel's settings.

The release ZIP contains the launcher and source. `tuntunnel-linux-amd64` is the CLI, while `tuntunnel-core-linux-amd64` and `tuntunnel-core-linux-arm64` are transport engines, not replacements for the CLI. Check downloaded files against `SHA256SUMS` before running them.

### Per-tunnel TCP settings and memory

Open **Tunnel Management**, then **Manage Tunnels**. Select a tunnel, then **Optimize Tunnel**. Choose gaming, balance, balance-speed or ultra-speed. Review host-wide changes before confirming.

- `Unavailable on this kernel`: the socket did not report version 3. The name `bbr` alone is not proof. No kernel or system-wide TCP setting changes.
- `Already the system default`: new connections use it without a restart.
- `Try on this host`: confirm to restart only the selected local tunnel. Compare throughput and p95 latency on the same route under similar load. Choose `Restore engine default` to undo the change.

For plain TCP, the core can copy data directly through Linux. Framed streams reuse buffers. Single-engine bundles replace the launcher instead of keeping Python running. Generated Go service units use a soft `GOMEMLIMIT` target based on host RAM, engine count and recent heap data when available. This is not a cap on process memory or a speed guarantee.

### Private network management

Use 5 to list networks and 6 to delete a saved network. Options 7–20 are standalone only, not inline tunnel carriers: `sit`, `ip6gre`, `ip6gretap`, `ip6ip6`, `geneve`, `isatap`, `eoip`, `l2tp-ip`, `l2tp-udp`, `easytier`, `wireguard`, `ipip-fou`, `erspan`, `ip6erspan`.

Match subnet, ID and port on both hosts. WireGuard needs `wg`, EoIP needs `meoip`, EasyTier needs `easytier-core`, and FOU requires kernel support. Use absolute paths to owner-only (0600) key or secret files. Private addressing alone does not encrypt traffic.

- Options 1–4 create GRE, GRETAP, VXLAN, or IPIP networks (IPv4 endpoints required).
- **List Networks** shows saved names, types, interfaces, subnets, and whether each interface is present on this host.
- **Delete Network** asks for confirmation and removes only the selected local network. The peer host is unchanged. Networks used by configured tunnels cannot be deleted here.
- Applied networks are tracked under `/etc/tunnel-extra/networks/`. Networks created before tracking was added are not included; unrelated interfaces are never imported automatically.

## Requirements

### Uninstall

Type `UNINSTALL` when prompted. This stops TunTunnel services, removes tracked local interfaces, and removes its configuration, private engine directory, launcher and command aliases. The peer host and shared engines in `/usr/local/bin` are unchanged. A private archive is verified first under `/var/backups/tuntunnel/`; it contains credentials, so keep it secure. If backup or service shutdown fails, file removal is aborted. Interfaces created before network tracking was introduced cannot be identified automatically.

### Native Linux release

Download `tuntunnel-linux-amd64` and `SHA256SUMS` from [Releases](https://github.com/mahdiweb3/tuntunnel/releases/latest). This is a native x86-64 Linux ELF launcher embedding the same manager. It requires **Python 3**, glibc 2.34 or newer, and the normal system tools listed below; it is not a bundled Python runtime. The embedded code runs from memory, not `/tmp`.

```bash
sha256sum --ignore-missing -c SHA256SUMS
chmod 755 tuntunnel-linux-amd64
./tuntunnel-linux-amd64
```

To install this binary permanently, as root:

```bash
install -d -m 755 /usr/local/lib/tunnel-extra /usr/local/bin
install -m 755 tuntunnel-linux-amd64 /usr/local/lib/tunnel-extra/tunnel-extra.sh
ln -sfn /usr/local/lib/tunnel-extra/tunnel-extra.sh /usr/local/bin/tuntunnel
tuntunnel
```

The `.sh` filename is retained for compatibility with existing service paths; its contents may be either the Bash script or the ELF binary. Choose one installation method. Running the source installer later replaces the binary with the script.

Build and run regression checks from source:

```bash
python3 scripts/build_binary.py
python3 tests/test_networks.py
python3 tests/test_uninstall.py
python3 tests/test_update.py
```

Building needs GCC on Linux x86-64. All deletion and interface tests use sandbox paths and mocked service calls; tests do not uninstall a live server.

| Requirement | Details |
| --- | --- |
| Servers | Two Linux servers with network connectivity between them. |
| Privileges | Root for installation, network interfaces, and services. |
| System | `systemd`, `ip` from iproute2, Python 3, Bash, and OpenSSL. |
| Download | `curl` for the installer; outbound HTTPS for downloading engines. |
| Architecture | Engine download logic supports `x86_64` and `aarch64`. |
| Firewall | Permit the selected tunnel port and any mapped service ports; allow the selected carrier protocol if using an overlay. |

Engine availability depends on upstream releases and network access. GRE/IPIP and raw transports also require kernel and provider support.

## Installation

On **both** servers, run as root:

```bash
mkdir -p /usr/local/lib/tunnel-extra /usr/local/bin && curl -fsSL https://raw.githubusercontent.com/mahdiweb3/tuntunnel/main/tunnel-extra.sh -o /usr/local/lib/tunnel-extra/tunnel-extra.sh.new && bash -n /usr/local/lib/tunnel-extra/tunnel-extra.sh.new && chmod 755 /usr/local/lib/tunnel-extra/tunnel-extra.sh.new && mv -f /usr/local/lib/tunnel-extra/tunnel-extra.sh.new /usr/local/lib/tunnel-extra/tunnel-extra.sh && ln -sfn /usr/local/lib/tunnel-extra/tunnel-extra.sh /usr/local/bin/tuntunnel && /usr/local/bin/tuntunnel
```

The command downloads the script to its permanent location, checks Bash syntax, creates `/usr/local/bin/tuntunnel`, and opens the menu. On later runs:

```bash
tuntunnel
```

### Update an installed copy

The main menu shows the installed and available version next to **Update TunTunnel** when GitHub has a newer release. Updates are not installed automatically. Version tags accept any number of dot-separated numeric parts, with an optional `v` prefix.

Choose **Update TunTunnel** or run:

```bash
tuntunnel update
```

The updater checks the latest stable release on GitHub, downloads its ZIP and `SHA256SUMS`, validates Bash, embedded Python, and that the launcher version matches the release tag, backs up the installed launcher, and replaces it atomically. The updater preserves tunnel settings and engines. It may register a monitor or enable traffic counters without restarting the tunnel. Latest stable and latest beta never downgrade a newer build. Select **Latest beta version** or run `tuntunnel update --beta` to opt in. In the interactive menu, Manual version can install an older release. After installation, the selected version opens in the same terminal. A native installation becomes the equivalent source launcher and still requires Python 3. Versions that reject four-part release numbers (including v2.8.3) need the installation command above once.

Review downloaded scripts before running them as root. Only use a repository and branch you trust.

## Create a tunnel

```text
[2] Install / Configure Tunnel
└─ Server Location [2]
   ├─ [1] Iran Server
   │  ├─ Tunnel Direction [1]
   │  │  [1] Reverse (Foreign dials Iran) — 80 profiles
   │  │  [2] Direct (Iran dials Foreign) — 83 profiles
   │  ├─ Select Transport Method: number | ?N | n / p
   │  ├─ Tunnel name [main]
   │  ├─ Iran Server IP or network number
   │  ├─ Foreign Server IP
   │  ├─ Tunnel port [30443]
   │  ├─ Forwarded Protocol (when available)
   │  │  [1] TCP only   [2] TCP + UDP   [3] UDP only
   │  ├─ Port mappings [443=443]
   │  ├─ Transport-specific questions (see below)
   │  ├─ Proxy Protocol: [1] Off  [2] v2  [3] v1
   │  ├─ Auto-restart every N hours on dialing side [0]
   │  └─ Install → one private tuntunnel:// link
   └─ [2] Abroad / Foreign Server
      ├─ Setup Link (tuntunnel:// or TE1:)
      ├─ Local tunnel name [keep]
      └─ Install and start systemd service now? [y/N]
```

1. **Start on Iran.** Select `1` explicitly: Enter selects Foreign. Reverse means Foreign initiates the connection; Direct means Iran initiates it. Choose a profile by number. `?N` previews its full ID; `n` and `p` change pages. Use `0` for Back and `00` for Main Menu where shown.
2. **Addresses and ports.** Choose an active Iran address by number or type it. Enter a different foreign IP on the same reachable path. Create any private network separately first. The tunnel port connects the hosts. A mapping such as `443=443,2053=8443` sends Iran entry port 2053 to port 8443 on the foreign host. Check exposure: entries bind to `0.0.0.0`, targets default to `127.0.0.1`.
3. **Protocol.** TunTunnel Core defaults to TCP. Other selectable profiles default to TCP + UDP. Split-XHTTP uses TCP without asking. The wizard uses pool `48` and `balance-speed`.
4. **Conditional questions.** Only the selected profile’s fields appear:
   - Core WebSocket: use a CDN? Default No. If Yes, enter the WebSocket URL.
   - Split-XHTTP: choose Reality or HTTP/2 TLS, then download IP/domain, TLS name (defaults to that address) and port (first entry port).
   - Native: IPIP is automatic. No Proxy Protocol or restart question.
   - Spoof-WG: IPv4 only. The optional feasibility check has its own pairing and list prompts. The form then asks for outbound and return transport, address list, source port and private WireGuard subnet. Use only authorized networks.
5. **Before installation.** Proxy Protocol is offered for non-native TCP or mixed traffic. Keep it Off unless the destination accepts the header. Non-native profiles ask for `0` (off) or `1–168` hours on the dialing side. A new name installs immediately. An existing name triggers the service confirmation; decline to avoid replacing it.
6. **Finish on Foreign.** Transfer Iran’s single setup link privately. Select `2`, paste it, keep or change the local name, then confirm with `y` (Enter cancels). Alternatively paste the link at location, direction or transport selection to skip renaming. Foreign does not generate a second link. Check both sides in **Tunnel Management** and test the mapped service from a client.

A setup link can contain sensitive connection material. Never publish it or share it in a public issue.

## Supported Protocols & Transports (v3.6.1.1)

Choose from **163 transport entries** when creating a tunnel; the same catalog is what the benchmark tests.

Extended profiles (both directions): GOST `wt h3 h3-masque ssh phts h2c mtcp mtls mws mwss ohttp ohttps otls utls`, plus `anytls snell naive-h2 naive-h3 ssh-ws masque-udp masque-ip`. WT and OHTTPS require the patched GOST build (`sh scripts/build_extended.sh` on both hosts from the source tree). Naive requires a glibc sing-box build with Naive outbound. For UDP framing, recreate the pair with matching versions on both ends.

TunTunnel supports **Direct** (Iran → Abroad) and **Reverse** (Abroad → Iran) setups. Reverse-only engines (Rathole, BackPack) run in Direct mode via the supervised `tuntunnel-core` bridge.

| Engine | Protocols & Transports | Direction | Notes |
| --- | --- | --- | --- |
| **TunTunnel Core (`tt-*`)** | `tt-tcp`, `tt-tcpraw`, `tt-tcpmux`, `tt-ws`, `tt-wss`, `tt-wsmux`, `tt-wssmux` (and `tt-reverse-*`) | Direct & Reverse | Unencrypted TCP and WS variants, with TLS on WSS. Supports TCP/UDP/`both`, WebSocket CDN (`--cdn wss://HOST/PATH`), and optional Proxy Protocol (`v1`/`v2`). |
| **HTTPMux** | `tt-httpmux`, `tt-reverse-httpmux` | Direct & Reverse | Multiplexed TCP without TLS. |
| **HTTPSMux** | `tt-httpsmux`, `tt-reverse-httpsmux` | Direct & Reverse | Multiplexed TCP over TLS with certificate pinning. |
| **Quantum** | `tt-quantum`, `tt-reverse-quantum` | Direct & Reverse | Framed, multiplexed TCP over TLS with certificate pinning; not QUIC. |
| **Kariz / PCAP** | `tt-pcap`, `tt-reverse-pcap` | Direct & Reverse | Paqet (KCP over raw TCP); requires IPv4 and raw-packet access. |
| **TunTunnel Core / TUN** | `tt-tun`, `tt-reverse-tun` | Direct & Reverse | Layer 3 interface, not a regular port forward. Use the peer’s TUN IP. Requires `/dev/net/tun` and `CAP_NET_ADMIN`. `--tun-encap tcpraw` is default and unencrypted; `ipx-icmp` is experimental, IPv4 only, and not a secure channel. |
| **Zero-DL Resilient Split-XHTTP** | `split-xhttp` (uplink: `reality` / `h2tls` / `carrier`; direct Foreign download) | Direct | Asymmetric XHTTP Split-Path relay: upload via Iran, download directly from Foreign; anti-DPI `404` filter, jittered H2 rotation, `tuntunnel share`, the benchmark measures upload using tuntunnel-core and checks the foreign listener; it does not measure end-user download speed. |
| **Spoof (`spoof-wg`)** | `spoof-wg` (send/recv `tcp`/`udp`/`icmp` over WireGuard) | Direct | `ParsaKSH/spoof-tunnel` + auto WireGuard; includes feasibility tester (`spoof-test`), editable IP list (`spoof-ips`), and benchmark entry. Requires IPv4, root/`CAP_NET_RAW`, `wireguard-tools`. |
| **sing-box** | `tcp-tls`, `smux-tls`, `yamux-tls`, `h2mux-tls`, `wss`, `wss-smux`, `grpc-tls`, `h2-tls`, `httpupgrade-tls`, `quic-tls`, `tuic-tls`, `tuic-udp`, `hysteria2-udp`, `vless-reality`, `shadowtls-v3` | Direct & Reverse | Full modern stack over TLS 1.3, QUIC/TUIC/Hysteria2, ShadowTLS v3, and REALITY. |
| **Pango (sing-box)** | `pango-tcp`, `pango-ws`, `pango-tls`, `pango-grpc` | Direct & Reverse | Pangolin-compatible stream tunnels over TLS 1.3, `smux` WS/HTTPUpgrade, and gRPC. |
| **Xray** | `reality-grpc`, `reality-xhttp`, `xhttp-tls`, `xray-wss`, `xray-grpc`, `mkcp-chacha`, `mkcp-aes` | Direct & Reverse | Xray REALITY (gRPC/XHTTP), XHTTP/SplitHTTP, WS, gRPC, and mKCP transports. |
| **GOST v3** | `gost-relay-{tls,ws,wss,kcp,quic,grpc,h2,pht}`, `gost-reverse-{tls,ws,wss,kcp,quic,grpc,h2,pht}` | Direct & Reverse | 16 relay and reverse proxy transports across TCP, UDP, HTTP/2, gRPC, QUIC, KCP, and PHT. |
| **Rathole** | `rathole-{tcp,noise,tls,ws}`, `rathole-direct-{tcp,noise,tls,ws}` | Direct & Reverse | Noise/TLS encryption with low memory overhead. Direct mode bridged by `tuntunnel-core`. |
| **Kariz** | `kariz-{quic,kcp,paqet}`, `kariz-reverse-{quic,kcp,paqet}` | Direct & Reverse | `paqet` sends KCP over raw TCP (`IPPROTO_TCP`); requires IPv4 & root/`CAP_NET_RAW`. |
| **BackPack** | `bp-direct-faketcp`, `bp-direct-kcp`, `tcp-stealth`, `bp-quic`, `faketcp-aes`, `faketcp-pck`, `kcp-aes`, `icmp-aes` | Direct & Reverse | Raw transports (FakeTCP/ICMP/Stealth) plus QUIC/KCP. Direct mode bridged by `tuntunnel-core`. |
| **Native Kernel** | `native-ipip` | Direct | Linux kernel IP-in-IP encapsulation (zero userspace overhead; requires IPv4 & `iptables`). |
| **Private Overlays** | `GRE`, `GRETAP` (L2/ARP), `VXLAN`, `IPIP` | Bidirectional | Standalone in **Create Private Network** or as a carrier beneath tunnels. |

> **Configuration notes:**
> - **Setup Link Rule:** Only the Iran server generates a `tuntunnel://` setup link. The foreign server applies it (`link apply`).
> - **Optional Proxy Protocol:** `--proxy-protocol off|v1|v2` forwards real client IPs on TCP streams for all non-native transports.

## Benchmark

Run the same version on both hosts. Start on Iran, then repeat **Run New Benchmark** on Foreign. Choose the same scope. If one side chooses **All**, the other selection applies. Two different restricted scopes stop the run. Counts refer to profiles, not unique protocols. Option 4 runs sing-box (46) and Xray (14) together. Option 7 runs BackPack (12), Kariz (8), Rathole (8), Native (1) and Spoof (1) together. Neither opens another direction menu.

```text
[1] Find Best Tunnel Method
├─ [1] Run New Benchmark
│  └─ Select Benchmark Scope [1]
│     [1] All transports (163)
│     [2] Reverse only (80)
│     [3] Direct only (83)
│     [4] sing-box + Xray (60)
│     [5] GOST (44)
│     [6] TunTunnel Core (29)
│     [7] Other engines (30)
│     [0] Back   [00] Main Menu
└─ [2–4] Saved #1–3 (if available)

[1] Iran Server: Generate key & wait
[2] Foreign Server: Run benchmark
    ├─ Iran server IP/Domain
    ├─ One-use key from Iran
    ├─ Iran SSH alias for temporary GRE (fallback only)
    ├─ Tunnel Cores & Benchmark Prerequisites (automatic)
    ├─ Select Speed Profile [4]
    │  [1] Gaming         [2] Ultra speed
    │  [3] Balance speed  [4] Balance
    ├─ Parallel transports [25] (1–64)
    ├─ Abroad network/IP [1]
    ├─ Connection checks → Speed tests → Ranking → JSON + TXT
    └─ Remove benchmark-only binaries and cache on both servers? [y/N]

Iran: Quick Setup | Transport # [1-N] | [0] Back
```

1. **Iran:** choose `Iran Server`. Leave the listener open (TCP `47321` by default). Copy the one-use key privately. `Ctrl+C` stops the listener.
2. **Foreign:** choose `Foreign Server`, enter Iran’s address and key. `0` backs out. Only the temporary GRE fallback asks for an SSH alias. Missing test tools are staged automatically.
3. **Ranking:** Gaming favors low p95 RTT, Ultra speed favors download, Balance speed breaks download ties by stability, and Balance favors consistent, complete transfers, then low p95 RTT. Enter accepts profile 4. Choose parallelism, then the foreign network by number or IP. The Iran route is matched automatically.
4. **Results:** connection direction is not payload direction. Reachable profiles proceed to speed tests. Review `OK` and `Partial` separately. Split-XHTTP’s foreign-only download is not an inter-host measurement. Cleanup appears only when test files exist; Enter keeps them.
5. **Live Quick Setup:** if ranked rows exist, check the displayed mappings before choosing on Iran. A number installs on both hosts over the active session, without a link or another prompt. Defaults: generated name, `30443`, `443=443`, restart off. `0` skips installation.
6. **Saved results:** up to three reports appear. With setup data on Iran, select a row, name, tunnel port, mappings and restart interval (except Native). Defaults come from the report where available. Transfer the resulting private link manually. Foreign does not start setup from a saved row.

Use the same TLS pairing port on both hosts. CLI options: `--pair-port` and `--pair-timeout`.

Use repeatable `--pair-via TYPE=HOST:PORT` to supply **already configured** carrier ingresses that forward a TCP stream to the same Iran TLS pairing listener. After TCP/TLS connection or handshake failure, try `reality`, `stealth`, `udp`, `xhttp`, `http`, `ws`, `tcpraw`, then `paqet`; repeated entries of the same type keep their supplied order (e.g. for different encryption configurations). The carrier is not created by the benchmark. The original certificate pin and one-use key still authenticate the listener, even over plain HTTP underlay; pin or authentication failures stop fallback. This does not change benchmark data addresses or transport directions. Example: `--pair-via ws=127.0.0.1:17401 --pair-via tcpraw=127.0.0.1:17402 --pair-via paqet=127.0.0.1:17403`, where those ports are local TCP listeners of the respective carrier clients, not the remote WebSocket or raw-packet endpoints.

Every selected transport has `stability_score` in JSON and a `STABILITY` column in the final display and saved text. Scores from 0 to 10 combine transfer completion, echo success and throughput consistency in this run. Failed tests score 0; unsupported or skipped tests have no score (`null` / `-`). The score is not an uptime estimate.

If benchmark binaries are available, the foreign console offers to remove them from both benchmark caches. Existing system installations are not removed.

The last three reports are in `~/tuntunnel/`. Live rows refill as failed transports drop out. Additional tables and the complete ranked results follow.

OK rows precede partial rows. Within each group, **Gaming** ranks by lowest p95 RTT, then highest stability score; **Ultra speed** by highest download; **Balance speed** by highest download, then highest stability score; **Balance**: highest completion rate and lowest throughput variation, then lowest p95 RTT. RTT under load is preferred when available. A one-way result can rank in speed profiles. Split-XHTTP download (`AB`) measures HTTPS throughput locally at the foreign exit, without Iran. It does not count as inter-host download and does not affect ranking.

## Management

### Where to find each control

- **Tunnel Management:** Manage Tunnels, Optimize Tunnel, Tunnel Metrics & Traffic Analysis, Restart All and Health Check (All Tunnels). To see all statuses, run `tuntunnel status`. Auto Refresh is now CLI-only. Removing the menu entry does not cancel an existing timer; use `tuntunnel auto-refresh --off` to disable it.
- **Manage Tunnels → select a tunnel:** Edit Tunnel, View Tunnel Info, Optimize Tunnel, Logs, Health Check, Status and Delete Tunnel. Switch to Best Transport appears for a compatible benchmark. Spoof IP management and Split-XHTTP sharing appear only for the corresponding transport.
- **Edit Tunnel:** forwarded ports and protocol, tunnel port, transport, server IPs, pool, optional Proxy Protocol, Auto-Restart on eligible clients, Save & Apply Changes, Start, Stop and Restart. Direction is no longer an independent edit option. Service actions use saved settings, not pending edits.

Monitoring follows the tunnel automatically. A manual stop also stops its monitor. On both hosts, open the updated manager to register older services. Traffic-only monitoring on legacy units cannot verify the path until probe mappings are installed.

| Task | Menu / command |
| --- | --- |
| List tunnels | `tuntunnel list` |
| Status | `tuntunnel status` or `tuntunnel status NAME` |
| Health / metrics | `tuntunnel health NAME` / `tuntunnel metrics NAME` |
| Logs | `tuntunnel logs NAME` |
| Start / stop / restart | `tuntunnel start NAME`, `tuntunnel stop NAME`, `tuntunnel restart NAME` |
| Remove a tunnel | `tuntunnel remove NAME` |
| Help | `tuntunnel --help` or `tuntunnel create --help` |

Removing a tunnel changes service and network configuration. Back up its configuration before removal.

Creation and benchmark show both server addresses separately from the GRE (or other overlay) IPs. **Optimize Tunnel** applies measured parameters for the current transport and direction when available; otherwise it offers a labeled preset without changing the pool. **Switch to Best Transport** requires a saved benchmark matching the ordered server IPs and the tunnel path. Rerun older overlay benchmarks without outer addresses. Coordinate transport changes on both hosts. Optimize each host separately; a temporary interruption is possible. New standalone private networks get a boot service.

Use `tuntunnel edit NAME --restart-hours N` to schedule restarts on the dialing side only (0 disables, 1–168 hours). Use matching versions on both hosts. Select a tunnel for Logs, Health Check and Status. Start, stop and restart are under **Edit Tunnel**. An active service alone does not prove traffic can pass.

## Command-line reference

| Command | Description |
| --- | --- |
| `create` | Create a tunnel pair and setup code (`--profile` / `--mode`, `--proxy-protocol off\|v1\|v2`, `--cdn`, `--spoof-ips`, `--download-address`, `--restart-hours`, `--tun-encap`). Supports `--dry-run`. |
| `join` | Join a tunnel using `--code`. Supports `--dry-run`. |
| `link apply` | Apply a `tuntunnel://` setup link. |
| `share` | Generate ready-to-import `vless://` XHTTP client link with `downloadSettings` for `split-xhttp`. |
| `spoof-test` | Pair Iran & Foreign to test IP spoofing feasibility (`TCP` & `ICMP`) and recommend best route + IPs. |
| `spoof-ips` | Manage spoof IP list (`list`, `add`, `remove`, `set`, `reset`) for a `spoof-wg` tunnel. |
| `edit` | Change an existing tunnel (including `--proxy-protocol`). Supports `--dry-run`. |
| `auto-refresh` | Configure or disable a restart timer. |
| `list`, `status`, `health`, `metrics`, `logs`, `test` | Inspect tunnels and connectivity. |
| `start`, `stop`, `restart`, `restart-all`, `remove` | Manage services. |
| `code` | Show setup code for a configured tunnel; treat as secret. |
| `link-up`, `link-down` | Manage a configured private carrier interface. |

Example: preview a configuration without applying it:

```bash
tuntunnel create --name demo --profile tcp-tls --iran-ip 192.0.2.1 --abroad-ip 192.0.2.2 --maps 443=443 --dry-run
```

Replace documentation-only IP addresses with real reachable addresses before deploying. Use command help to review all options.

## Files and security

| Path | Purpose |
| --- | --- |
| `/usr/local/lib/tunnel-extra/tunnel-extra.sh` | Installed manager. |
| `/usr/local/bin/tuntunnel` | Command symlink. |
| `/etc/tunnel-extra` | Tunnel configuration and sensitive material. |
| `/opt/tunnel-extra/bin` | Downloaded engine binaries. |
| `/etc/systemd/system` | Generated systemd units. |

Do not upload `/etc/tunnel-extra`, credentials, generated setup links, private keys, server logs, or live configuration to GitHub. Restrict listener ports to trusted peers where possible. This package does not include private keys or prebuilt engine binaries.

## Troubleshooting

- **Command not found:** Check `/usr/local/bin` is in `PATH` and rerun the installer as root.
- **Download failure:** Check DNS, outbound HTTPS, GitHub access, CPU architecture, and upstream release availability.
- **Tunnel not connecting:** Check both service statuses and logs, selected direction, server addresses, listening ports, and firewalls.
- **Carrier does not come up:** Verify kernel modules, protocol support, firewall rules, and provider network policy on both hosts.
- **Benchmark interrupted:** Check both hosts for remaining test processes and temporary engine files before retrying.
- **Help:** Run `tuntunnel --help` or `tuntunnel COMMAND --help`.

## License

No license is included. Add a license only if you own or have permission to license the distributed code; external tunnel engines have their own licenses.