# TunTunnel

[English](README.md) | [فارسی](README.fa.md)

**Version `3.5.7.4`** · Check after installation: `tuntunnel --version`

A Linux terminal tool for configuring tunnels, private network carriers, and comparing transport methods across two servers. The interactive interface uses a blue terminal theme.

![TunTunnel main menu](docs/menu.png)

*Main menu captured from the script. Host-specific details were redacted.*

**3.5.7.4**

**Quick Setup:** Enter any numbered row in the final benchmark table on the Iran server. The first four are highlights, not a selection limit. For example, enter `5` for the fifth row, review its transport and direction, set the tunnel name, ports and restart interval, then confirm. Paste the private setup link on the foreign server. `0` returns without creating a tunnel. If an older report lacks setup data for that row, run a new benchmark.

**Ranking:** `OK` rows come before `Partial`. Ultra Speed favors download. Balance Speed uses download, then stability. Gaming uses the lowest p95 ping, then stability. Balance keeps its previous scoring. A partial measurement does not confirm both directions.

The watchdog checks the path and tracks service RX/TX where supported. Monitoring starts automatically with each tunnel. Legacy units without probe mappings track traffic until their configuration is reapplied. Counters include protocol overhead. Idle traffic or latency alone does not trigger a restart. Optimize previews persistent host-wide network changes; apply separately on each endpoint. Original values: `/etc/tunnel-extra/backups/network-original.conf`. Pairing tries configured IPv4 paths before IPv6. Temporary GRE requires authenticated SSH and working GRE routing. Both endpoints should use the same release.

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Create a tunnel](#create-a-tunnel)
- [Supported Protocols & Transports (v3.5.7.4)](#supported-protocols--transports-v3574)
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

To select this release, open **Update TunTunnel**, choose **Manual version**, and enter `v3.5.7.4`. The command `tuntunnel update` follows the latest stable release instead. Run `tuntunnel --version` on both servers. Updating the launcher does not switch on BBRv3 or change a running tunnel's settings.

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

1. Install TunTunnel on both servers and open `tuntunnel` on the first server.
2. Choose **Install / Configure Tunnel** and select the server location.
3. Choose direct or reverse direction and a transport profile.
4. Enter the tunnel name. Select the Iran network by number or enter its IP manually. Enter the corresponding foreign IP, the tunnel port, protocol (`tcp`, `both`, or `udp` where supported), and mappings such as `443=443`.
5. Choose no private carrier, or configure GRE, GRETAP, VXLAN, or IPIP and the requested network settings. Optionally enable WebSocket CDN (`wss://host/path`) on native WS profiles or Proxy Protocol (`off`, `v2`, `v1`) to forward real client IPs to the backend.
6. Set **Auto-Restart** at the last step, then review and confirm the configuration. Only the Iran server generates a setup link. Keep it private.
7. On the foreign server, apply the setup link from **Install / Configure Tunnel** or with `tuntunnel link apply`.
8. Open **Tunnel Management** on each server and check status and health. Test the mapped service end to end.

A setup link can contain sensitive connection material. Never publish it or share it in a public issue.

## Supported Protocols & Transports (v3.5.7.4)

Choose from **121 transport entries** when creating a tunnel; the same catalog is what the benchmark tests.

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

1. Open **Find Best Tunnel Method** to view previous results or start a new benchmark. Choose **Iran Server** on the Iran host.
2. Leave the pairing listener running and copy its one-use key.
3. On **Foreign Server**, enter the Iran server IP/Domain and key. Review engine installation requests before approving.
4. Choose **Select Speed Profile** and concurrency (default 25, maximum 64, `--concurrency`). Select the foreign network by number or IP. TunTunnel matches the Iran route and checks both directions. Pairing fallback remains automatic; it does not select the test network.
5. Compare measured throughput and latency in both directions. Keep firewall and provider limitations in mind; unsupported or unavailable engines may be skipped.

Use the same TLS pairing port on both hosts. CLI options: `--pair-port` and `--pair-timeout`.

Use repeatable `--pair-via TYPE=HOST:PORT` (or the Foreign menu) to supply **already configured** carrier ingresses that forward a TCP stream to the same Iran TLS pairing listener. After TCP/TLS connection or handshake failure, try `reality`, `stealth`, `udp`, `xhttp`, `http`, `ws`, `tcpraw`, then `paqet`; repeated entries of the same type keep their supplied order (e.g. for different encryption configurations). The carrier is not created by the benchmark. The original certificate pin and one-use key still authenticate the listener, even over plain HTTP underlay; pin or authentication failures stop fallback. This does not change benchmark data addresses or transport directions. Example: `--pair-via ws=127.0.0.1:17401 --pair-via tcpraw=127.0.0.1:17402 --pair-via paqet=127.0.0.1:17403`, where those ports are local TCP listeners of the respective carrier clients, not the remote WebSocket or raw-packet endpoints.

Every selected transport has `stability_score` in JSON and a `STABILITY` column in the final display and saved text. Scores from 0 to 10 combine transfer completion, echo success and throughput consistency in this run. Failed tests score 0; unsupported or skipped tests have no score (`null` / `-`). The score is not an uptime estimate and does not change objective ranking.

The benchmark attempts to remove engines it installed for the test while preserving existing installations. Cleanup can fail after abrupt termination, power loss, or loss of remote connectivity: inspect both servers if interrupted. Other prerequisite packages may be installed through the system package manager and may persist.

The latest three benchmark text reports live in `/root/tuntunnel/`. From **Find Best Tunnel Method**, choose **Run New Benchmark** or open a saved result. The full catalog is printed before testing. The connection and speed progress views omit profiles that fail their connection check. Only measured results appear in the final table. JSON retains failures. The top four show throughput, p95 and stability beneath each name. On Iran, enter any final table row number, including partial results. Confirm the settings and paste the resulting link on the foreign host. Use 0 to go back.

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
