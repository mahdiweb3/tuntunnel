#!/bin/sh
# Run as root: unshare -n -m --propagation private sh test_bench_pair.sh [bench flags]
set -eu
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
mount -t tmpfs tmpfs /run/netns
ip netns add tt-ir
ip netns add tt-ab
scratch=$(mktemp -d)
report=${TT_TEST_REPORT:-$scratch/report.json}
trap 'ip netns pids tt-ir | xargs -r kill; ip netns pids tt-ab | xargs -r kill; ip netns del tt-ir; ip netns del tt-ab; rm -rf "$scratch"' EXIT
ip link add tt-ir netns tt-ir type veth peer name tt-ab netns tt-ab
ip -n tt-ir link set tt-ir up
ip -n tt-ab link set tt-ab up
for side in ir ab; do
    addr=11.74.8.1
    [ "$side" = ir ] || addr=11.74.8.2
    ip -n "tt-$side" link set lo up
    if [ "$side" = ab ] && [ "${TT_TEST_AUTO:-0}" = 1 ]; then
        ip -n tt-ab addr add 11.74.8.3/24 dev tt-ab
        ip netns exec tt-ir iptables -A INPUT -s 11.74.8.3 -j DROP
        ip netns exec tt-ir iptables -A OUTPUT -d 11.74.8.3 -j DROP
    fi
    ip -n "tt-$side" addr add "$addr/24" dev "tt-$side"
done
if [ "${TT_TEST_AUTO:-0}" = 1 ]; then
    ip -n tt-ab route replace 11.74.8.0/24 dev tt-ab src 11.74.8.2
fi
ip netns exec tt-ab ping -c 1 -W 2 11.74.8.1 >/dev/null
bench_ir=11.74.8.1 bench_ab=11.74.8.2
if [ "${TT_TEST_GRE:-0}" = 1 ]; then
    bench_ir=10.74.9.1 bench_ab=10.74.9.2
    for side in ir ab; do
        local_ip=11.74.8.1 remote_ip=11.74.8.2 inner="$bench_ir"
        [ "$side" = ir ] || { local_ip=11.74.8.2 remote_ip=11.74.8.1 inner="$bench_ab"; }
        ip -n "tt-$side" tunnel add tt-gre mode gre local "$local_ip" remote "$remote_ip"
        ip -n "tt-$side" address add "$inner/30" dev tt-gre
        # Avoid nested veth/GRE offload artifacts in the single-kernel fixture.
        ip netns exec "tt-$side" ethtool -K "tt-$side" tso off gso off gro off
        ip -n "tt-$side" link set tt-gre mtu 1400 up
    done
fi
# A local TLS 1.3 + HTTP/2 target keeps REALITY and ShadowTLS off public DNS.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$scratch/cover.key" -out "$scratch/cover.pem" 2>/dev/null
printf '{\n admin off\n auto_https off\n}\nhttps://localhost:43943 {\n tls %s/cover.pem %s/cover.key\n respond ok\n}\n' "$scratch" "$scratch" >"$scratch/Caddyfile"
for side in ir ab; do
    XDG_CONFIG_HOME="$scratch/$side" XDG_DATA_HOME="$scratch/$side" ip netns exec "tt-$side" \
        caddy run --config "$scratch/Caddyfile" --adapter caddyfile >"$scratch/cover-$side.log" 2>&1 &
done
run_bench() {
    if [ "${TT_TEST_TTY:-0}" = 1 ]; then
        cmd=$(python3 -c 'import shlex,sys; print(shlex.join(sys.argv[1:]))' "$@")
        TERM=xterm script -qec "stty rows 12 cols 65; exec $cmd" /dev/null
    else
        "$@"
    fi
}
run_bench ip netns exec tt-ir python3 -u src/bench.py --role iran --pair-bind 11.74.8.1 >"$scratch/iran.log" 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do
    key=$(python3 -c 'from pathlib import Path;import re,sys;s=re.sub(r"\x1b\[[0-9;]*m","",Path(sys.argv[1]).read_text());m=re.search(r"One-Use Key\s*:\s*(\S+)",s); print(m.group(1) if m else "")' "$scratch/iran.log")
    [ -z "$key" ] || break
    sleep .2
done
[ -n "$key" ] || exit 1
# Opt-in fixture, confined to these test namespaces. Keep the pairing listener reachable.
case "${TT_TEST_BLOCK:-none}" in
    none) ;;
    direct|reverse|both)
        if [ "$TT_TEST_BLOCK" != reverse ]; then
            ip netns exec tt-ab iptables -A INPUT -i tt-ab -p tcp --syn -j REJECT --reject-with tcp-reset
        fi
        if [ "$TT_TEST_BLOCK" != direct ]; then
            ip netns exec tt-ir iptables -A INPUT -i tt-ir -p tcp --syn ! --dport 47321 -j REJECT --reject-with tcp-reset
        fi ;;
    *) exit 1 ;;
esac
# Smoke checks UI; release QA measures steady-state payload without changing runtime defaults.
seconds=1 omit=0
case "${TT_TEST_BLOCK:-none}" in
    direct|reverse|both) set -- "$@" --profiles tt-tcp,tt-reverse-tcp ;;
esac
if [ "${TT_TEST_RELEASE:-0}" = 1 ]; then seconds=5 omit=1; fi
if [ "${TT_TEST_AUTO:-0}" = 1 ]; then
    export TT_PAIR_VIA=reality=11.74.8.1:47321
    set -- --pair-port 47322 "$@"
else
    set -- --a-ip "$bench_ir" --b-ip "$bench_ab" "$@"
fi
run_bench ip netns exec tt-ab python3 -u src/bench.py --role abroad --pair-key "$key" --iran-host 11.74.8.1 --yes --objective balance --seconds "$seconds" --omit "$omit" --streams 1 --camouflage localhost:43943 "$@" --output "$report" >"$scratch/abroad.log" 2>&1 || rc=$?
cat "$scratch/abroad.log"
if [ "${TT_TEST_AUTO:-0}" = 1 ]; then
    grep -q 'Checking 11.74.8.1 / 11.74.8.3' "$scratch/abroad.log"
    grep -q 'Verified byte exchange: 11.74.8.1 to 11.74.8.2' "$scratch/abroad.log"
fi
[ "${rc:-0}" -eq 0 ] || [ "$rc" -eq 2 ] || exit "$rc"
python3 - "$scratch/iran.log" "$report" "${TT_TEST_BLOCK:-none}" <<'PY'
from pathlib import Path
import json, os, re, sys

report = json.loads(Path(sys.argv[2]).read_text())
rows = report['results']
if os.environ.get('TT_TEST_RELEASE') == '1':
    settings = report['settings']
    assert rows, 'empty release report'
    assert settings['seconds'] >= 5 and settings['omit'] >= 1, 'release QA needs >=5s measurement and >=1s warm-up'
    failures = [(r['profile'], way, m['status'], m.get('reason', '')) for r in rows
                for way, c in r['connection'].items() if c['status'] != 'not-applicable'
                for m in [r.get('speed_by_orientation', {}).get(way, r)]
                if m['status'] != 'ok' or {run['direction'] for run in m['runs']} != ({'up'} if m.get('one_way') == 'up' else {'up', 'down'}) or not all(
                    run.get('bytes_received', 0) > 0 for run in m['runs'])]
    assert not failures, failures
if os.environ.get('TT_TEST_GRE') == '1':
    import cli
    d = cli.new_pair('smoke', 'tt-tcp', '11.74.8.1', '11.74.8.2', 30443, cli.parse_maps('443=443'),
                     carrier='gre', subnet='10.74.9.0/30')
    assert cli.matching_benchmark_for_tunnel(d, purpose='switch'), 'saved GRE benchmark is not visible in management'
    assert not cli.matching_benchmark_for_tunnel(dict(d, abroad_ip='11.74.8.3'), purpose='switch')
    import subprocess
    for side, role in (('ir', 'client'), ('ab', 'server')):
        code = "import cli; d=cli.new_pair('smoke', 'tt-tcp', '10.74.9.1', '10.74.9.2', 30443, cli.parse_maps('443=443')); assert cli.matching_benchmark_for_tunnel(dict(d, role=%r), purpose='switch')" % role
        subprocess.run(['ip', 'netns', 'exec', 'tt-'+side, 'python3', '-c', code], check=True)
    assert all(max(r['summary']['up_mbps'], r['summary']['down_mbps']) > 0 for r in rows)
assert rows and all(set(r['connection']) == {'direct', 'reverse'} for r in rows)
for r in rows:
    if r['profile'] == 'split-xhttp' and r['status'] in ('ok', 'partial'):
        dl = r.get('foreign_download', {})
        assert dl.get('status') == 'ok' and dl['origin'] == 'abroad' and dl['mbps'] > 0, dl
        assert all(run['bytes_received'] > 0 for run in dl['runs']), dl
        assert r['summary']['down_mbps'] == 0 and {u['direction'] for u in r['runs']} == {'up'}, r
checks = sum(c['status'] != 'not-applicable' for r in rows for c in r['connection'].values())
eligible = sum('speed_orientation' in r for r in rows)
directions = sum(len(r.get('speed_by_orientation', {})) for r in rows)
for r in rows:
    expected = {way for way, c in r['connection'].items() if c['status'] == 'ok'}
    assert set(r.get('speed_by_orientation', {})) == expected, r['profile']
    for way, m in r.get('speed_by_orientation', {}).items():
        assert m['speed_orientation'] == way
        assert {z['direction'] for z in m['runs']} == ({'up'} if m.get('one_way') == 'up' else {'up', 'down'})
if os.environ.get('TT_TEST_PARALLEL') == '1':
    windows = []
    for r in rows:
        assert {u['direction'] for u in r['runs']} == {'up', 'down'} and all(u['bytes_received'] > 0 for u in r['runs']), r['profile']
        windows.append((min(u['started'] for u in r['runs']), max(u['ended'] for u in r['runs'])))
    assert len(windows) >= 2 and max(start for start, _ in windows) < min(end for _, end in windows), windows
    print('Parallel speed windows overlap across transports; measured flows moved bytes')
for side in ('iran', 'abroad'):
    log = Path(sys.argv[1]).with_name(side + '.log').read_text()
    log = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', log).replace('\r', '')
    phases = re.findall(r'^(?:[12]/2  |     Passed:).*', log, re.M)
    assert phases == ['1/2  Connection checks', f'     Passed: {eligible}/{len(rows)} transports',
                      f'2/2  Speed tests · {eligible} transports'], (side, phases)
    if os.environ.get('TT_TEST_TTY') == '1':
        assert f'Checking links  {checks}/{checks}' in log, side
        assert all(len(line) < 40 for line in log.splitlines()
                   if line.startswith(('1/2  ', '2/2  ', '  Checking links', '  Retesting links'))), side
    catalog = log.split('Connection catalog · ', 1)[1]
    catalog = catalog.split('Connection results · ', 1)[0].split('  Checking links', 1)[0]
    links = log.split('Connection results · ', 1)[1].split('     Passed:', 1)[0]
    for r in rows:
        name = r['profile']
        pattern = rf'(?m)^\s*\d+ {re.escape(name)} +|\| {re.escape(r["profile"])} +\|'
        assert re.search(pattern, catalog), (side, r['profile'])
        passed = any(c['status']=='ok' for c in r['connection'].values())
        assert bool(re.search(pattern, links)) == passed, (side, r['profile'])
    ids = [int(i) for i in re.findall(r'(?m)^\|?\s*(\d+) +(?:\||\S)', links.partition('\n')[2])]
    assert ids == list(range(1,eligible+1)), (side,ids)
    assert log.count('TUNTUNNEL BENCHMARK SUMMARY') == 1, side
    if os.environ.get('TT_TEST_GRE') == '1':
        assert 'Network: gre | Servers: 11.74.8.1 <-> 11.74.8.2 | Test IPs: 10.74.9.1 <-> 10.74.9.2' in log, side
    assert '\nFinished | elapsed ' in log
    verdict = log.split('TUNTUNNEL BENCHMARK SUMMARY', 1)[1]
    for r in rows:
        shown = bool(re.search(rf'(?m)^\|?\s*\d+ +(?:\| )?{re.escape(r["profile"])} +', verdict))
        assert shown == (r['status'] in ('ok','partial') and bool(r.get('summary'))), (side, r['profile'])
        assert r['stability_score'] is None or 0 <= r['stability_score'] <= 10, r['profile']
        if r['status'] == 'filtered':
            assert r['stability_score'] == 0, r['profile']
    if os.environ.get('TT_TEST_TTY') == '1':
        assert re.search(r'\x1b\[\d+A', Path(sys.argv[1]).with_name(side + '.log').read_text()), side
        assert 'PROFILE' in log and 'RTT' in log, side
        speed = log.split('2/2  Speed tests', 1)[1].split('Finished |', 1)[0]
        if sys.argv[3] == 'both':
            assert 'tt-tcp' not in speed, side
        if eligible:
            assert 'Measured' in speed and 'RTT' in speed, side
print(f'Both UIs: one final table each, {checks} connection checks, {eligible} speed candidates')
if sys.argv[3] != 'none':
    by_id = {r['profile']: r for r in rows}
    blocked = sys.argv[3]
    for name, way, opposite in (('tt-tcp', 'direct', 'reverse'), ('tt-reverse-tcp', 'reverse', 'direct')):
        row = by_id[name]
        assert row['connection'][opposite]['status'] == 'not-applicable', row
        if blocked in (way, 'both'):
            assert row['connection'][way]['status'] == 'failed' and row['status'] == 'filtered' and not row['runs'], row
        else:
            assert row['connection'][way]['status'] == row['status'] == 'ok', row
            assert row['speed_orientation'] == way, row
            assert {u['direction'] for u in row['runs']} == {'up', 'down'} and all(u['bytes_received'] > 0 for u in row['runs']), row
    print(f'{blocked} blocked: no fallback to opposite initiation; surviving profile carries traffic both ways')
PY
exit "${rc:-0}"
