#!/bin/sh
# Run as root: unshare -n -m --propagation private sh test_bench_pair.sh [bench flags]
set -eu
cd "$(dirname "$0")"
mount -t tmpfs tmpfs /run/netns
ip netns add tt-ir
ip netns add tt-ab
scratch=$(mktemp -d)
trap 'ip netns pids tt-ir | xargs -r kill; ip netns pids tt-ab | xargs -r kill; ip netns del tt-ir; ip netns del tt-ab; rm -rf "$scratch"' EXIT
ip link add tt-ir netns tt-ir type veth peer name tt-ab netns tt-ab
ip -n tt-ir link set tt-ir up
ip -n tt-ab link set tt-ab up
for side in ir ab; do
    addr=10.74.8.1
    [ "$side" = ir ] || addr=10.74.8.2
    ip -n "tt-$side" link set lo up
    ip -n "tt-$side" addr add "$addr/24" dev "tt-$side"
done
ip netns exec tt-ab ping -c 1 -W 2 10.74.8.1 >/dev/null
# A local TLS 1.3 + HTTP/2 target keeps REALITY and ShadowTLS off public DNS.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$scratch/cover.key" -out "$scratch/cover.pem" 2>/dev/null
printf '{\n admin off\n auto_https off\n}\nhttps://localhost:43943 {\n tls %s/cover.pem %s/cover.key\n respond ok\n}\n' "$scratch" "$scratch" >"$scratch/Caddyfile"
for side in ir ab; do
    XDG_CONFIG_HOME="$scratch/$side" XDG_DATA_HOME="$scratch/$side" ip netns exec "tt-$side" \
        caddy run --config "$scratch/Caddyfile" --adapter caddyfile >"$scratch/cover-$side.log" 2>&1 &
done
ip netns exec tt-ir python3 -u bench.py --role iran --pair-bind 10.74.8.1 >"$scratch/iran.log" 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do
    key=$(python3 -c 'from pathlib import Path;import re,sys;s=re.sub(r"\x1b\[[0-9;]*m","",Path(sys.argv[1]).read_text());m=re.search(r"One-Use Key\s*:\s*(\S+)",s); print(m.group(1) if m else "")' "$scratch/iran.log")
    [ -z "$key" ] || break
    sleep .2
done
[ -n "$key" ] || exit 1
# Opt-in fixture, confined to these test namespaces. Keep the pairing listener reachable.
case "${TT_TEST_BLOCK:-none}" in
    none) ;;
    direct|both)
        ip netns exec tt-ab iptables -A INPUT -i tt-ab -p tcp --syn -j REJECT --reject-with tcp-reset
        if [ "$TT_TEST_BLOCK" = both ]; then
            ip netns exec tt-ir iptables -A INPUT -i tt-ir -p tcp --syn ! --dport 47321 -j REJECT --reject-with tcp-reset
        fi ;;
    *) exit 1 ;;
esac
ip netns exec tt-ab python3 -u bench.py --role abroad --pair-key "$key" --iran-host 10.74.8.1 --yes --objective balance --a-ip 10.74.8.1 --b-ip 10.74.8.2 --seconds 1 --omit 0 --streams 1 --camouflage localhost:43943 --output "$scratch/report.json" "$@" || rc=$?
[ "${rc:-0}" -eq 0 ] || [ "$rc" -eq 2 ] || exit "$rc"
python3 - "$scratch/iran.log" "$scratch/report.json" "${TT_TEST_BLOCK:-none}" <<'PY'
from pathlib import Path
import json, re, sys

log = Path(sys.argv[1]).read_text()
total = int(re.search(r'Profiles:\s*(\d+)', log)[1])
connect = re.findall(r'^1/2 Connection .* \| (?:DIRECT|REVERSE):', log, re.M)
eligible = int(re.search(r'^2/2 Speed \| (\d+)/', log, re.M)[1])
speed = re.findall(r'^2/2 Speed \[.* \| Direct .* \| Reverse ', log, re.M)
assert len(connect) == 2*total and len(speed) == eligible, (len(connect), total, len(speed), eligible)
assert log.rfind('\n1/2 Connection [') < log.index('\n2/2 Speed |')
assert '\nFinished | elapsed ' in log
print(f'Iran UI: {len(connect)} connection checks, {len(speed)} speed results')
if sys.argv[3] != 'none':
    row, = json.loads(Path(sys.argv[2]).read_text())['results']
    assert row['connection']['direct']['status'] == 'failed', row
    if sys.argv[3] == 'both':
        assert row['connection']['reverse']['status'] == 'failed' and row['status'] == 'filtered' and not row['runs'], row
    else:
        assert row['connection']['reverse']['status'] == row['status'] == 'ok', row
        assert row['speed_orientation'] == 'reverse', row
        up, down = row['runs']
        assert (up['direction'], down['direction']) == ('up', 'down'), row
        assert up['started'] == down['started'] < up['ended'] == down['ended'], row
        assert up['bytes_received'] > 0 and down['bytes_received'] > 0, row
    print(f'{sys.argv[3]} blocked: {row["status"]}')
PY
exit "${rc:-0}"
