#!/bin/sh
# Root + iproute2, iptables, iperf3. Run: unshare -n sh test_native_ipip.sh
set -eu
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
# Child netns are mounted under a private /run/netns directory.
exec unshare -m --propagation private sh -eu -c '
mount -t tmpfs tmpfs /run/netns 2>/dev/null || { mkdir -p /run/netns; mount -t tmpfs tmpfs /run/netns; }
d=$(mktemp -d)
trap '\''for n in src ir fr; do ip netns pids "$n" | xargs -r kill; ip netns del "$n"; done; rm -rf "$d"'\'' EXIT
for n in src ir fr; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add cl netns src type veth peer name entry netns ir
ip link add wire netns ir type veth peer name wire netns fr
for spec in "src cl 192.0.2.1" "ir entry 192.0.2.2" "ir wire 203.0.113.1" "fr wire 203.0.113.2"; do
    set -- $spec
    ip -n "$1" addr add "$3/24" dev "$2"
    ip -n "$1" link set "$2" up
done
for spec in "ir client" "fr server"; do
    set -- $spec
    ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$1" python3 -c "import cli; d=cli.new_pair(\"ipiptest\",\"native-ipip\",\"203.0.113.1\",\"203.0.113.2\",30443,cli.parse_maps(\"30444=30445\",\"both\")); d[\"entry_bind\"]=\"192.0.2.2\"; cli.link_action(d,\"$2\")"
done
ip netns exec fr iperf3 -s -B 127.0.0.1 -p 30445 >"$d/server.log" &
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if ip netns exec fr ss -Hltn "sport = :30445" | grep -q LISTEN; then break; fi
    sleep .1
done
for rev in "" -R; do
    ip netns exec src iperf3 -c 192.0.2.2 -p 30444 -J -t 1 ${rev:+"$rev"} >"$d/report.json" || { cat "$d/report.json" "$d/server.log"; exit 1; }
    python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d[\"end\"][\"sum_received\"][\"bytes\"]>0; print(d[\"end\"][\"sum_received\"][\"bytes\"], \"bytes\")" "$d/report.json"
done
for spec in "ir client" "fr server"; do
    set -- $spec
    ip netns exec "$1" python3 -c "import cli; cli.link_action(dict(name=\"ipiptest\", profile=\"native-ipip\", carrier=\"ipip\"),\"$2\",False)"
    dev=$(python3 -c "import cli; print(cli.device(dict(name=\"ipiptest\", carrier=\"ipip\")))")
    if ip -n "$1" link show "$dev" >/dev/null 2>&1; then exit 1; fi
    rules=$(ip netns exec "$1" iptables -t nat -S)
    case "$rules" in *tt-ipiptest*|*TTN_*) exit 1;; esac
done
'
