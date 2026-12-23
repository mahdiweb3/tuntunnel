#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
base=$PWD
arch=${GOARCH:-$(go env GOARCH)}
case "$arch" in amd64|arm64) ;; *) exit 2;; esac
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOMAXPROCS=${GOMAXPROCS:-2}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p .tools
(cd core && go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$base/tuntunnel-core-linux-$arch" .)
cd "$work"
curl -fsSL https://codeload.github.com/go-gost/gost/tar.gz/refs/tags/v3.3.3 -o gost.tar.gz
printf '%s  gost.tar.gz\n' 2c79c7675894cfd5849d646f037dc82e4278cd43439e3e0b0160fdf112269564 | sha256sum -c -
tar xzf gost.tar.gz
cd gost-3.3.3
go mod download github.com/go-gost/x@v0.28.1
cp -R "$(go env GOMODCACHE)/github.com/go-gost/x@v0.28.1" ../gx
chmod -R u+w ../gx
patch -s -d ../gx -p1 < "$base/scripts/gost-3.3.3.patch"
go mod edit -replace github.com/go-gost/x=../gx
go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$base/.tools/gost-tt-$arch" ./cmd/gost
if [ "$arch" = "$(go env GOHOSTARCH)" ]; then
 cd "$base"
 ln -sfn "gost-tt-$arch" .tools/gost
 ln -sfn "../tuntunnel-core-linux-$arch" .tools/tuntunnel-core
 python3 scripts/build_artifact.py
fi
