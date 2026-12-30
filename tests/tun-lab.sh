#!/bin/sh
set -eu
mkdir -p build/lab
(cd native/tunnel && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -tags with_gvisor -ldflags="-s -w" -o ../../build/lab/nr-tunnel .)
cp tests/tun-lab.js tunnel.js engine.js rules.js transports.js xhttp.js build/lab/
core=mihomo-linux-arm64-v1.19.36.gz
xr=Xray-linux-arm64-v8a.zip
test -f "build/$core" || gh release download v1.19.36 -R MetaCubeX/mihomo -p "$core" -D build
test -f "build/$xr" || gh release download v26.12.22 -R XTLS/Xray-core -p "$xr" -D build
echo "8ded8c0519e8c10cecdc0e41f1317e798c47947f7337c91a562600ab3ce60925  build/$core" | shasum -a 256 -c -
echo "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6  build/$xr" | shasum -a 256 -c -
gzip -dc "build/$core" > build/lab/mihomo
unzip -p "build/$xr" xray > build/lab/nr-xray
chmod 755 build/lab/mihomo build/lab/nr-xray
docker run --pull never --rm --network none --cap-add NET_ADMIN --device /dev/net/tun --read-only --tmpfs /tmp -v "$PWD/build/lab:/lab:ro" -e NR_LAB=isolated node:24-alpine node /lab/tun-lab.js
