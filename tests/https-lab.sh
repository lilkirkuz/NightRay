#!/bin/sh
set -eu
mkdir -p build
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o build/https-lab tests/https-lab.go
docker run --pull never --rm --network none --cap-drop ALL --read-only -v "$PWD/build/https-lab:/https-lab:ro" -e NR_LAB=isolated --entrypoint /https-lab node:24-alpine
