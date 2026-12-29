#!/bin/bash
# CI only: makes a GitHub runner like a server somebody has just rented, puts
# Borte's programs on it, and builds the test that installs them. It changes the
# machine it runs on, so it runs nowhere else.
#
#   bash scripts/lab-server.sh
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
    echo "lab-server.sh changes the machine it runs on: only a runner of GitHub's, which is thrown away" >&2
    exit 1
fi

# A runner comes with Docker, which drops everything a server forwards for
# others. docs/INSTALL.md asks for a server without it.
sudo systemctl stop docker.socket docker.service
sudo iptables -P FORWARD ACCEPT

# On a runner everybody may write where root's programs are. Borte takes none
# from such a folder, and a new server has none.
sudo chown root:root /usr/local /usr/local/bin
sudo chmod 0755 /usr/local /usr/local/bin

programs="${RUNNER_TEMP}/programs"
mkdir "${programs}"
CGO_ENABLED=0 go build -trimpath -o "${programs}/" ./cmd/borte ./cmd/borte-certd ./cmd/borte-log \
    ./cmd/borte-lookup ./cmd/borte-netd ./cmd/borte-notice ./cmd/borte-proxy ./cmd/borte-updates ./cmd/borted
CGO_ENABLED=0 go test -c -o "${RUNNER_TEMP}/lab.test" ./internal/lab
sudo install -m 0755 -o root -g root -t /usr/local/bin "${programs}"/*
