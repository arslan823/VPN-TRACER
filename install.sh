#!/bin/sh
set -eu
apt-get update
apt-get install -y python3 openssh-client sshpass openssl iproute2
printf '%s\n' 'Run: python3 -u vpn_tracer.py --trust-new-hosts --workers 20'
