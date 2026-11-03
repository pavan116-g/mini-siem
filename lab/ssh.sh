#!/usr/bin/env bash
# SSH into the lab VM.   ./lab/ssh.sh            -> labadmin
#                        ./lab/ssh.sh root       -> root (key login)
#                        ./lab/ssh.sh labadmin 'sudo tail /var/log/auth.log'
here="$(cd "$(dirname "$0")" && pwd)"
user=labadmin
case "${1:-}" in root|labadmin|alice) user=$1; shift ;; esac
exec ssh -i "$HOME/.ssh/mini-siem-lab" -o UserKnownHostsFile="$here/.cache/known_hosts" \
  -o StrictHostKeyChecking=accept-new "$user@192.168.122.15" "$@"
