#!/usr/bin/env bash
# nightly-install.sh: link the scheduled nightly's systemd user units from
# systemd/ and enable the 03:00 timer (docs/ci-nightly.md, "Scheduled run").
# Usage: scripts/nightly-install.sh [--uninstall]   (--uninstall: disable
#        the timer and remove both links)
set -euo pipefail
units="$(cd "$(dirname "${BASH_SOURCE[0]}")/../systemd" && pwd -P)"
service=rust-selftests-nightly.service
timer=rust-selftests-nightly.timer
case "${1:-}" in
  "")
    systemctl --user link "$units/$service" "$units/$timer"
    systemctl --user daemon-reload
    systemctl --user enable --now "$timer"
    systemctl --user list-timers "$timer"
    ;;
  --uninstall)
    # disable also removes the links `link` made; the first one already
    # takes the timer's, so the second names only what is still linked.
    systemctl --user disable --now "$timer"
    rest=("$service")
    [ -L "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$timer" ] && rest+=("$timer")
    systemctl --user disable "${rest[@]}"
    systemctl --user daemon-reload
    ;;
  *) echo "usage: $0 [--uninstall]" >&2; exit 2 ;;
esac
