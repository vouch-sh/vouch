#!/usr/bin/env bash
# Installs a package on this Mac twice, as a new install and an upgrade, and
# checks the result. Needs sudo and a logged-in user; meant for CI.
#
#   packaging/macos/test-package.sh <pkg> <version>
set -euo pipefail

pkg=$1 version=$2
service="gui/$(id -u)/sh.vouch.agent"

install_and_get_pid() {
  sudo installer -pkg "${pkg}" -target / >&2
  # Prints the PID of the agent, which postinstall has already started.
  launchctl kickstart -p "${service}" | grep -oE '[0-9]+' | tail -n 1
}

folders() { stat -f '%Su:%Sg %Sp %N' /Applications /Library /Library/LaunchAgents /usr/local/bin; }

folders_before=$(folders)
first=$(install_and_get_pid)
diff <(echo "${folders_before}") <(folders)
test "$(readlink /usr/local/bin/vouch)" = /Applications/Vouch.app/Contents/MacOS/vouch
test "$(readlink /usr/local/bin/vouch-agent)" = /Applications/Vouch.app/Contents/MacOS/vouch-agent
/usr/local/bin/vouch --version
/usr/local/bin/vouch-agent --version
test "$(pkgutil --pkg-info sh.vouch.cli | awk '/^version:/ { print $2 }')" = "${version}"

codesign --verify --deep --strict /Applications/Vouch.app
test -z "$(find /Applications/Vouch.app -name '._*')"

# Nothing installed may be owned or writable by a user.
writable=$(find /Applications/Vouch.app /Library/LaunchAgents/sh.vouch.agent.plist \
  \( ! -user root -o -perm -002 \) -print)
if [ -n "${writable}" ]; then
  echo "error: not owned by root, or writable by anyone:" "${writable}" >&2
  exit 1
fi

second=$(install_and_get_pid)
if [ "${first}" = "${second}" ]; then
  echo "error: the upgrade left the old agent running (PID ${first})" >&2
  exit 1
fi

# launchd reports the PID before the agent has written anything.
log="${XDG_STATE_HOME:-${HOME}/.local/state}/vouch/agent.log"
deadline=$((SECONDS + 30))
until [ -s "${log}" ] || [ "${SECONDS}" -ge "${deadline}" ]; do sleep 0.2; done
state=$(launchctl print "${service}")
echo "${state}"
if [ ! -s "${log}" ]; then
  echo "error: the agent wrote nothing to ${log} in 30s" >&2
  ls -la "$(dirname "${log}")" >&2
  exit 1
fi
cat "${log}"
grep -q 'last exit code = (never exited)' <<<"${state}"
