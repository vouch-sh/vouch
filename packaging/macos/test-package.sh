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
state=$(launchctl print "${service}")
echo "${state}"
grep -q 'last exit code = (never exited)' <<<"${state}"

# The launchd job's own command writes the agent's log where it should. Under
# /dev/null the agent cannot make its runtime directory, so it logs that and
# exits, and the log is complete when the command returns.
home=$(mktemp -d)
start=$(plutil -extract ProgramArguments.2 raw /Library/LaunchAgents/sh.vouch.agent.plist)
if env -i HOME="${home}" XDG_RUNTIME_DIR=/dev/null /bin/sh -c "${start}"; then
  echo "error: the agent ran without a runtime directory" >&2
  exit 1
fi
cat "${home}/.local/state/vouch/agent.log"
grep -q 'Runtime directory validation failed' "${home}/.local/state/vouch/agent.log"
