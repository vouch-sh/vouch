# CLI on Managed Macs (MDM)

Each release has a signed and notarized installer package,
`vouch-v<version>-aarch64-apple-darwin.pkg`, for deploying the CLI and agent
with Jamf, Kandji or another MDM. It supports Apple silicon only. Users who
manage their own Mac can use Homebrew instead.

## What it installs

| Path | Contents |
|---|---|
| `/Applications/Vouch.app` | `vouch` and `vouch-agent` |
| `/usr/local/bin/vouch`, `/usr/local/bin/vouch-agent` | Links into the app |
| `/Library/LaunchAgents/sh.vouch.agent.plist` | Starts one agent for each user at login |

Root owns the app and the plist. A program running as a standard user cannot
replace them. Homebrew's folder on Apple silicon belongs to the user, so a
Homebrew install does not have this protection.

The package starts the agent for every user who is logged in. If nobody is, the
agent starts at the next login.

## Deploy

1. Download the package and check it:

   ```bash
   pkgutil --check-signature vouch-v<version>-aarch64-apple-darwin.pkg
   gh attestation verify vouch-v<version>-aarch64-apple-darwin.pkg \
     --owner vouch-sh \
     --signer-workflow vouch-sh/vouch/.github/workflows/reusable-build.yml
   ```

2. Upload it to your MDM and assign it. Its identifier is `sh.vouch.cli`.

**Remove a Homebrew install first** (`brew services stop vouch`, then
`brew uninstall vouch`). With both installed, `PATH` decides which `vouch` runs,
and only one agent can run for each user.

## Upgrade

Deploy the new package over the old one. It restarts the agent. Users stay
logged in: the next `vouch` command gives the agent its session back.

## Check

As the logged-in user:

```bash
launchctl print gui/$(id -u)/sh.vouch.agent | grep -E 'state|pid|last exit'
pkgutil --pkg-info sh.vouch.cli
```

The agent logs to `~/Library/Logs/vouch-agent.log`.

## Uninstall

macOS packages have no uninstaller. Run this as root:

```bash
ps -axo uid=,comm= | awk '$2 ~ /\/loginwindow$/ && $1 != 0 { print $1 }' | sort -u |
  while read -r uid; do launchctl bootout "gui/${uid}/sh.vouch.agent"; done
rm /Library/LaunchAgents/sh.vouch.agent.plist
rm /usr/local/bin/vouch /usr/local/bin/vouch-agent
rm -r /Applications/Vouch.app
pkgutil --forget sh.vouch.cli
```

This leaves each user's own files, such as `~/.config/vouch`.
