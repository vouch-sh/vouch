#!/usr/bin/env bash
# Lays out Vouch.app and builds its installer package. Run from the repository
# root. The release workflow signs and notarizes both.
#
#   packaging/macos/package.sh app <bin-dir> <version> <app>
#   packaging/macos/package.sh pkg <app> <version> <pkg>
set -euo pipefail

usage() {
  echo "usage: $0 app <bin-dir> <version> <app> | $0 pkg <app> <version> <pkg>" >&2
  exit 2
}

app() {
  local bins=$1 version=$2 contents="$3/Contents"
  mkdir -p "${contents}/MacOS"
  cp "${bins}/vouch" "${bins}/vouch-agent" "${contents}/MacOS/"
  cp packaging/macos/Info.plist "${contents}/Info.plist"
  plutil -replace CFBundleShortVersionString -string "${version}" "${contents}/Info.plist"
  plutil -replace CFBundleVersion -string "${version}" "${contents}/Info.plist"
}

pkg() {
  local app=$1 version=$2 pkg=$3
  work=$(mktemp -d)
  trap 'rm -rf "${work}"' EXIT
  mkdir -p "${work}/root/Applications" "${work}/root/Library/LaunchAgents" "${work}/packages"
  # ditto keeps the app's signature and stapled ticket.
  ditto "${app}" "${work}/root/Applications/Vouch.app"
  install -m 644 packaging/macos/sh.vouch.agent.plist "${work}/root/Library/LaunchAgents/"
  # Do not ship the build machine's extended attributes.
  xattr -crs "${work}/root"

  local component="${work}/packages/vouch-component.pkg"
  pkgbuild --root "${work}/root" --component-plist packaging/macos/components.plist \
    --scripts packaging/macos/scripts --identifier sh.vouch.cli --version "${version}" \
    --ownership recommended --install-location / "${component}"

  sed "s/@VERSION@/${version}/g" packaging/macos/distribution.xml >"${work}/distribution.xml"
  productbuild --distribution "${work}/distribution.xml" \
    --package-path "${work}/packages" "${pkg}"
}

[ "$#" -eq 4 ] || usage
case "$1" in
app) app "$2" "$3" "$4" ;;
pkg) pkg "$2" "$3" "$4" ;;
*) usage ;;
esac
