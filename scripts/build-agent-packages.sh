#!/usr/bin/env bash
# Paquets .deb et .rpm de l'agent Linux (architecture « all » / « noarch » : un script bash et ses scripts de paquet).
#   scripts/build-agent-packages.sh [dossier de sortie]      (défaut : dist-pkg)
# Prérequis : dpkg-deb et fakeroot pour le .deb, rpmbuild pour le .rpm (paquet « rpm » sous Debian/Ubuntu).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-dist-pkg}"
SRC=agent/linux/sygnx-agent.sh
VERSION=$(sed -n 's/^AGENT_VERSION="\([0-9][0-9.]*\)"$/\1/p' "$SRC")
[ -n "$VERSION" ] || { echo "version de l'agent introuvable dans $SRC" >&2; exit 1; }
grep -q SYGNX_AGENT_SCRIPT "$SRC" || { echo "$SRC n'est pas le script d'agent" >&2; exit 1; }
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
DESC="Agent Sygnx : journaux, métriques, inventaire et contrôles de sécurité vers la console Sygnx"
MAINT="Mondi XHARDA (mond1-d3v) <mond1-d3v@users.noreply.github.com>"
URL="https://github.com/mond1-d3v/SIEM_Sygnx"

stage() { # $1 = racine
  install -D -m 0755 "$SRC" "$1/usr/share/sygnx-agent/sygnx-agent.sh"
  install -D -m 0644 LICENSE "$1/usr/share/doc/sygnx-agent/copyright"
}

# ---------------------------------------------------------------- .deb
if command -v dpkg-deb >/dev/null; then
  R="$WORK/deb"; stage "$R"; mkdir -p "$R/DEBIAN"
  install -m 0755 packaging/linux/postinst "$R/DEBIAN/postinst"
  install -m 0755 packaging/linux/prerm "$R/DEBIAN/prerm"
  cat > "$R/DEBIAN/control" <<CTL
Package: sygnx-agent
Version: $VERSION
Architecture: all
Maintainer: $MAINT
Depends: bash, curl, systemd, coreutils, sed, gawk | mawk, passwd
Section: admin
Priority: optional
Homepage: $URL
Description: $DESC
 Enrôlement automatique si SYGNX_URL et SYGNX_TOKEN sont fournis à l'installation
 (variables d'environnement ou /etc/sygnx/enroll.env).
CTL
  fakeroot dpkg-deb --root-owner-group -Zxz --build "$R" "$OUT/sygnx-agent_${VERSION}_all.deb" >/dev/null
  echo "$OUT/sygnx-agent_${VERSION}_all.deb"
else echo "dpkg-deb absent : .deb non construit" >&2; fi

# ---------------------------------------------------------------- .rpm
if command -v rpmbuild >/dev/null; then
  T="$WORK/rpm"; mkdir -p "$T"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
  stage "$T/staged"
  # rpm : $1 vaut 1 (installation), 2 (mise à jour) dans %post, et 0 (suppression) dans %preun.
  cat > "$T/SPECS/sygnx-agent.spec" <<SPEC
Name:           sygnx-agent
Version:        $VERSION
Release:        1
Summary:        Agent Sygnx (supervision et sécurité)
License:        FSL-1.1-ALv2
URL:            $URL
BuildArch:      noarch
Requires:       bash, curl, systemd, coreutils, sed, gawk, shadow-utils

%description
$DESC.

%install
cp -a "$T/staged/." %{buildroot}/

%post
$(cat packaging/linux/postinst)

%preun
$(cat packaging/linux/prerm)

%files
%attr(0755,root,root) /usr/share/sygnx-agent/sygnx-agent.sh
%doc /usr/share/doc/sygnx-agent/copyright
SPEC
  rpmbuild --quiet --define "_topdir $T" -bb "$T/SPECS/sygnx-agent.spec"
  cp "$T"/RPMS/noarch/*.rpm "$OUT/"
  ls "$OUT"/sygnx-agent-"$VERSION"-1.noarch.rpm
else echo "rpmbuild absent : .rpm non construit" >&2; fi
