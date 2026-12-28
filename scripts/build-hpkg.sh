#!/usr/bin/env bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Build a standalone RenkuOS/Haiku .hpkg package for RenkuCast.

set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-0.1.0}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(~[A-Za-z0-9.+]+)?$ ]]; then
  echo "Error: invalid VERSION '$VERSION'" >&2
  exit 1
fi
HAIKU_BUILD="${HAIKU_BUILD:-$ROOT_DIR/../haiku-nvmm/generated.x86_64}"
TOOLS_DIR="$HAIKU_BUILD/objects/linux/x86_64/release/tools"
BINARY="${BINARY:-$ROOT_DIR/target/x86_64-unknown-haiku/release/renku-cast}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist}"
PACKAGE_TOOL="${PACKAGE_TOOL:-}"

if [[ -z "$PACKAGE_TOOL" ]]; then
  if [[ -x "$TOOLS_DIR/package/package" ]]; then
    PACKAGE_TOOL="$TOOLS_DIR/package/package"
  elif command -v package >/dev/null 2>&1; then
    PACKAGE_TOOL="$(command -v package)"
  else
    echo "Error: Haiku 'package' tool not found." >&2
    exit 1
  fi
fi

if [[ -d "$HAIKU_BUILD/objects/linux/lib" ]]; then
  export LD_LIBRARY_PATH="$HAIKU_BUILD/objects/linux/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

if [[ ! -f "$BINARY" ]]; then
  echo "Error: binary not found at $BINARY." >&2
  exit 1
fi
if command -v readelf >/dev/null 2>&1; then
  RELOCS="$(readelf -rW "$BINARY")"
  if grep -Fq "R_X86_64_TPOFF" <<<"$RELOCS"; then
    echo "Error: $BINARY contains R_X86_64_TPOFF relocations unsupported by Haiku runtime_loader" >&2
    exit 1
  fi
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/apps" "$STAGE_DIR/bin" "$STAGE_DIR/data/licenses" \
  "$STAGE_DIR/data/deskbar/menu/Applications" \
  "$STAGE_DIR/data/locale/catalogs/application/x-vnd.RenkuOS-Cast" "$OUT_DIR"

cp "$BINARY" "$STAGE_DIR/apps/Cast"
chmod 0755 "$STAGE_DIR/apps/Cast"

RC_TOOL="${RC_TOOL:-$TOOLS_DIR/rc/rc}"; [[ -x "$RC_TOOL" ]] || RC_TOOL="$(command -v rc 2>/dev/null || true)"
XRES_TOOL="${XRES_TOOL:-$TOOLS_DIR/xres}"; [[ -x "$XRES_TOOL" ]] || XRES_TOOL="$(command -v xres 2>/dev/null || true)"
RESATTR_TOOL="${RESATTR_TOOL:-$TOOLS_DIR/resattr/resattr}"; [[ -x "$RESATTR_TOOL" ]] || RESATTR_TOOL="$(command -v resattr 2>/dev/null || true)"
SETTYPE_TOOL="${SETTYPE_TOOL:-$TOOLS_DIR/settype}"; [[ -x "$SETTYPE_TOOL" ]] || SETTYPE_TOOL="$(command -v settype 2>/dev/null || true)"

if [[ -x "$RC_TOOL" && -x "$XRES_TOOL" ]]; then
  RSRC_TMP="$STAGE_DIR/Cast.rsrc"
  "$RC_TOOL" -o "$RSRC_TMP" "$ROOT_DIR/packaging/RenkuCast.rdef"
  "$XRES_TOOL" -o "$STAGE_DIR/apps/Cast" "$RSRC_TMP"
  [[ -x "$RESATTR_TOOL" ]] && "$RESATTR_TOOL" -O -o "$STAGE_DIR/apps/Cast" "$RSRC_TMP"
  [[ -x "$SETTYPE_TOOL" ]] && "$SETTYPE_TOOL" -t application/x-vnd.Be-elfexecutable "$STAGE_DIR/apps/Cast"
  rm -f "$RSRC_TMP"
else
  python3 "$ROOT_DIR/scripts/embed-rdef.py" --require-bfs-attrs "$STAGE_DIR/apps/Cast" "$ROOT_DIR/packaging/RenkuCast.rdef"
fi
python3 "$ROOT_DIR/scripts/embed-rdef.py" --verify "$STAGE_DIR/apps/Cast" \
  "application/x-vnd.RenkuOS-Cast" "$ROOT_DIR/packaging/RenkuCast.rdef"

ln -sf "../apps/Cast" "$STAGE_DIR/bin/renku-cast"
ln -sf "../../../../apps/Cast" "$STAGE_DIR/data/deskbar/menu/Applications/Cast"
cp "$ROOT_DIR/LICENSE" "$STAGE_DIR/data/licenses/MIT"
cp "$ROOT_DIR"/data/catalogs/*.catkeys \
  "$STAGE_DIR/data/locale/catalogs/application/x-vnd.RenkuOS-Cast/"
sed "s/@VERSION@/$VERSION/g" "$ROOT_DIR/packaging/PackageInfo.in" > "$STAGE_DIR/.PackageInfo"

HPKG_PATH="$OUT_DIR/renku_cast-${VERSION}-1-x86_64.hpkg"
rm -f "$HPKG_PATH"
"$PACKAGE_TOOL" create -C "$STAGE_DIR" "$HPKG_PATH"
PKG_ATTRS="$("$PACKAGE_TOOL" list -a "$HPKG_PATH")"
for req_attr in "<BEOS:ICON" "<BEOS:APP_SIG" "<BEOS:TYPE"; do
  if ! grep -Fq "$req_attr" <<<"$PKG_ATTRS"; then
    echo "Error: $HPKG_PATH is missing required BFS attribute '$req_attr'!" >&2
    exit 1
  fi
done
PKG_PATHS="$("$PACKAGE_TOOL" list -p "$HPKG_PATH")"
for required in \
  "apps/Cast" \
  "bin/renku-cast" \
  "data/deskbar/menu/Applications/Cast" \
  "data/licenses/MIT" \
  "data/locale/catalogs/application/x-vnd.RenkuOS-Cast/en.catkeys"; do
  if ! grep -Fxq "$required" <<<"$PKG_PATHS"; then
    echo "Error: $HPKG_PATH is missing required entry '$required'!" >&2
    exit 1
  fi
done
echo "[OK] Built package: $HPKG_PATH"
