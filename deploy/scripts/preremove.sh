#!/bin/sh
set -e
if [ "$1" = "0" ] || [ "$1" = "remove" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop hy2shim.service >/dev/null 2>&1 || true
    systemctl disable hy2shim.service >/dev/null 2>&1 || true
  fi
fi