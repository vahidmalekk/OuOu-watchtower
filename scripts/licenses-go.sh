#!/bin/sh
# Helper for licenses.sh: runs inside the Go container. Prints one table row per module that is
# actually compiled into cmd/watchtower, with the licence detected from the module's licence file.
set -eu
go list -deps -f '{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}' ./cmd/watchtower | sort -u |
while read -r path ver dir; do
  [ "$path" = "github.com/watchtower-easm/watchtower" ] && continue
  f=$(ls "$dir" 2>/dev/null | grep -iE '^(LICEN[SC]E|COPYING)' | head -1 || true)
  lic=UNKNOWN
  if [ -n "$f" ]; then
    h=$(head -c 1500 "$dir/$f" | tr '\n' ' ')
    case "$h" in
      *"Apache License"*) lic=Apache-2.0 ;;
      *"Mozilla Public License"*) lic=MPL-2.0 ;;
      *"MIT License"*|*"Permission is hereby granted, free of charge"*) lic=MIT ;;
      *"Redistribution and use in source and binary forms"*)
        case "$h" in
          *"either the name"*) lic=BSD-3-Clause ;;
          *) lic=BSD-2-Clause ;;
        esac ;;
      *"ISC License"*|*"Permission to use, copy, modify, and/or distribute"*) lic=ISC ;;
    esac
  fi
  echo "| \`$path\` | $ver | $lic |"
done
