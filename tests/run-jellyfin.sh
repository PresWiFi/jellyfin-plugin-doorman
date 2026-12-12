#!/usr/bin/env bash
# Start a throwaway Jellyfin with the freshly built plugin.
# Usage: tests/run-jellyfin.sh <jellyfin-dir> <work-dir>
set -euo pipefail
JF=$1; WORK=$2
HERE=$(cd "$(dirname "$0")/.." && pwd)
PLUG="$WORK/data/plugins/Doorman_0.1.0.0"
mkdir -p "$PLUG" "$WORK/config" "$WORK/cache" "$WORK/log" "$WORK/media/movies" "$WORK/media/kids"
cp "$HERE/Jellyfin.Plugin.Doorman/bin/Release/net10.0/Jellyfin.Plugin.Doorman.dll" "$PLUG/"
exec "$JF/jellyfin" --datadir "$WORK/data" --configdir "$WORK/config" --cachedir "$WORK/cache" \
  --logdir "$WORK/log" --webdir "$JF/jellyfin-web" --nonetchange ${FFMPEG:+--ffmpeg "$FFMPEG"}
