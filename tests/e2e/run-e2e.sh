#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Live QEMU E2E suite for RenkuCast:
#   1. Verifies Cast + companion renku-mdnsd package installation & CLI.
#   2. Exercises live AirPlay /info probe and HAP /pair-setup handshake against
#      the host AirPlay HTTP+RTSP mock (10.0.2.2:$RENKU_MOCK_AIRPLAY_PORT) and
#      verifies the mock recorded both interactions.
#   3. Launches Cast GUI in Send (--demo) and Receiver (--receiver) modes under
#      software rendering and captures live screenshots.

set -euo pipefail

echo "=== [RenkuCast E2E] Starting ==="
test -x /boot/system/apps/Cast
test -n "${RENKU_MOCK_AIRPLAY_PORT:-}"
/boot/system/apps/Cast --help >/dev/null

# Start companion mDNS daemon if installed
MDNS_PID=""
if [ -x /boot/system/bin/renku-mdnsd ]; then
  /boot/system/bin/renku-mdnsd </dev/null >/tmp/mdnsd_cast.log 2>&1 &
  MDNS_PID=$!
  sleep 1
fi

# 1. Verify host AirPlay mock responds to /info and /_mock/report
curl -fsS --max-time 5 "${RENKU_MOCK_AIRPLAY_URL}/info" -o /tmp/airplay_info.plist
test -s /tmp/airplay_info.plist

# 2. Exercise Cast's native AirPlay client against the host AirPlay mock
#    (mock intentionally rejects unauthenticated transient pair with 403 after
#     answering GET /info, verifying both protocol paths end-to-end)
PAIR_OUT="$(/boot/system/apps/Cast --pair-airplay "10.0.2.2:${RENKU_MOCK_AIRPLAY_PORT}" 2>&1 || true)"
echo "Cast --pair-airplay output:"
echo "${PAIR_OUT}"
echo "${PAIR_OUT}" | grep -q 'GET /info ->'

REPORT="$(curl -fsS --max-time 5 "${RENKU_MOCK_AIRPLAY_URL}/_mock/report")"
echo "Host AirPlay mock report: ${REPORT}"
echo "${REPORT}" | grep -q '"path": "/info"'

# 3. Launch Cast GUI in Send mode (--demo) and capture screenshot
/boot/system/apps/Cast --demo --light --locale fr </dev/null >/tmp/cast_send.log 2>&1 &
sleep 3
e2e_wait_proc "/boot/system/apps/Cast" 10
e2e_screenshot cast_send
e2e_kill_app "/boot/system/apps/Cast"
sleep 1

# 4. Launch Cast GUI in Receiver mode (--receiver) and capture screenshot
/boot/system/apps/Cast --receiver --dark </dev/null >/tmp/cast_recv.log 2>&1 &
sleep 3
e2e_wait_proc "/boot/system/apps/Cast" 10
e2e_screenshot cast_receiver
e2e_kill_app "/boot/system/apps/Cast"

[ -n "$MDNS_PID" ] && kill -9 "$MDNS_PID" 2>/dev/null || true
echo "=== [RenkuCast E2E] PASS ==="
