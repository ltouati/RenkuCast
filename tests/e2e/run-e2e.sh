#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test for RenkuCast:
#   1. Full ReceiverServer loopback self-test (/info, legacy /play, HAP SRP-6a
#      encrypted OPTIONS + PUT /photo 200/415 + POST /stop, ReceiverMode::Off 403)
#   2. Live Haiku BScreen capture & ScreenStreamServer HTTP token auth (200/404)
#   3. Live AirPlay 2 HAP transient pairing (SRP-6a + ChaCha20-Poly1305) against host mock
#   4. Live AirPlay 2 PIN pairing (wrong PIN rejection + valid PIN encrypted photo/play/stop)
#   5. Live Google Cast v2 TLS (CONNECT/PING/GET_STATUS/SET_VOLUME + LAUNCH/LOAD/STOP mirror)
#   6. Live mDNS discovery via renku-mdnsd -> mock_mdns_peer.py
#   7. GUI Send (Light FR) and Receiver (Dark EN) screenshots

set -euo pipefail

echo "=== [RenkuCast E2E] Starting ==="
test -x /boot/system/apps/Cast
/boot/system/apps/Cast --help

# 1. Start renku-mdnsd pointed at host mock_mdns_peer.py (if installed)
MDNS_PID=""
if [ -x /boot/system/bin/renku-mdnsd ]; then
  if [ -n "${RENKU_MOCK_MDNS_PORT:-}" ] && /boot/system/bin/renku-mdnsd --help 2>&1 | grep -q -- "--target"; then
    /boot/system/bin/renku-mdnsd --target "10.0.2.2:${RENKU_MOCK_MDNS_PORT}" < /dev/null > /tmp/cast_mdns.log 2>&1 &
  else
    /boot/system/bin/renku-mdnsd < /dev/null > /tmp/cast_mdns.log 2>&1 &
  fi
  MDNS_PID=$!
  sleep 1
fi

# 2. Full loopback ReceiverServer self-test (AirPlay 2 HAP + legacy + Off mode)
/boot/system/apps/Cast --test-receiver

# 3. Real Haiku BScreen JPEG capture & ScreenStreamServer token check
/boot/system/apps/Cast --test-screen-stream

# 4. Live AirPlay 2 HAP Transient Pairing + PIN Pairing (wrong vs valid PIN)
AP_PORT="${RENKU_MOCK_AIRPLAY_PORT:?RENKU_MOCK_AIRPLAY_PORT not set}"
AP_URL="${RENKU_MOCK_AIRPLAY_URL:?RENKU_MOCK_AIRPLAY_URL not set}"

curl -fsS "$AP_URL/info" -o /tmp/airplay_info.bplist
test -s /tmp/airplay_info.bplist

# 4a. Transient pairing (default mock PIN "3939") MUST succeed with encrypted OPTIONS *
PAIR_OUT="$(/boot/system/apps/Cast --pair-airplay "10.0.2.2:${AP_PORT}")"
echo "$PAIR_OUT"
echo "$PAIR_OUT" | grep -q "encrypted=true"
echo "$PAIR_OUT" | grep -q "Encrypted OPTIONS"

# 4b. Configure explicit PIN 4242 -> wrong PIN 0000 MUST fail, right PIN 4242 MUST succeed
curl -fsS -X POST -H "Content-Type: application/json" \
  -d '{"pin":"4242","status_flags":76}' "$AP_URL/_mock/config" >/dev/null
if /boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 0000 > /tmp/cast_badpin.log 2>&1; then
  echo "ERROR: wrong AirPlay PIN unexpectedly succeeded!" >&2
  exit 1
fi
echo "Wrong AirPlay PIN rejected cleanly"

PIN_OUT="$(/boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 4242)"
echo "$PIN_OUT"
echo "$PIN_OUT" | grep -q "Encrypted OPTIONS + photo + play + stop succeeded"

AP_REP="$(curl -fsS "$AP_URL/_mock/report")"
echo "AirPlay mock report: $AP_REP"
echo "$AP_REP" | grep -q '"pair_setup_successes": 2'
echo "$AP_REP" | grep -q '"pair_setup_failures": 1'
echo "$AP_REP" | grep -q '"photos_received": 1'
echo "$AP_REP" | grep -q '"play_requests": 1'
echo "$AP_REP" | grep -q '"stop_requests": 1'

# 5. Live Google Cast v2 TLS (PING, GET_STATUS, SET_VOLUME, LAUNCH, LOAD, STOP)
CAST_PORT="${RENKU_MOCK_CASTV2_PORT:?RENKU_MOCK_CASTV2_PORT not set}"
CAST_REP_URL="${RENKU_MOCK_CASTV2_REPORT_URL:?RENKU_MOCK_CASTV2_REPORT_URL not set}"

/boot/system/apps/Cast --test-castv2 "10.0.2.2:${CAST_PORT}"
/boot/system/apps/Cast --mirror-castv2 "10.0.2.2:${CAST_PORT}"

CAST_REP="$(curl -fsS "$CAST_REP_URL")"
echo "CastV2 mock report: $CAST_REP"
echo "$CAST_REP" | grep -q '"CC1AD845"'
echo "$CAST_REP" | grep -q '"screen.mjpg"'
echo "$CAST_REP" | grep -q '"stops": 1'

# 6. Live mDNS discovery through renku-mdnsd -> mock_mdns_peer.py
if [ -n "$MDNS_PID" ] && /boot/system/bin/renku-mdnsd --help 2>&1 | grep -q -- "--target"; then
  DISC_OUT="$(/boot/system/apps/Cast --discover)"
  echo "$DISC_OUT"
  echo "$DISC_OUT" | grep -q "Mock Apple TV"
  echo "$DISC_OUT" | grep -q "Mock Chromecast"
fi

# 7. GUI screenshots (Send Light FR + Receiver Dark EN)
/boot/system/apps/Cast --demo --light --locale fr < /dev/null > /tmp/cast_send.log 2>&1 &
PID=$!
e2e_wait_proc "apps/Cast" 15
sleep 3
e2e_screenshot cast_send_light_fr
kill -0 "$PID"
e2e_kill_app "apps/Cast"
wait "$PID" 2>/dev/null || true

/boot/system/apps/Cast --receiver --dark --locale en < /dev/null > /tmp/cast_recv.log 2>&1 &
PID=$!
e2e_wait_proc "apps/Cast" 15
sleep 3
e2e_screenshot cast_receiver_dark_en
kill -0 "$PID"
e2e_kill_app "apps/Cast"
wait "$PID" 2>/dev/null || true

[ -n "$MDNS_PID" ] && kill -TERM "$MDNS_PID" 2>/dev/null || true

echo "=== [RenkuCast E2E] PASS ==="
