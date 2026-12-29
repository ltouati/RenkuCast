#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuCast with per-case ✓/✗ reporting.

set -euo pipefail

AP_PORT="${RENKU_MOCK_AIRPLAY_PORT:?RENKU_MOCK_AIRPLAY_PORT not set}"
AP_URL="${RENKU_MOCK_AIRPLAY_URL:?RENKU_MOCK_AIRPLAY_URL not set}"
CAST_PORT="${RENKU_MOCK_CASTV2_PORT:?RENKU_MOCK_CASTV2_PORT not set}"
CAST_REP_URL="${RENKU_MOCK_CASTV2_REPORT_URL:?RENKU_MOCK_CASTV2_REPORT_URL not set}"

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

case_cli_and_receiver_loopback() {
  test -x /boot/system/apps/Cast
  /boot/system/apps/Cast --help
  /boot/system/apps/Cast --test-receiver
}

case_bscreen_stream_and_token_auth() {
  /boot/system/apps/Cast --test-screen-stream
}

case_airplay_transient_and_pin_pairing() {
  curl -fsS "$AP_URL/info" -o /tmp/airplay_info.bplist
  test -s /tmp/airplay_info.bplist

  PAIR_OUT="$(/boot/system/apps/Cast --pair-airplay "10.0.2.2:${AP_PORT}")"
  echo "$PAIR_OUT" | grep -q "encrypted=true"
  echo "$PAIR_OUT" | grep -q "Encrypted OPTIONS"

  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"pin":"4242","status_flags":76}' "$AP_URL/_mock/config" >/dev/null
  ! /boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 0000 > /tmp/cast_badpin.log 2>&1
  PIN_OUT="$(/boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 4242)"
  echo "$PIN_OUT" | grep -q "Encrypted OPTIONS + photo + play + stop succeeded"

  AP_REP="$(curl -fsS "$AP_URL/_mock/report")"
  echo "$AP_REP" | grep -q '"pair_setup_successes": 2'
  echo "$AP_REP" | grep -q '"pair_setup_failures": 1'
  echo "$AP_REP" | grep -q '"photos_received": 1'
  echo "$AP_REP" | grep -q '"play_requests": 1'
  echo "$AP_REP" | grep -q '"stop_requests": 1'
}

case_castv2_tls_and_mirroring() {
  /boot/system/apps/Cast --test-castv2 "10.0.2.2:${CAST_PORT}"
  /boot/system/apps/Cast --mirror-castv2 "10.0.2.2:${CAST_PORT}"
  CAST_REP="$(curl -fsS "$CAST_REP_URL")"
  echo "$CAST_REP" | grep -q '"CC1AD845"'
  echo "$CAST_REP" | grep -q '"screen.mjpg"'
  echo "$CAST_REP" | grep -q '"stops": 1'
}

case_mdns_discovery() {
  if [ -n "$MDNS_PID" ] && /boot/system/bin/renku-mdnsd --help 2>&1 | grep -q -- "--target"; then
    DISC_OUT="$(/boot/system/apps/Cast --discover)"
    echo "$DISC_OUT"
    echo "$DISC_OUT" | grep -q "Mock Apple TV"
    echo "$DISC_OUT" | grep -q "Mock Chromecast"
  fi
}

case_gui_send_and_receiver() {
  /boot/system/apps/Cast --demo --light --locale fr < /dev/null > /tmp/cast_send.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Cast" 15
  sleep 2.5
  e2e_screenshot cast_send_light_fr
  kill -0 "$PID"
  e2e_kill_app "apps/Cast"
  wait "$PID" 2>/dev/null || true

  /boot/system/apps/Cast --receiver --dark --locale en < /dev/null > /tmp/cast_recv.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Cast" 15
  sleep 2.5
  e2e_screenshot cast_receiver_dark_en
  kill -0 "$PID"
  e2e_kill_app "apps/Cast"
  wait "$PID" 2>/dev/null || true
}

e2e_run "Full ReceiverServer loopback (/info, HAP SRP-6a, photo 200/415, Off 403)" case_cli_and_receiver_loopback
e2e_run "Live Haiku BScreen JPEG capture & ScreenStreamServer token 200/404" case_bscreen_stream_and_token_auth
e2e_run "AirPlay 2 HAP transient & PIN pairing (wrong PIN fail + encrypted photo/play/stop)" case_airplay_transient_and_pin_pairing
e2e_run "Google Cast v2 TLS (PING, GET_STATUS, SET_VOLUME, LAUNCH, LOAD, STOP)" case_castv2_tls_and_mirroring
e2e_run "Live mDNS discovery via renku-mdnsd (Mock Apple TV + Mock Chromecast)" case_mdns_discovery
e2e_run "GUI Send (Light FR) and Receiver (Dark EN)" case_gui_send_and_receiver

[ -n "$MDNS_PID" ] && kill -TERM "$MDNS_PID" 2>/dev/null || true
