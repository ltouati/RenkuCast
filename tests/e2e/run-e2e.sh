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
  /boot/system/apps/Cast --test-gui-capture-quit
}

case_airplay_transient_and_pin_pairing() {
  curl -fsS "$AP_URL/info" -o /tmp/airplay_info.bplist
  test -s /tmp/airplay_info.bplist

  PAIR_OUT="$(/boot/system/apps/Cast --pair-airplay "10.0.2.2:${AP_PORT}")"
  echo "$PAIR_OUT" | grep -q "encrypted=true"
  echo "$PAIR_OUT" | grep -q "Encrypted OPTIONS"

  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"pin":"4242","status_flags":1604}' "$AP_URL/_mock/config" >/dev/null
  ! /boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 0000 > /tmp/cast_badpin.log 2>&1
  PIN_OUT="$(/boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 4242)"
  echo "$PIN_OUT" | grep -q "Encrypted OPTIONS + photo + play + stop + zero-PIN Pair-Verify reconnect succeeded"

  # Verify HAP backoff [03] retry delay propagation
  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"backoff_secs":120}' "$AP_URL/_mock/config" >/dev/null
  ! /boot/system/apps/Cast --pair-airplay-pin "10.0.2.2:${AP_PORT}" 4242 > /tmp/cast_backoff.log 2>&1
  grep -q 'HAP error \[03\] (retry after 120s)' /tmp/cast_backoff.log
  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"backoff_secs":0}' "$AP_URL/_mock/config" >/dev/null

  # Verify tvOS 27 AirPlay 2 VideoV2 HLS path when PUT /photo returns 501
  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"photo_not_implemented":true}' "$AP_URL/_mock/config" >/dev/null
  AP2_OUT="$(/boot/system/apps/Cast --cast-airplay2 "10.0.2.2:${AP_PORT}" 4242)"
  echo "$AP2_OUT" | grep -q "AirPlay 2 VideoV2 HLS (SETUP type 130 + EventChannel + /command + feedback + TEARDOWN) succeeded"
  curl -fsS -X POST -H "Content-Type: application/json" \
    -d '{"photo_not_implemented":false}' "$AP_URL/_mock/config" >/dev/null

  AP_REP="$(curl -fsS "$AP_URL/_mock/report")"
  echo "$AP_REP" | grep -q '"pair_pin_starts": 4'
  echo "$AP_REP" | grep -q '"RenkuOS"'
  echo "$AP_REP" | grep -q '"pair_setup_successes": 3'
  echo "$AP_REP" | grep -q '"pair_setup_m5_successes": 2'
  echo "$AP_REP" | grep -q '"pair_verify_successes": 3'
  echo "$AP_REP" | grep -q '"airplay2_stream_setups": 1'
  echo "$AP_REP" | grep -q '"event_channel_connections": 1'
  echo "$AP_REP" | grep -q '"insertPlayQueueItem"'
  echo "$AP_REP" | grep -q '"setRate"'
  echo "$AP_REP" | grep -q 'stream.m3u8'
  echo "$AP_REP" | grep -q '"pair_setup_failures": 1'
  echo "$AP_REP" | grep -q '"photos_received": 1'
  echo "$AP_REP" | grep -q '"play_requests": 2'
  echo "$AP_REP" | grep -q '"stop_requests": 2'
}

case_castv2_tls_and_mirroring() {
  /boot/system/apps/Cast --test-castv2 "10.0.2.2:${CAST_PORT}"
  /boot/system/apps/Cast --mirror-castv2 "10.0.2.2:${CAST_PORT}"
  CAST_REP="$(curl -fsS "$CAST_REP_URL")"
  echo "$CAST_REP" | grep -q '"CC1AD845"'
  echo "$CAST_REP" | grep -q 'screen.mjpg'
  echo "$CAST_REP" | grep -q '"stops": 1'
}

case_mdns_discovery() {
  if [ -z "${RENKU_MOCK_MDNS_PORT:-}" ]; then
    echo "FAIL: RENKU_MOCK_MDNS_PORT is not set in E2E environment" >&2
    return 1
  fi
  if [ ! -x /boot/system/bin/renku-mdnsd ]; then
    echo "FAIL: /boot/system/bin/renku-mdnsd is missing or not executable" >&2
    return 1
  fi
  if ! /boot/system/bin/renku-mdnsd --help 2>&1 | grep -q -- "--target"; then
    echo "FAIL: renku-mdnsd does not support --target required for mock mDNS E2E" >&2
    return 1
  fi
  if [ -z "$MDNS_PID" ] || ! kill -0 "$MDNS_PID" 2>/dev/null; then
    echo "FAIL: renku-mdnsd is not running (see /tmp/cast_mdns.log)" >&2
    cat /tmp/cast_mdns.log >&2 || true
    return 1
  fi
  DISC_OUT="$(/boot/system/apps/Cast --discover)"
  echo "$DISC_OUT"
  echo "$DISC_OUT" | grep -q "Mock Apple TV"
  echo "$DISC_OUT" | grep -q "Mock Chromecast"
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

case_interactive_receiver_loopback_mirror() {
  local SIG="application/x-vnd.RenkuOS-Cast"
  e2e_kill_app "apps/Cast" || true
  /boot/system/apps/Cast --receiver --receiver-mode network --dark --locale en \
    < /dev/null > /tmp/cast_recv_mirror.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Cast" 15

  # Wait for live ReceiverServer on port 7000 to respond to GET /info
  local READY=0
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:7000/info -o /tmp/cast_live_info.bplist 2>/dev/null; then
      READY=1
      break
    fi
    sleep 0.5
  done
  test "$READY" -eq 1
  test -s /tmp/cast_live_info.bplist

  local BEFORE_COUNT
  BEFORE_COUNT="$(hey -o "$SIG" count Window 2>/dev/null | tr -d '[:space:]' || echo 0)"
  echo "Cast window count before PUT /photo: ${BEFORE_COUNT}"
  test "$BEFORE_COUNT" -eq 1

  # Push live encrypted HAP PUT /photo over loopback without sending POST /stop
  /boot/system/apps/Cast --send-photo 127.0.0.1:7000

  # Wait for MirrorView to open as a second window and verify its title
  local WIN_COUNT=0
  for _ in $(seq 1 25); do
    WIN_COUNT="$(hey -o "$SIG" count Window 2>/dev/null | tr -d '[:space:]' || echo 0)"
    if [ "$WIN_COUNT" -ge 2 ]; then
      break
    fi
    sleep 0.4
  done
  echo "Cast window count after PUT /photo: ${WIN_COUNT}"
  test "$WIN_COUNT" -ge 2

  local FOUND_MIRROR=0
  for idx in 0 1 2; do
    local TITLE
    TITLE="$(hey -o "$SIG" get Title of Window "$idx" 2>/dev/null || true)"
    echo "Window ${idx} title: ${TITLE}"
    if echo "$TITLE" | grep -q "AirPlay"; then
      FOUND_MIRROR=1
      break
    fi
  done
  test "$FOUND_MIRROR" -eq 1

  e2e_screenshot cast_receiver_mirror_live
  kill -0 "$PID"
  hey "$SIG" quit >/dev/null 2>&1 || e2e_kill_app "apps/Cast"
  for _ in $(seq 1 10); do
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.4
  done
  e2e_kill_app "apps/Cast" || true
  wait "$PID" 2>/dev/null || true
  ! grep -qi "panicked" /tmp/cast_recv_mirror.log
}

e2e_run "Full ReceiverServer loopback (/info, HAP SRP-6a, photo 200/415, Off 403)" case_cli_and_receiver_loopback
e2e_run "Live Haiku BScreen JPEG capture & ScreenStreamServer token 200/404" case_bscreen_stream_and_token_auth
e2e_run "AirPlay 2 HAP transient & PIN pairing (wrong PIN fail + encrypted photo/play/stop)" case_airplay_transient_and_pin_pairing
e2e_run "Google Cast v2 TLS (PING, GET_STATUS, SET_VOLUME, LAUNCH, LOAD, STOP)" case_castv2_tls_and_mirroring
e2e_run "Live mDNS discovery via renku-mdnsd (Mock Apple TV + Mock Chromecast)" case_mdns_discovery
e2e_run "GUI Send (Light FR) and Receiver (Dark EN)" case_gui_send_and_receiver
e2e_run "Interactive Receiver loopback PUT /photo opens MirrorView window" case_interactive_receiver_loopback_mirror

[ -n "$MDNS_PID" ] && kill -TERM "$MDNS_PID" 2>/dev/null || true
