// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use gpui::{
    AppContext, Bounds, Context, FocusHandle, Focusable, ImageSource, InteractiveElement,
    IntoElement, KeyDownEvent, MouseButton, MouseMoveEvent, MouseUpEvent, ObjectFit, ParentElement,
    Render, RenderImage, ScrollDelta, ScrollEvent, SharedString, StatefulInteractiveElement,
    Styled, StyledImage, TitlebarOptions, Window, WindowBounds, WindowHandle, WindowOptions, div,
    img, px, rgb, size,
};
use std::sync::Arc;
use renku_cast::airplay_client::{AirPlayClient, PendingHapPairing};
use renku_cast::castv2_client::CastV2Client;
use renku_cast::companion::{BoundedLog, CompanionReceiver, find_companion_binary};
use renku_cast::hap::AirPlayPairingStore;
use renku_cast::i18n::Catalog;
use renku_cast::mdns::{CastProtocol, DiscoveredDevice, discover_lan_devices};
use renku_cast::receiver::{
    ActiveSession, ConsentPayload, ConsentRequest, ReceiverMode, ReceiverState,
    compute_mirror_window_size, is_lan_ipv4,
};
use renku_cast::receiver_server::{ReceiverEvent, ReceiverServer};
use renku_cast::stream_server::{ScreenStreamServer, encode_screen_jpeg};
use renku_kit::animation::{Edge, Motion, RenkuAnimateExt, Transition, ms};
use renku_kit::dialog::{
    DIALOG_MAX_WIDTH, DIALOG_MIN_WIDTH, DialogAction, DialogSpec, renku_dialog_modal_animated,
};
use renku_kit::scrollbar::{ScrollBarState, renku_vertical_scrollbar};
use renku_kit::{CaretBlinkState, HaikuTheme, format_localized_single_pass};
use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

enum SenderCmd {
    SetVolume(f32),
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastTab {
    Sender,
    Receiver,
}

const BASE_WINDOW_HEIGHT_PX: f32 = 440.0;
const BASE_TOOLBAR_HEIGHT_PX: f32 = 48.0;
const BASE_DEVICE_ROW_PITCH_PX: f32 = 72.0;
const BASE_CHROME_OVERHEAD_PX: f32 = 144.0;
const BASE_PIN_BOX_WIDTH_PX: f32 = 46.0;
const BASE_PIN_BOX_HEIGHT_PX: f32 = 54.0;
const BASE_PIN_BOX_GAP_PX: f32 = 10.0;
const BASE_PIN_DIALOG_WIDTH_PX: f32 = 340.0;
const BASE_RECEIVER_STAGE_MIN_H_PX: f32 = 120.0;

const BANNER_INFO_TTL: Duration = Duration::from_secs(3);
const BANNER_ERROR_TTL: Duration = Duration::from_secs(8);

const COMPANION_ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(33);
const COMPANION_IDLE_POLL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq)]
struct ChromeMetrics {
    scale: f32,
    toolbar_height: f32,
    row_pitch: f32,
    visible_device_rows: usize,
    scrollbar_height: f32,
    pin_box_width: f32,
    pin_box_height: f32,
    pin_box_gap: f32,
    pin_dialog_base_width: f32,
    pin_dialog_effective_width: f32,
    receiver_stage_min_h: f32,
}

impl ChromeMetrics {
    fn ui_scale(theme: &HaikuTheme) -> f32 {
        let size = if theme.plain_font_size.is_finite() {
            theme.plain_font_size
        } else {
            12.0
        };
        (size / 12.0).clamp(1.0, 2.0)
    }

    fn for_window(theme: &HaikuTheme, viewport_height: f32) -> Self {
        let scale = Self::ui_scale(theme);
        let toolbar_height = (BASE_TOOLBAR_HEIGHT_PX * scale).round();
        let row_pitch = (BASE_DEVICE_ROW_PITCH_PX * scale).round();
        let effective_vh = if viewport_height.is_finite() && viewport_height > 0.0 {
            viewport_height
        } else {
            (BASE_WINDOW_HEIGHT_PX * scale).round()
        };
        let chrome_overhead = (BASE_CHROME_OVERHEAD_PX * scale).round();
        let avail_list_h = (effective_vh - chrome_overhead).max(row_pitch);
        let visible_device_rows = ((avail_list_h / row_pitch).floor() as usize).max(1);
        let scrollbar_height = (visible_device_rows as f32 * row_pitch).min(avail_list_h);
        let pin_box_width = (BASE_PIN_BOX_WIDTH_PX * scale).round();
        let pin_box_height = (BASE_PIN_BOX_HEIGHT_PX * scale).round();
        let pin_box_gap = (BASE_PIN_BOX_GAP_PX * scale).round();
        let pin_dialog_base_width = BASE_PIN_DIALOG_WIDTH_PX;
        let pin_dialog_effective_width = (BASE_PIN_DIALOG_WIDTH_PX * scale)
            .round()
            .clamp(DIALOG_MIN_WIDTH, DIALOG_MAX_WIDTH);
        let receiver_stage_min_h = (BASE_RECEIVER_STAGE_MIN_H_PX * scale).round();
        Self {
            scale,
            toolbar_height,
            row_pitch,
            visible_device_rows,
            scrollbar_height,
            pin_box_width,
            pin_box_height,
            pin_box_gap,
            pin_dialog_base_width,
            pin_dialog_effective_width,
            receiver_stage_min_h,
        }
    }

    fn px_scaled(&self, base: f32) -> f32 {
        (base * self.scale).round()
    }
}

fn companion_poll_interval(has_active_session: bool) -> Duration {
    if has_active_session {
        COMPANION_ACTIVE_POLL_INTERVAL
    } else {
        COMPANION_IDLE_POLL_INTERVAL
    }
}

fn banner_ttl(is_error: bool) -> Duration {
    if is_error {
        BANNER_ERROR_TTL
    } else {
        BANNER_INFO_TTL
    }
}

struct DecodedFrame {
    image: Arc<RenderImage>,
    width: u32,
    height: u32,
}

struct MirrorView {
    frame: Option<DecodedFrame>,
    last_is_landscape: bool,
}

impl MirrorView {
    fn new(initial: DecodedFrame) -> Self {
        let last_is_landscape = initial.width > initial.height;
        Self {
            frame: Some(initial),
            last_is_landscape,
        }
    }

    fn set_frame(&mut self, next: DecodedFrame, window: &mut Window, cx: &mut Context<Self>) {
        let next_is_landscape = next.width > next.height;
        if next_is_landscape != self.last_is_landscape {
            self.last_is_landscape = next_is_landscape;
            let (w, h) = compute_mirror_window_size(next.width, next.height);
            window.resize(size(px(w), px(h)));
        }
        if let Some(prev) = self.frame.replace(next) {
            let _ = window.drop_image(prev.image);
        }
        cx.notify();
        window.refresh();
    }
}

impl Render for MirrorView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .bg(rgb(0x0B0D12))
            .flex()
            .items_center()
            .justify_center()
            .children(self.frame.as_ref().map(|f| {
                img(ImageSource::Render(Arc::clone(&f.image)))
                    .size_full()
                    .object_fit(ObjectFit::Contain)
            }))
    }
}

pub struct CastView {
    focus_handle: FocusHandle,
    theme: HaikuTheme,
    metrics: ChromeMetrics,
    catalog: Catalog,
    demo_mode: bool,
    active_tab: CastTab,
    scanning: bool,
    connecting_ip: Option<Ipv4Addr>,
    connect_gen: u64,
    devices: Vec<DiscoveredDevice>,
    selected_device: Option<usize>,
    device_scroll: ScrollBarState,
    sender_session: Option<ActiveSession>,
    session_cmd_tx: Option<mpsc::Sender<SenderCmd>>,
    session_worker: Option<thread::JoinHandle<()>>,
    _session_watch_task: Option<gpui::Task<()>>,
    pin_prompt_device: Option<DiscoveredDevice>,
    pin_input: String,
    pin_error: Option<String>,
    pin_caret_blink: CaretBlinkState,
    pending_hap: Option<PendingHapPairing>,
    receiver: ReceiverState,
    receiver_gen: u64,
    receiver_server: Option<ReceiverServer>,
    companion_receiver: Option<CompanionReceiver>,
    mirror_window: Option<WindowHandle<MirrorView>>,
    mirror_window_opening: bool,
    mirror_window_dismissed: bool,
    mirror_gen: u64,
    last_received_jpeg: Option<Vec<u8>>,
    decoding_frame: bool,
    _receiver_poll_task: Option<gpui::Task<()>>,
    banner: Option<(String, bool, Instant)>,
    banner_gen: u64,
    _banner_timer_task: Option<gpui::Task<()>>,
}

impl CastView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        initial_tab: CastTab,
        initial_receiver_mode: ReceiverMode,
        demo_mode: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);

        let mut devices = Vec::new();
        let mut receiver = ReceiverState::default();

        if demo_mode {
            devices = vec![
                DiscoveredDevice {
                    name: "Living Room Apple TV".into(),
                    host: "Living-Room-Apple-TV._airplay._tcp.local".into(),
                    ip: Ipv4Addr::new(192, 168, 86, 24),
                    port: 7000,
                    protocol: CastProtocol::AirPlay,
                    model: "AirPlay".into(),
                },
                DiscoveredDevice {
                    name: "Office Nest Hub".into(),
                    host: "Office-Nest-Hub._googlecast._tcp.local".into(),
                    ip: Ipv4Addr::new(192, 168, 86, 45),
                    port: 8009,
                    protocol: CastProtocol::GoogleCast,
                    model: "Google Cast".into(),
                },
            ];
            receiver.set_mode(ReceiverMode::AskFirst);
            receiver.pending_consent = Some(ConsentRequest {
                sender_name: "MacBook Pro".into(),
                sender_ip: Ipv4Addr::new(192, 168, 86, 19),
                protocol: CastProtocol::AirPlay,
                payload: ConsentPayload::None,
            });
        }

        let metrics =
            ChromeMetrics::for_window(&theme, f32::from(window.viewport_size().height));
        let selected_device = if devices.is_empty() { None } else { Some(0) };
        let device_scroll =
            ScrollBarState::with_bounds(devices.len(), metrics.visible_device_rows);
        let entity_close = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_window, cx| {
            let _ = entity_close.update(cx, |view, cx| {
                view.shutdown_before_quit(cx);
            });
            true
        });
        cx.on_app_quit(move |view, cx| {
            view.shutdown_before_quit(cx);
            async {}
        })
        .detach();
        let mut view = Self {
            focus_handle,
            theme,
            metrics,
            catalog,
            demo_mode,
            active_tab: initial_tab,
            scanning: false,
            connecting_ip: None,
            connect_gen: 0,
            devices,
            selected_device,
            device_scroll,
            sender_session: None,
            session_cmd_tx: None,
            session_worker: None,
            _session_watch_task: None,
            pin_prompt_device: None,
            pin_input: String::new(),
            pin_error: None,
            pin_caret_blink: CaretBlinkState::new(),
            pending_hap: None,
            receiver,
            receiver_gen: 0,
            receiver_server: None,
            companion_receiver: None,
            mirror_window: None,
            mirror_window_opening: false,
            mirror_window_dismissed: false,
            mirror_gen: 0,
            last_received_jpeg: None,
            decoding_frame: false,
            _receiver_poll_task: None,
            banner: None,
            banner_gen: 0,
            _banner_timer_task: None,
        };
        if !demo_mode {
            view.rescan(cx);
            if initial_receiver_mode != ReceiverMode::Off {
                view.set_receiver_mode(initial_receiver_mode, cx);
            }
        }
        view
    }

    fn tr(&self, key: &str) -> String {
        self.catalog.tr(key).to_string()
    }

    fn set_banner(&mut self, msg: impl Into<String>, is_error: bool, cx: &mut Context<Self>) {
        self.set_banner_with_ttl(msg, is_error, banner_ttl(is_error), cx);
    }

    fn set_banner_with_ttl(
        &mut self,
        msg: impl Into<String>,
        is_error: bool,
        ttl: Duration,
        cx: &mut Context<Self>,
    ) {
        self.banner_gen = self.banner_gen.wrapping_add(1);
        let gen_id = self.banner_gen;
        self.banner = Some((msg.into(), is_error, Instant::now() + ttl));
        self._banner_timer_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(ttl).await;
            let _ = this.update(cx, |view, cx| {
                if view.banner_gen == gen_id {
                    view.banner = None;
                    view._banner_timer_task = None;
                    cx.notify();
                }
            });
        }));
    }

    fn clear_banner(&mut self) {
        self.banner_gen = self.banner_gen.wrapping_add(1);
        self.banner = None;
        self._banner_timer_task = None;
    }

    fn apply_scan_results(&mut self, mut found: Vec<DiscoveredDevice>) {
        if self.demo_mode && found.is_empty() {
            return;
        }
        if let Some(active) = &self.sender_session
            && !found.iter().any(|d| d.ip == active.peer_ip)
        {
            if let Some(existing) = self.devices.iter().find(|d| d.ip == active.peer_ip).cloned() {
                found.insert(0, existing);
            } else {
                found.insert(
                    0,
                    DiscoveredDevice {
                        name: active.peer_name.clone(),
                        host: format!("{}.local", active.peer_ip),
                        ip: active.peer_ip,
                        port: if active.protocol == CastProtocol::GoogleCast {
                            8009
                        } else {
                            7000
                        },
                        protocol: active.protocol,
                        model: active.protocol.label().into(),
                    },
                );
            }
        }
        self.devices = found;
        self.device_scroll
            .update_bounds(self.devices.len(), self.metrics.visible_device_rows);
        if self.devices.is_empty() {
            self.selected_device = None;
        } else if self.selected_device.is_none_or(|i| i >= self.devices.len()) {
            self.selected_device = Some(0);
        }
    }

    fn rescan(&mut self, cx: &mut Context<Self>) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        cx.spawn(async move |this, cx| {
            let found = cx
                .background_executor()
                .spawn(async { discover_lan_devices(Duration::from_millis(450)) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.scanning = false;
                view.apply_scan_results(found);
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_device_at(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(dev) = self.devices.get(idx).cloned() else {
            return;
        };
        self.selected_device = Some(idx);

        // If already casting to this device, stop cleanly.
        if self
            .sender_session
            .as_ref()
            .is_some_and(|s| s.peer_ip == dev.ip)
        {
            self.disconnect_active_session_async(cx);
            self.set_banner(self.tr("Stopped casting"), false, cx);
            cx.notify();
            return;
        }

        if self.connecting_ip.is_some() {
            return;
        }
        if !is_lan_ipv4(dev.ip) {
            self.set_banner(
                self.tr("Device is not on your local Wi-Fi network"),
                true,
                cx,
            );
            cx.notify();
            return;
        }

        self.disconnect_active_session_async(cx);
        self.pin_prompt_device = None;
        self.pin_input.clear();
        self.pin_error = None;
        self.pin_caret_blink.disarm();
        self.pending_hap = None;
        self.start_connect_with_pin(dev, None, cx);
    }

    fn cancel_pin_prompt(&mut self) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        self.connecting_ip = None;
        self.pin_prompt_device = None;
        self.pin_input.clear();
        self.pin_error = None;
        self.pin_caret_blink.disarm();
        self.pending_hap = None;
        self.clear_banner();
    }

    fn format_backoff_localized(&self, err: &str) -> String {
        format_backoff_hint_with(err, |k| self.tr(k))
    }

    fn start_connect_with_pin(
        &mut self,
        dev: DiscoveredDevice,
        pin: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        let gen_id = self.connect_gen;
        self.connecting_ip = Some(dev.ip);
        self.pin_caret_blink.disarm();
        self.clear_banner();
        if pin.is_some() {
            self.pin_error = None;
        }
        let pending_hap = self.pending_hap.take();
        cx.notify();

        enum PinPromptError {
            WrongPin,
            Expired,
        }

        enum ConnectOutcome {
            Connected(mpsc::Sender<SenderCmd>, thread::JoinHandle<()>, String),
            NeedPin {
                pending: Box<PendingHapPairing>,
                error: Option<PinPromptError>,
            },
            Backoff(String),
            Failed(String),
        }

        cx.spawn(async move |this, cx| {
            let dev_bg = dev.clone();
            let pin_bg = pin.clone();
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    let is_airplay = matches!(
                        dev_bg.protocol,
                        CastProtocol::AirPlay | CastProtocol::RaopAudio
                    );
                    let probed_info = if is_airplay && pin_bg.is_none() && pending_hap.is_none() {
                        AirPlayClient::probe_device_info(dev_bg.ip, dev_bg.port)
                    } else {
                        None
                    };
                    let probed_device_id = probed_info
                        .as_ref()
                        .and_then(|info| info.device_id.clone());

                    // Fast path: if we already paired with this Apple TV earlier,
                    // authenticate directly via POST /pair-verify with zero PIN prompt.
                    if is_airplay
                        && pin_bg.is_none()
                        && pending_hap.is_none()
                        && let Some(ref dev_id) = probed_device_id
                        && let Some(saved_creds) = AirPlayPairingStore::load(dev_id)
                    {
                        match AirPlayClient::connect_hap_verify(
                            dev_bg.ip,
                            dev_bg.port,
                            &saved_creds,
                        ) {
                            Ok(client) => {
                                return match start_airplay_streaming_session(&dev_bg, client) {
                                    Ok((tx, handle, detail)) => {
                                        ConnectOutcome::Connected(tx, handle, detail)
                                    }
                                    Err(err) => ConnectOutcome::Failed(err),
                                };
                            }
                            Err(e) if e.contains("HAP error [03]") => {
                                return ConnectOutcome::Backoff(e);
                            }
                            Err(_) => {
                                // Stale pairing (e.g. Apple TV reset pairings): clear and fall
                                // through to interactive PIN pairing.
                                let _ = AirPlayPairingStore::remove(dev_id);
                            }
                        }
                    }

                    // On initial click (no PIN typed yet), check GET /info statusFlags so
                    // Apple TVs advertising PIN / OneTimePairingRequired (0x200) open a single
                    // clean /pair-pin-start + M1->M2 pairing session without triggering HAP
                    // backoff. If the Apple TV returns HAP error [03], show a cooldown banner
                    // instead of popping an empty PIN modal with nothing on the TV screen.
                    if is_airplay
                        && pin_bg.is_none()
                        && pending_hap.is_none()
                        && probed_info.as_ref().is_some_and(|info| {
                            AirPlayClient::status_flags_require_pin(info.status_flags)
                        })
                    {
                        return match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                            Ok(pending) => ConnectOutcome::NeedPin {
                                pending: Box::new(pending),
                                error: None,
                            },
                            Err(e) if e.contains("HAP error [03]") => ConnectOutcome::Backoff(e),
                            Err(e) => ConnectOutcome::Failed(e),
                        };
                    }

                    match open_real_cast_session(
                        &dev_bg,
                        pin_bg.as_deref(),
                        pending_hap,
                        probed_device_id.as_deref(),
                    ) {
                        Ok((tx, handle, detail)) => ConnectOutcome::Connected(tx, handle, detail),
                        Err(err) => {
                            let wrong_pin = err.contains("HAP error [02]");
                            let backoff = err.contains("HAP error [03]");
                            let expired = err.contains("PIN session expired");
                            if is_airplay && backoff {
                                // Never hammer Apple TV during HAP backoff or show a PIN modal
                                // when the TV is not displaying any PIN.
                                ConnectOutcome::Backoff(err)
                            } else if is_airplay && expired {
                                match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                                    Ok(next_pending) => ConnectOutcome::NeedPin {
                                        pending: Box::new(next_pending),
                                        error: Some(PinPromptError::Expired),
                                    },
                                    Err(e) if e.contains("HAP error [03]") => {
                                        ConnectOutcome::Backoff(e)
                                    }
                                    Err(e) => ConnectOutcome::Failed(e),
                                }
                            } else if is_airplay && wrong_pin {
                                // Brief pause so receiver clears prior M1 before opening a fresh M1->M2.
                                thread::sleep(Duration::from_millis(650));
                                match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                                    Ok(next_pending) => ConnectOutcome::NeedPin {
                                        pending: Box::new(next_pending),
                                        error: pin_bg.is_some().then_some(PinPromptError::WrongPin),
                                    },
                                    Err(e) if e.contains("HAP error [03]") => {
                                        ConnectOutcome::Backoff(e)
                                    }
                                    Err(e) => ConnectOutcome::Failed(e),
                                }
                            } else {
                                ConnectOutcome::Failed(err)
                            }
                        }
                    }
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                if view.connect_gen != gen_id {
                    if let ConnectOutcome::Connected(tx, handle, _) = outcome {
                        cx.background_executor()
                            .spawn(async move {
                                let _ = tx.send(SenderCmd::Stop);
                                let _ = handle.join();
                            })
                            .detach();
                    }
                    return;
                }
                view.connecting_ip = None;
                match outcome {
                    ConnectOutcome::Connected(cmd_tx, worker, detail) => {
                        view.pin_prompt_device = None;
                        view.pin_input.clear();
                        view.pin_error = None;
                        view.pin_caret_blink.disarm();
                        view.pending_hap = None;
                        view.install_sender_session(
                            cmd_tx,
                            worker,
                            ActiveSession {
                                peer_name: dev.name.clone(),
                                peer_ip: dev.ip,
                                protocol: dev.protocol,
                                media_title: detail,
                                volume_pct: 80,
                                paused: false,
                                is_receiving: false,
                            },
                            cx,
                        );
                    }
                    ConnectOutcome::NeedPin { pending, error } => {
                        view.pin_prompt_device = Some(dev.clone());
                        view.pin_input.clear();
                        view.pin_error = error.map(|e| match e {
                            PinPromptError::WrongPin => {
                                view.tr("Incorrect PIN — please try again.")
                            }
                            PinPromptError::Expired => {
                                view.tr("PIN expired — enter the new code.")
                            }
                        });
                        view.pin_caret_blink.reset();
                        view.pending_hap = Some(*pending);
                        view.clear_banner();
                    }
                    ConnectOutcome::Backoff(raw) => {
                        view.pin_prompt_device = None;
                        view.pin_input.clear();
                        view.pin_error = None;
                        view.pin_caret_blink.disarm();
                        view.pending_hap = None;
                        let msg = view.format_backoff_localized(&raw);
                        view.set_banner(msg, true, cx);
                    }
                    ConnectOutcome::Failed(err) => {
                        view.pin_prompt_device = None;
                        view.pin_input.clear();
                        view.pin_error = None;
                        view.pin_caret_blink.disarm();
                        view.pending_hap = None;
                        let msg = view.tr(friendly_connect_error_key(&err));
                        view.set_banner(msg, true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn install_sender_session(
        &mut self,
        cmd_tx: mpsc::Sender<SenderCmd>,
        worker: thread::JoinHandle<()>,
        session: ActiveSession,
        cx: &mut Context<Self>,
    ) {
        let gen_id = self.connect_gen;
        self.session_cmd_tx = Some(cmd_tx);
        self.session_worker = Some(worker);
        self.sender_session = Some(session);
        self.clear_banner();
        self._session_watch_task = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;
                let keep_watching = this
                    .update(cx, |view, cx| {
                        if view.connect_gen != gen_id {
                            return false;
                        }
                        if view
                            .session_worker
                            .as_ref()
                            .is_some_and(|w| w.is_finished())
                        {
                            view.handle_worker_disconnected(cx);
                            return false;
                        }
                        view.session_worker.is_some()
                    })
                    .unwrap_or(false);
                if !keep_watching {
                    break;
                }
            }
        }));
    }

    fn handle_worker_disconnected(&mut self, cx: &mut Context<Self>) {
        if let Some(h) = self.session_worker.take() {
            let _ = h.join();
        }
        self.session_cmd_tx = None;
        self.sender_session = None;
        self._session_watch_task = None;
        self.set_banner(self.tr("Casting ended"), false, cx);
        cx.notify();
    }

    fn disconnect_active_session_async(&mut self, cx: &mut Context<Self>) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        self.connecting_ip = None;
        self._session_watch_task = None;
        let tx = self.session_cmd_tx.take();
        let worker = self.session_worker.take();
        self.sender_session = None;
        if tx.is_some() || worker.is_some() {
            cx.background_executor()
                .spawn(async move {
                    if let Some(tx) = tx {
                        let _ = tx.send(SenderCmd::Stop);
                    }
                    if let Some(worker) = worker {
                        let _ = worker.join();
                    }
                })
                .detach();
        }
    }

    fn disconnect_active_session_sync(&mut self) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        self.connecting_ip = None;
        self._session_watch_task = None;
        if let Some(tx) = self.session_cmd_tx.take() {
            let _ = tx.send(SenderCmd::Stop);
        }
        if let Some(worker) = self.session_worker.take() {
            let _ = worker.join();
        }
        self.sender_session = None;
    }

    /// Tears down any active cast/receiver session and releases the cached
    /// Haiku `BBitmap` while `be_app` is still alive, before `BApplication` exits.
    fn shutdown_before_quit(&mut self, cx: &mut Context<Self>) {
        self.pin_caret_blink.disarm();
        self.clear_banner();
        self.close_mirror_window(cx);
        self.disconnect_active_session_sync();
        self._receiver_poll_task = None;
        if let Some(mut comp) = self.companion_receiver.take() {
            comp.stop();
        }
        if let Some(mut srv) = self.receiver_server.take() {
            srv.shutdown();
        }
        renku_screen_grab::shutdown_screen_cache();
    }

    fn close_mirror_window(&mut self, cx: &mut Context<Self>) {
        self.mirror_gen = self.mirror_gen.wrapping_add(1);
        self.last_received_jpeg = None;
        self.mirror_window_opening = false;
        self.mirror_window_dismissed = false;
        if let Some(handle) = self.mirror_window.take() {
            let _ = handle.update(cx, |mirror, window, _| {
                if let Some(prev) = mirror.frame.take() {
                    let _ = window.drop_image(prev.image);
                }
                window.remove_window();
            });
        }
    }

    fn present_received_frame(
        &mut self,
        frame: DecodedFrame,
        title: &str,
        force_open: bool,
        cx: &mut Context<Self>,
    ) {
        if force_open {
            self.mirror_window_dismissed = false;
        }
        if let Some(handle) = self.mirror_window {
            let updated = handle.update(cx, |mirror, window, cx| {
                mirror.set_frame(
                    DecodedFrame {
                        image: Arc::clone(&frame.image),
                        width: frame.width,
                        height: frame.height,
                    },
                    window,
                    cx,
                );
            });
            if updated.is_ok() {
                return;
            }
            self.mirror_window = None;
            if !force_open {
                self.mirror_window_dismissed = true;
                return;
            }
        }

        if self.mirror_window_dismissed || self.mirror_window_opening {
            return;
        }
        self.mirror_window_opening = true;
        let open_gen = self.mirror_gen;

        let (win_w, win_h) = compute_mirror_window_size(frame.width, frame.height);
        let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);
        let win_title: SharedString = title.to_string().into();
        let open_task = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(win_title),
                    ..Default::default()
                }),
                is_resizable: true,
                ..Default::default()
            },
            |_window, cx| cx.new(|_| MirrorView::new(frame)),
        );
        cx.spawn(async move |this, cx| {
            let res = open_task.await;
            let _ = this.update(cx, |v, cx| {
                v.mirror_window_opening = false;
                if let Ok(handle) = res {
                    if v.mirror_gen != open_gen {
                        let _ = handle.update(cx, |mirror, window, _| {
                            if let Some(prev) = mirror.frame.take() {
                                let _ = window.drop_image(prev.image);
                            }
                            window.remove_window();
                        });
                    } else {
                        v.mirror_window = Some(handle);
                    }
                }
            });
        })
        .detach();
    }

    fn decode_and_present_photo(
        &mut self,
        peer_ip: Ipv4Addr,
        bytes: Vec<u8>,
        cx: &mut Context<Self>,
    ) {
        if self.decoding_frame {
            return;
        }
        self.decoding_frame = true;
        let gen_id = self.mirror_gen;
        self.last_received_jpeg = Some(bytes.clone());
        cx.spawn(async move |this, cx| {
            let decoded = cx
                .background_executor()
                .spawn(async move { decode_to_render_image(&bytes) })
                .await;
            let _ = this.update(cx, |v, cx| {
                v.decoding_frame = false;
                if v.mirror_gen != gen_id || v.receiver.mode == ReceiverMode::Off {
                    return;
                }
                if let Some(frame) = decoded {
                    let peer_str = peer_ip.to_string();
                    let title = v.catalog.tr_fmt("AirPlay — {peer}", &[("{peer}", &peer_str)]);
                    v.present_received_frame(frame, &title, false, cx);
                    v.receiver.active_session = Some(ActiveSession {
                        peer_name: peer_str,
                        peer_ip,
                        protocol: CastProtocol::AirPlay,
                        media_title: "AirPlay".into(),
                        volume_pct: 80,
                        paused: false,
                        is_receiving: true,
                    });
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn activate_play_session(&mut self, peer_ip: Ipv4Addr, url: &str) {
        let safe_title = sanitize_ui_text(url, 128);
        self.receiver.active_session = Some(ActiveSession {
            peer_name: format!("{peer_ip}"),
            peer_ip,
            protocol: CastProtocol::AirPlay,
            media_title: if safe_title.is_empty() {
                "AirPlay".into()
            } else {
                safe_title
            },
            volume_pct: 80,
            paused: false,
            is_receiving: true,
        });
    }

    fn accept_pending_consent(&mut self, cx: &mut Context<Self>) {
        let Some(req) = self.receiver.accept_pending() else {
            return;
        };
        match req.payload {
            ConsentPayload::Photo(bytes) => {
                self.decode_and_present_photo(req.sender_ip, bytes, cx);
            }
            ConsentPayload::PlayUrl(url) => {
                self.activate_play_session(req.sender_ip, &url);
            }
            ConsentPayload::None => {}
        }
        cx.notify();
    }

    fn decline_pending_consent(&mut self, cx: &mut Context<Self>) {
        let Some(peer_ip) = self.receiver.decline_pending() else {
            return;
        };
        if let Some(srv) = &self.receiver_server {
            srv.disconnect_peer(peer_ip);
        }
        if self
            .receiver
            .active_session
            .as_ref()
            .is_some_and(|s| s.peer_ip == peer_ip)
        {
            self.receiver.active_session = None;
            self.close_mirror_window(cx);
        }
        cx.notify();
    }

    fn handle_receiver_events(
        &mut self,
        events: Vec<ReceiverEvent>,
        cx: &mut Context<Self>,
    ) -> bool {
        let changed = !events.is_empty();
        let mut latest_photo: Option<(Ipv4Addr, Vec<u8>)> = None;
        for ev in events {
            match ev {
                ReceiverEvent::Listening { .. } => {}
                ReceiverEvent::PinPrompt { .. } => {
                    self.set_banner(
                        self.tr("Pairing requested — enter PIN shown above"),
                        false,
                        cx,
                    );
                }
                ReceiverEvent::PhotoReceived {
                    peer_ip,
                    image_bytes,
                } => {
                    if self.receiver.mode == ReceiverMode::AskFirst
                        && self
                            .receiver
                            .active_session
                            .as_ref()
                            .is_none_or(|s| s.peer_ip != peer_ip)
                    {
                        self.receiver.pending_consent = Some(ConsentRequest {
                            sender_name: format!("{peer_ip}"),
                            sender_ip: peer_ip,
                            protocol: CastProtocol::AirPlay,
                            payload: ConsentPayload::bounded_photo(image_bytes),
                        });
                    } else {
                        latest_photo = Some((peer_ip, image_bytes));
                    }
                }
                ReceiverEvent::PlayRequested { peer_ip, url } => {
                    if self.receiver.mode == ReceiverMode::AskFirst
                        && self
                            .receiver
                            .active_session
                            .as_ref()
                            .is_none_or(|s| s.peer_ip != peer_ip)
                    {
                        self.receiver.pending_consent = Some(ConsentRequest {
                            sender_name: format!("{peer_ip}"),
                            sender_ip: peer_ip,
                            protocol: CastProtocol::AirPlay,
                            payload: ConsentPayload::bounded_url(url),
                        });
                    } else {
                        self.activate_play_session(peer_ip, &url);
                    }
                }
                ReceiverEvent::Stopped { .. } => {
                    latest_photo = None;
                    self.receiver.active_session = None;
                    self.close_mirror_window(cx);
                }
                ReceiverEvent::FairPlayUnsupported { .. } => {
                    self.set_banner(
                        self.tr("iPhone Screen Mirroring isn't supported yet — cast photos or videos, or mirror from another RenkuOS computer"),
                        true,
                        cx,
                    );
                }
                ReceiverEvent::Rejected { reason, .. } => {
                    let msg = self.tr(friendly_receiver_reject_key(&reason));
                    self.set_banner(msg, true, cx);
                }
            }
        }
        if let Some((peer_ip, bytes)) = latest_photo {
            self.decode_and_present_photo(peer_ip, bytes, cx);
        }
        changed
    }

    fn start_builtin_receiver_server(
        &mut self,
        next: ReceiverMode,
        fallback_err: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if let Some(srv) = &self.receiver_server {
            srv.set_mode(next);
            srv.set_pin(Some(self.receiver.pin_code.clone()));
            if let Some(err) = fallback_err {
                let msg = self.tr(friendly_receiver_start_error_key(&err));
                self.set_banner(msg, false, cx);
            } else {
                self.clear_banner();
            }
            return;
        }
        let started = ReceiverServer::start(7000, next, "RenkuOS".into())
            .or_else(|_| ReceiverServer::start(0, next, "RenkuOS".into()));
        match started {
            Ok(srv) => {
                srv.set_pin(Some(self.receiver.pin_code.clone()));
                self.receiver_server = Some(srv);
                self.decoding_frame = false;
                if let Some(err) = fallback_err {
                    let msg = self.tr(friendly_receiver_start_error_key(&err));
                    self.set_banner(msg, false, cx);
                } else {
                    self.clear_banner();
                }
                self._receiver_poll_task = Some(cx.spawn(async move |this, cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(250))
                            .await;
                        let keep = this
                            .update(cx, |view, cx| {
                                let events: Vec<ReceiverEvent> = {
                                    let Some(srv) = &view.receiver_server else {
                                        return false;
                                    };
                                    std::iter::from_fn(|| srv.try_recv_event()).collect()
                                };
                                if view.handle_receiver_events(events, cx) {
                                    cx.notify();
                                }
                                true
                            })
                            .unwrap_or(false);
                        if !keep {
                            break;
                        }
                    }
                }));
            }
            Err(err) => {
                self.receiver.set_mode(ReceiverMode::Off);
                let msg = self.tr(friendly_receiver_start_error_key(&err));
                self.set_banner(msg, true, cx);
            }
        }
    }

    fn disconnect_receiver_session(&mut self, cx: &mut Context<Self>) {
        let active_peer = self.receiver.active_session.take().map(|s| s.peer_ip);
        self.close_mirror_window(cx);
        if let Some(srv) = &self.receiver_server
            && let Some(peer_ip) = active_peer
        {
            srv.disconnect_peer(peer_ip);
        } else if self.companion_receiver.is_some() && self.receiver.mode != ReceiverMode::Off {
            let mode = self.receiver.mode;
            self.set_receiver_mode(mode, cx);
        }
        self.set_banner(self.tr("Disconnected"), false, cx);
        cx.notify();
    }

    fn set_receiver_mode(&mut self, next: ReceiverMode, cx: &mut Context<Self>) {
        self.receiver_gen = self.receiver_gen.wrapping_add(1);
        let rgen = self.receiver_gen;
        self.receiver.set_mode(next);
        self.receiver.active_session = None;
        self.receiver.pending_consent = None;
        self.close_mirror_window(cx);

        if next == ReceiverMode::Off {
            self._receiver_poll_task = None;
            let old_comp = self.companion_receiver.take();
            let old_srv = self.receiver_server.take();
            if old_comp.is_some() || old_srv.is_some() {
                cx.background_executor()
                    .spawn(async move {
                        if let Some(mut comp) = old_comp {
                            comp.stop();
                        }
                        if let Some(mut srv) = old_srv {
                            srv.shutdown();
                        }
                    })
                    .detach();
            }
            self.clear_banner();
            return;
        }

        if let Some(bin) = find_companion_binary() {
            self._receiver_poll_task = None;
            let old_srv = self.receiver_server.take();
            let old_comp = self.companion_receiver.take();
            let pin_code = self.receiver.pin_code.clone();
            self.clear_banner();
            cx.spawn(async move |this, cx| {
                let start_res = cx
                    .background_executor()
                    .spawn(async move {
                        if let Some(mut srv) = old_srv {
                            srv.shutdown();
                        }
                        if let Some(mut old) = old_comp {
                            old.stop();
                        }
                        CompanionReceiver::start(&bin, "RenkuOS", next, Some(pin_code.as_str()))
                    })
                    .await;

                let _ = this.update(cx, |view, cx| {
                    if view.receiver_gen != rgen {
                        if let Ok(mut stale_comp) = start_res {
                            cx.background_executor()
                                .spawn(async move {
                                    stale_comp.stop();
                                })
                                .detach();
                        }
                        return;
                    }
                    match start_res {
                        Ok(comp) => {
                            view.companion_receiver = Some(comp);
                            view.decoding_frame = false;
                            view.clear_banner();
                            view._receiver_poll_task = Some(cx.spawn(async move |this, cx| {
                                loop {
                                    let interval = this
                                        .update(cx, |view, _| {
                                            let active = view.receiver.active_session.is_some()
                                                || view.decoding_frame;
                                            companion_poll_interval(active)
                                        })
                                        .unwrap_or(COMPANION_IDLE_POLL_INTERVAL);
                                    cx.background_executor().timer(interval).await;
                                    let keep = this
                                        .update(cx, |view, cx| {
                                            let Some(comp) = &view.companion_receiver else {
                                                return false;
                                            };
                                            if comp.take_stream_ended() {
                                                view.receiver.active_session = None;
                                                view.close_mirror_window(cx);
                                                cx.notify();
                                                return true;
                                            }
                                            if !view.decoding_frame
                                                && let Some(bytes) = comp.try_recv_latest_frame()
                                            {
                                                view.decoding_frame = true;
                                                let gen_id = view.mirror_gen;
                                                view.last_received_jpeg = Some(bytes.clone());
                                                cx.spawn(async move |this, cx| {
                                                    let decoded = cx
                                                        .background_executor()
                                                        .spawn(async move {
                                                            decode_to_render_image(&bytes)
                                                        })
                                                        .await;
                                                    let _ = this.update(cx, |v, cx| {
                                                        v.decoding_frame = false;
                                                        if v.mirror_gen != gen_id {
                                                            return;
                                                        }
                                                        if let Some(frame) = decoded {
                                                            let win_title =
                                                                v.tr("AirPlay — RenkuOS");
                                                            v.present_received_frame(
                                                                frame,
                                                                &win_title,
                                                                false,
                                                                cx,
                                                            );
                                                            if v.receiver.active_session.is_none() {
                                                                let media_title =
                                                                    v.tr("Screen Mirroring");
                                                                v.receiver.active_session =
                                                                    Some(ActiveSession {
                                                                        peer_name: "AirPlay".into(),
                                                                        peer_ip: Ipv4Addr::LOCALHOST,
                                                                        protocol: CastProtocol::AirPlay,
                                                                        media_title,
                                                                        volume_pct: 80,
                                                                        paused: false,
                                                                        is_receiving: true,
                                                                    });
                                                            }
                                                            cx.notify();
                                                        }
                                                    });
                                                })
                                                .detach();
                                            }
                                            true
                                        })
                                        .unwrap_or(false);
                                    if !keep {
                                        break;
                                    }
                                }
                            }));
                        }
                        Err(err) => {
                            view.start_builtin_receiver_server(next, Some(err), cx);
                        }
                    }
                    cx.notify();
                });
            })
            .detach();
            return;
        }

        self.start_builtin_receiver_server(next, None, cx);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        if self.pin_prompt_device.is_some() {
            if key == "escape" {
                self.cancel_pin_prompt();
                cx.notify();
                return;
            }
            if self.connecting_ip.is_some() {
                return;
            }
            if mods.control || mods.platform || mods.alt {
                return;
            }
            if key == "backspace" || key == "delete" {
                self.pin_input.pop();
                self.pin_error = None;
                self.pin_caret_blink.reset();
                cx.notify();
                return;
            }
            if key == "enter" && self.pin_input.len() == 4 {
                if let Some(dev) = self.pin_prompt_device.clone() {
                    let pin = self.pin_input.clone();
                    self.start_connect_with_pin(dev, Some(pin), cx);
                }
                return;
            }
            if let Some(digit) =
                extract_pin_digit(key, event.keystroke.key_char.as_deref())
                && self.pin_input.len() < 4
            {
                self.pin_error = None;
                self.pin_input.push(digit);
                self.pin_caret_blink.reset();
                if self.pin_input.len() == 4
                    && let Some(dev) = self.pin_prompt_device.clone()
                {
                    let pin = self.pin_input.clone();
                    self.start_connect_with_pin(dev, Some(pin), cx);
                    return;
                }
                cx.notify();
                return;
            }
            return;
        }

        let cmd_mod = mods.alt || mods.control || mods.platform;
        if cmd_mod {
            let key_char = event.keystroke.key_char.as_deref();
            if key == "1" || key_char == Some("1") {
                self.active_tab = CastTab::Sender;
                cx.notify();
                return;
            }
            if key == "2" || key_char == Some("2") {
                self.active_tab = CastTab::Receiver;
                cx.notify();
                return;
            }
            if key.eq_ignore_ascii_case("r") && self.active_tab == CastTab::Sender {
                self.rescan(cx);
                cx.notify();
                return;
            }
        }
        if key.eq_ignore_ascii_case("f5") && !cmd_mod && self.active_tab == CastTab::Sender {
            self.rescan(cx);
            cx.notify();
            return;
        }

        match key {
            "escape" => {
                if self.sender_session.is_some() || self.connecting_ip.is_some() {
                    self.disconnect_active_session_async(cx);
                    self.set_banner(self.tr("Stopped casting"), false, cx);
                    cx.notify();
                } else if self.receiver.pending_consent.is_some() {
                    self.decline_pending_consent(cx);
                }
            }
            "up" if self.active_tab == CastTab::Sender && !self.devices.is_empty() => {
                let next = match self.selected_device {
                    Some(i) if i > 0 => i - 1,
                    _ => self.devices.len() - 1,
                };
                self.selected_device = Some(next);
                self.device_scroll.ensure_visible(next);
                cx.notify();
            }
            "down" if self.active_tab == CastTab::Sender && !self.devices.is_empty() => {
                let next = match self.selected_device {
                    Some(i) => (i + 1) % self.devices.len(),
                    None => 0,
                };
                self.selected_device = Some(next);
                self.device_scroll.ensure_visible(next);
                cx.notify();
            }
            "enter" if self.active_tab == CastTab::Sender => {
                if let Some(idx) = self.selected_device {
                    self.toggle_device_at(idx, cx);
                }
            }
            _ => {}
        }
    }

    fn on_scroll(
        &mut self,
        event: &ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_tab != CastTab::Sender || !self.device_scroll.is_scrollable() {
            return;
        }
        let dy = match event.delta {
            ScrollDelta::Lines(p) => p.y,
            ScrollDelta::Pixels(p) => f32::from(p.y) / 36.0,
        };
        if dy > 0.05 {
            self.device_scroll.scroll_by(-1);
            cx.notify();
        } else if dy < -0.05 {
            self.device_scroll.scroll_by(1);
            cx.notify();
        }
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.device_scroll.is_dragging() {
            return;
        }
        let m = self.theme.metrics();
        let arrow_count = if self.theme.double_arrows { 4.0 } else { 2.0 };
        let track_h =
            (self.metrics.scrollbar_height - arrow_count * m.scrollbar_breadth).max(m.min_knob_size);
        let (_, _, travel) = self.device_scroll.thumb_geometry(
            track_h,
            self.theme.proportional_scrollbar,
            m.min_knob_size,
        );
        if self
            .device_scroll
            .drag_to(f32::from(event.position.y), travel)
        {
            cx.notify();
        }
    }

    fn on_mouse_up(&mut self, _event: &MouseUpEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.device_scroll.is_dragging() {
            self.device_scroll.end_drag();
            cx.notify();
        }
    }

    fn palette(&self) -> CastPalette {
        if self.theme.is_dark() {
            CastPalette {
                bg: 0x1A1C20,
                surface: 0x252830,
                card: 0x2C303A,
                border: 0x393E4A,
                text: 0xF1F4F8,
                muted: 0x9AA3B2,
                accent: 0x3B82F6,
                green: 0x22C55E,
                danger: 0xEF4444,
                error_bg: 0x3A2024,
            }
        } else {
            CastPalette {
                bg: 0xF2F3F5,
                surface: 0xF8F9FB,
                card: 0xFFFFFF,
                border: 0xD4D8DF,
                text: 0x1B1F26,
                muted: 0x5E6673,
                accent: 0x336698,
                green: 0x1D9A56,
                danger: 0xDC3545,
                error_bg: 0xFDECEC,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct CastPalette {
    bg: u32,
    surface: u32,
    card: u32,
    border: u32,
    text: u32,
    muted: u32,
    accent: u32,
    green: u32,
    danger: u32,
    error_bg: u32,
}

impl Focusable for CastView {
    fn focus_handle(&self, _cx: &gpui::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for CastView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.focus_handle.is_focused(window) {
            window.focus(&self.focus_handle, cx);
        }
        let metrics =
            ChromeMetrics::for_window(&self.theme, f32::from(window.viewport_size().height));
        if metrics.visible_device_rows != self.metrics.visible_device_rows {
            self.device_scroll
                .update_bounds(self.devices.len(), metrics.visible_device_rows);
        }
        self.metrics = metrics;

        let pin_caret_active = self.pin_prompt_device.is_some()
            && self.connecting_ip.is_none()
            && self.pin_input.len() < 4;
        self.pin_caret_blink.ensure(pin_caret_active, cx);

        let pal = self.palette();

        // Compact single toolbar: [ Send | Receive ] + Refresh (on Send tab)
        let toolbar = div()
            .w_full()
            .h(px(metrics.toolbar_height))
            .px(px(metrics.px_scaled(14.0)))
            .bg(rgb(pal.surface))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .p(px(metrics.px_scaled(3.0)))
                    .rounded(px(metrics.px_scaled(8.0)))
                    .bg(rgb(pal.bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .items_center()
                    .gap(px(metrics.px_scaled(2.0)))
                    .child(
                        div()
                            .id("tab-sender")
                            .px(px(metrics.px_scaled(14.0)))
                            .py(px(metrics.px_scaled(5.0)))
                            .rounded(px(metrics.px_scaled(6.0)))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(if self.active_tab == CastTab::Sender {
                                pal.text
                            } else {
                                pal.muted
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_tab = CastTab::Sender;
                                cx.notify();
                            }))
                            .child(self.tr("Send"))
                            .animated("tab-sender-anim", Motion::snappy())
                            .bg(if self.active_tab == CastTab::Sender {
                                pal.card
                            } else {
                                pal.bg
                            }),
                    )
                    .child(
                        div()
                            .id("tab-receiver")
                            .px(px(metrics.px_scaled(14.0)))
                            .py(px(metrics.px_scaled(5.0)))
                            .rounded(px(metrics.px_scaled(6.0)))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(if self.active_tab == CastTab::Receiver {
                                pal.text
                            } else {
                                pal.muted
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_tab = CastTab::Receiver;
                                cx.notify();
                            }))
                            .child(self.tr("Receive"))
                            .animated("tab-recv-anim", Motion::snappy())
                            .bg(if self.active_tab == CastTab::Receiver {
                                pal.card
                            } else {
                                pal.bg
                            }),
                    ),
            )
            .children((self.active_tab == CastTab::Sender).then(|| {
                div()
                    .id("btn-rescan")
                    .px(px(metrics.px_scaled(12.0)))
                    .py(px(metrics.px_scaled(6.0)))
                    .rounded(px(metrics.px_scaled(7.0)))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .cursor_pointer()
                    .text_xs()
                    .text_color(rgb(pal.text))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.rescan(cx);
                        cx.notify();
                    }))
                    .child(if self.scanning {
                        self.tr("Scanning…")
                    } else {
                        self.tr("Refresh")
                    })
            }));

        let body = match self.active_tab {
            CastTab::Sender => self.render_sender(pal, metrics, cx).into_any_element(),
            CastTab::Receiver => self.render_receiver(pal, metrics, cx).into_any_element(),
        };

        let banner_el = self.banner.as_ref().map(|(msg, is_err, _)| {
            div()
                .w_full()
                .px(px(metrics.px_scaled(12.0)))
                .py(px(metrics.px_scaled(8.0)))
                .rounded(px(metrics.px_scaled(8.0)))
                .bg(rgb(if *is_err { pal.error_bg } else { pal.card }))
                .border_1()
                .border_color(rgb(if *is_err { pal.danger } else { pal.border }))
                .text_xs()
                .text_color(rgb(if *is_err { pal.danger } else { pal.text }))
                .child(msg.clone())
        });

        let pin_dialog = self.render_pin_dialog(pal, metrics, cx);

        div()
            .relative()
            .size_full()
            .track_focus(&self.focus_handle)
            .bg(rgb(pal.bg))
            .text_color(rgb(pal.text))
            .flex()
            .flex_col()
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .child(toolbar)
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .p(px(metrics.px_scaled(14.0)))
                    .flex()
                    .flex_col()
                    .gap(px(metrics.px_scaled(10.0)))
                    .child(body)
                    .children(banner_el),
            )
            .children(pin_dialog)
    }
}

impl CastView {
    fn render_pin_dialog(
        &self,
        pal: CastPalette,
        metrics: ChromeMetrics,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let dev = self.pin_prompt_device.clone()?;
        let is_pairing = self.connecting_ip == Some(dev.ip);
        let can_pair = self.pin_input.len() == 4 && !is_pairing;
        let pin_val = self.pin_input.clone();
        let has_err = self.pin_error.is_some();
        let caret_visible = self.pin_caret_blink.is_visible();
        let digits: Vec<Option<char>> = (0..4)
            .map(|i| self.pin_input.chars().nth(i))
            .collect();
        let active_idx = self.pin_input.len().min(3);

        let digit_boxes = div()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(metrics.pin_box_gap))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    window.focus(&this.focus_handle, cx);
                }),
            )
            .children(digits.into_iter().enumerate().map(|(i, ch)| {
                let is_active = !is_pairing && i == active_idx && ch.is_none();
                let border_col = if has_err {
                    pal.danger
                } else if is_active || ch.is_some() {
                    pal.accent
                } else {
                    pal.border
                };
                let slot_content = match ch {
                    Some(c) => div().child(c.to_string()).into_any_element(),
                    None if is_active => {
                        if caret_visible {
                            div()
                                .w(px(metrics.px_scaled(2.0).max(2.0)))
                                .h(px(metrics.px_scaled(24.0)))
                                .rounded(px(1.0))
                                .bg(rgb(pal.accent))
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        }
                    }
                    None => div().child("•").into_any_element(),
                };
                div()
                    .w(px(metrics.pin_box_width))
                    .h(px(metrics.pin_box_height))
                    .flex_shrink_0()
                    .rounded(px(metrics.px_scaled(8.0)))
                    .bg(rgb(pal.surface))
                    .border_1()
                    .border_color(rgb(border_col))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xl()
                    .text_color(rgb(if ch.is_some() { pal.text } else { pal.muted }))
                    .child(slot_content)
            }));

        let pair_label = if is_pairing {
            self.tr("Connecting…")
        } else {
            self.tr("Pair")
        };
        // Note: `renku_dialog_modal_animated` scales `DialogSpec::width` internally by
        // `(theme.plain_font_size / 12.0).max(1.0)`, so passing `pin_dialog_base_width`
        // (340px) produces `pin_dialog_effective_width` (510px at 18pt) without double-scaling.
        let spec = DialogSpec::new(self.tr("Enter AirPlay PIN"))
            .subtitle(format!(
                "{} ({})",
                self.tr("Enter the 4-digit PIN shown on your TV"),
                dev.name
            ))
            .error(self.pin_error.clone())
            .width(metrics.pin_dialog_base_width)
            .action(DialogAction::standard(self.tr("Cancel")))
            .action(DialogAction::primary(pair_label).with_enabled(can_pair));

        let view_entity = cx.entity().clone();
        Some(
            renku_dialog_modal_animated(
                "cast-pin-dialog",
                &self.theme,
                &spec,
                digit_boxes,
                move |idx, _ev, window, app| {
                    let dev_cb = dev.clone();
                    let pin_cb = pin_val.clone();
                    view_entity.update(app, |this, cx| {
                        window.focus(&this.focus_handle, cx);
                        match idx {
                            0 => {
                                this.cancel_pin_prompt();
                                cx.notify();
                            }
                            1 if this.connecting_ip.is_none() && pin_cb.len() == 4 => {
                                this.start_connect_with_pin(dev_cb, Some(pin_cb), cx);
                            }
                            _ => {}
                        }
                    });
                },
            )
            .into_any_element(),
        )
    }

    fn render_sender(
        &self,
        pal: CastPalette,
        metrics: ChromeMetrics,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let devices = self.devices.clone();
        let active_ip = self.sender_session.as_ref().map(|s| s.peer_ip);
        let active_vol = self.sender_session.as_ref().map(|s| s.volume_pct).unwrap_or(80);
        let connecting_ip = self.connecting_ip;

        div()
            .flex_1()
            .min_h(px(0.0))
            .w_full()
            .flex()
            .flex_col()
            .gap(px(metrics.px_scaled(8.0)))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(self.tr("Nearby Devices")),
            )
            .child(if devices.is_empty() {
                div()
                    .w_full()
                    .p(px(metrics.px_scaled(24.0)))
                    .rounded(px(metrics.px_scaled(10.0)))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(metrics.px_scaled(8.0)))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(pal.text))
                            .child(self.tr("No devices found")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(self.tr("Check that your TV or speaker is on the same Wi-Fi.")),
                    )
                    .child(
                        div()
                            .id("btn-empty-scan")
                            .mt(px(metrics.px_scaled(4.0)))
                            .px(px(metrics.px_scaled(14.0)))
                            .py(px(metrics.px_scaled(7.0)))
                            .rounded(px(metrics.px_scaled(7.0)))
                            .bg(rgb(pal.accent))
                            .text_color(rgb(0xFFFFFF))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rescan(cx);
                                cx.notify();
                            }))
                            .child(self.tr("Scan Again")),
                    )
                    .into_any_element()
            } else {
                let offset = self.device_scroll.offset.min(devices.len());
                let end = offset
                    .saturating_add(metrics.visible_device_rows)
                    .min(devices.len());
                let is_scrollable = self.device_scroll.is_scrollable();
                let visible_slice: Vec<(usize, DiscoveredDevice)> = devices
                    .into_iter()
                    .enumerate()
                    .skip(offset)
                    .take(end - offset)
                    .collect();

                let list_col = div()
                    .id("device-list-scroll")
                    .flex_1()
                    .min_w(px(0.0))
                    .flex()
                    .flex_col()
                    .gap(px(metrics.px_scaled(8.0)))
                    .children(visible_slice.into_iter().map(|(i, dev)| {
                        let is_selected = self.selected_device == Some(i);
                        let is_active = active_ip == Some(dev.ip);
                        let is_connecting = connecting_ip == Some(dev.ip);

                        let subtitle = if is_active {
                            self.tr("Mirroring screen")
                        } else if is_connecting {
                            self.tr("Connecting…")
                        } else {
                            dev.protocol.label().to_string()
                        };
                        let subtitle_color = if is_active {
                            pal.green
                        } else if is_connecting {
                            pal.accent
                        } else {
                            pal.muted
                        };

                        let border_col = if is_active {
                            pal.green
                        } else if is_selected {
                            pal.accent
                        } else {
                            pal.border
                        };

                        let right_controls = if is_active {
                            let supports_vol = dev.protocol == CastProtocol::GoogleCast;
                            div()
                                .flex()
                                .items_center()
                                .gap(px(metrics.px_scaled(6.0)))
                                .children(supports_vol.then(|| {
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(metrics.px_scaled(6.0)))
                                        .child(
                                            div()
                                                .id("btn-vol-down")
                                                .px(px(metrics.px_scaled(9.0)))
                                                .py(px(metrics.px_scaled(5.0)))
                                                .rounded(px(metrics.px_scaled(6.0)))
                                                .bg(rgb(pal.surface))
                                                .border_1()
                                                .border_color(rgb(pal.border))
                                                .cursor_pointer()
                                                .text_xs()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    if let Some(sess) = &mut this.sender_session {
                                                        sess.volume_pct =
                                                            sess.volume_pct.saturating_sub(10);
                                                        if let Some(tx) = &this.session_cmd_tx {
                                                            let _ = tx.send(SenderCmd::SetVolume(
                                                                sess.volume_pct as f32 / 100.0,
                                                            ));
                                                        }
                                                        cx.notify();
                                                    }
                                                }))
                                                .child("−"),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(pal.muted))
                                                .child(format!("{active_vol}%")),
                                        )
                                        .child(
                                            div()
                                                .id("btn-vol-up")
                                                .px(px(metrics.px_scaled(9.0)))
                                                .py(px(metrics.px_scaled(5.0)))
                                                .rounded(px(metrics.px_scaled(6.0)))
                                                .bg(rgb(pal.surface))
                                                .border_1()
                                                .border_color(rgb(pal.border))
                                                .cursor_pointer()
                                                .text_xs()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    if let Some(sess) = &mut this.sender_session {
                                                        sess.volume_pct =
                                                            (sess.volume_pct + 10).min(100);
                                                        if let Some(tx) = &this.session_cmd_tx {
                                                            let _ = tx.send(SenderCmd::SetVolume(
                                                                sess.volume_pct as f32 / 100.0,
                                                            ));
                                                        }
                                                        cx.notify();
                                                    }
                                                }))
                                                .child("+"),
                                        )
                                }))
                                .child(
                                    div()
                                        .id("btn-disconnect")
                                        .px(px(metrics.px_scaled(12.0)))
                                        .py(px(metrics.px_scaled(6.0)))
                                        .rounded(px(metrics.px_scaled(6.0)))
                                        .bg(rgb(pal.danger))
                                        .text_color(rgb(0xFFFFFF))
                                        .cursor_pointer()
                                        .text_xs()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.disconnect_active_session_async(cx);
                                            this.set_banner(this.tr("Stopped casting"), false, cx);
                                            cx.notify();
                                        }))
                                        .child(self.tr("Stop")),
                                )
                                .into_any_element()
                        } else if is_connecting {
                            div()
                                .px(px(metrics.px_scaled(10.0)))
                                .py(px(metrics.px_scaled(5.0)))
                                .rounded(px(metrics.px_scaled(6.0)))
                                .bg(rgb(pal.surface))
                                .text_xs()
                                .text_color(rgb(pal.muted))
                                .child(self.tr("Connecting…"))
                                .into_any_element()
                        } else {
                            div()
                                .id(SharedString::from(format!("btn-cast-{i}")))
                                .px(px(metrics.px_scaled(12.0)))
                                .py(px(metrics.px_scaled(6.0)))
                                .rounded(px(metrics.px_scaled(6.0)))
                                .bg(rgb(if is_selected { pal.accent } else { pal.surface }))
                                .border_1()
                                .border_color(rgb(if is_selected {
                                    pal.accent
                                } else {
                                    pal.border
                                }))
                                .cursor_pointer()
                                .text_xs()
                                .text_color(rgb(if is_selected { 0xFFFFFF } else { pal.text }))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.toggle_device_at(i, cx);
                                }))
                                .child(self.tr("Cast"))
                                .into_any_element()
                        };

                        div()
                            .id(SharedString::from(format!("dev-{i}")))
                            .w_full()
                            .px(px(metrics.px_scaled(14.0)))
                            .py(px(metrics.px_scaled(12.0)))
                            .rounded(px(metrics.px_scaled(10.0)))
                            .border_1()
                            .border_color(rgb(border_col))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(metrics.px_scaled(10.0)))
                            .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, _, cx| {
                                this.selected_device = Some(i);
                                this.device_scroll.ensure_visible(i);
                                if !is_active && ev.click_count() >= 2 {
                                    this.toggle_device_at(i, cx);
                                } else {
                                    cx.notify();
                                }
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(metrics.px_scaled(3.0)))
                                    .child(div().text_sm().child(dev.name))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(subtitle_color))
                                            .child(subtitle),
                                    ),
                            )
                            .child(right_controls)
                            .animated(SharedString::from(format!("dev-card-{i}")), Motion::snappy())
                            .bg(if is_selected || is_active {
                                pal.card
                            } else {
                                pal.surface
                            })
                    }));

                let scrollbar_el = is_scrollable.then(|| {
                    let entity_step = cx.entity().downgrade();
                    let entity_page = cx.entity().downgrade();
                    let entity_thumb = cx.entity().downgrade();
                    div()
                        .h(px(metrics.scrollbar_height))
                        .child(renku_vertical_scrollbar(
                            &self.theme,
                            &self.device_scroll,
                            metrics.scrollbar_height,
                            move |delta, _, cx| {
                                let _ = entity_step.update(cx, |this, cx| {
                                    this.device_scroll.scroll_by(delta);
                                    cx.notify();
                                });
                            },
                            move |delta, _, cx| {
                                let _ = entity_page.update(cx, |this, cx| {
                                    this.device_scroll.scroll_by(delta);
                                    cx.notify();
                                });
                            },
                            move |ev, _, cx| {
                                let y = f32::from(ev.position.y);
                                let _ = entity_thumb.update(cx, |this, cx| {
                                    this.device_scroll.begin_drag(y);
                                    cx.notify();
                                });
                            },
                        ))
                });

                div()
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(metrics.px_scaled(8.0)))
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .flex()
                            .items_start()
                            .gap(px(metrics.px_scaled(8.0)))
                            .on_scroll(cx.listener(Self::on_scroll))
                            .child(list_col)
                            .children(scrollbar_el),
                    )
                    .into_any_element()
            })
    }

    fn render_receiver(
        &self,
        pal: CastPalette,
        metrics: ChromeMetrics,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let modes = [
            (ReceiverMode::Off, self.tr("Off")),
            (ReceiverMode::AskFirst, self.tr("Ask First")),
            (ReceiverMode::CurrentNetwork, self.tr("Anyone on Wi-Fi")),
        ];
        let is_enabled = self.receiver.mode != ReceiverMode::Off;
        let pending = self.receiver.pending_consent.clone();
        let active = self.receiver.active_session.clone();

        div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(metrics.px_scaled(12.0)))
            // Calm mode selector card
            .child(
                div()
                    .p(px(metrics.px_scaled(14.0)))
                    .rounded(px(metrics.px_scaled(10.0)))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px(metrics.px_scaled(10.0)))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(metrics.px_scaled(3.0)))
                            .child(div().text_sm().child(self.tr("Receive on This Screen")))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(self.tr(
                                        "Allow nearby Apple or Google devices to cast here.",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .p(px(metrics.px_scaled(3.0)))
                            .rounded(px(metrics.px_scaled(8.0)))
                            .bg(rgb(pal.bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .flex()
                            .items_center()
                            .gap(px(metrics.px_scaled(3.0)))
                            .children(modes.into_iter().map(|(m, label)| {
                                let active_m = self.receiver.mode == m;
                                div()
                                    .id(SharedString::from(format!("rmode-{}", m.label())))
                                    .flex_1()
                                    .py(px(metrics.px_scaled(6.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_xs()
                                    .text_color(rgb(if active_m {
                                        0xFFFFFF
                                    } else {
                                        pal.text
                                    }))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_receiver_mode(m, cx);
                                        cx.notify();
                                    }))
                                    .child(label)
                                    .animated(
                                        SharedString::from(format!("rmode-anim-{}", m.label())),
                                        Motion::snappy(),
                                    )
                                    .bg(if active_m { pal.accent } else { pal.bg })
                            })),
                    ),
            )
            // Progressive disclosure: only show Pairing PIN card in Ask First mode
            .children((self.receiver.mode == ReceiverMode::AskFirst).then(|| {
                div()
                    .p(px(metrics.px_scaled(14.0)))
                    .rounded(px(metrics.px_scaled(10.0)))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(metrics.px_scaled(10.0)))
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(self.tr("Pairing PIN"))
                            .child(
                                div()
                                    .px(px(metrics.px_scaled(10.0)))
                                    .py(px(metrics.px_scaled(4.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .bg(rgb(pal.surface))
                                    .text_sm()
                                    .text_color(rgb(pal.text))
                                    .child(self.receiver.pin_code.clone()),
                            ),
                    )
                    .child(
                        div()
                            .id("btn-rotate-pin")
                            .px(px(metrics.px_scaled(10.0)))
                            .py(px(metrics.px_scaled(5.0)))
                            .rounded(px(metrics.px_scaled(6.0)))
                            .bg(rgb(pal.surface))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.receiver.rotate_pin();
                                if let Some(srv) = &this.receiver_server {
                                    srv.set_pin(Some(this.receiver.pin_code.clone()));
                                } else if this.companion_receiver.is_some()
                                    && this.receiver.mode == ReceiverMode::AskFirst
                                {
                                    this.set_receiver_mode(ReceiverMode::AskFirst, cx);
                                }
                                cx.notify();
                            }))
                            .child(self.tr("New PIN")),
                    )
                    .animated("pin-card", Motion::ease_out(ms(160)))
                    .transition(true, Transition::opacity_from(0.0))
            }))
            .children(pending.map(|req| {
                div()
                    .p(px(metrics.px_scaled(14.0)))
                    .rounded(px(metrics.px_scaled(10.0)))
                    .bg(rgb(pal.card))
                    .border_2()
                    .border_color(rgb(pal.accent))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(metrics.px_scaled(3.0)))
                            .child(div().text_sm().child(self.tr("Incoming Cast Request")))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(req.sender_name),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(metrics.px_scaled(8.0)))
                            .child(
                                div()
                                    .id("btn-decline")
                                    .px(px(metrics.px_scaled(12.0)))
                                    .py(px(metrics.px_scaled(6.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .bg(rgb(pal.surface))
                                    .cursor_pointer()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.decline_pending_consent(cx);
                                    }))
                                    .child(self.tr("Decline")),
                            )
                            .child(
                                div()
                                    .id("btn-accept")
                                    .px(px(metrics.px_scaled(12.0)))
                                    .py(px(metrics.px_scaled(6.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .bg(rgb(pal.green))
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.accept_pending_consent(cx);
                                    }))
                                    .child(self.tr("Accept")),
                            ),
                    )
                    .animated("consent-card", Motion::snappy())
                    .transition(
                        true,
                        Transition::move_edge(Edge::Top, 10.0)
                            .combined(Transition::opacity_from(0.5)),
                    )
            }))
            .children(is_enabled.then(|| {
                let is_mirroring = self.last_received_jpeg.is_some();
                let has_active = active.is_some();
                div()
                    .flex_1()
                    .min_h(px(metrics.receiver_stage_min_h))
                    .w_full()
                    .p(px(metrics.px_scaled(16.0)))
                    .rounded(px(metrics.px_scaled(10.0)))
                    .bg(rgb(pal.surface))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px(metrics.px_scaled(8.0)))
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(match active {
                        Some(ref s) => format!("{} — {}", s.peer_name, s.media_title),
                        None => self.tr("Waiting for a device to connect…"),
                    })
                    .children((is_mirroring || has_active).then(|| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(metrics.px_scaled(8.0)))
                            .children(is_mirroring.then(|| {
                                div()
                                    .id("reopen-mirror-window")
                                    .cursor_pointer()
                                    .px(px(metrics.px_scaled(12.0)))
                                    .py(px(metrics.px_scaled(5.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .bg(rgb(pal.accent))
                                    .text_xs()
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(bytes) = this.last_received_jpeg.clone() {
                                            let gen_id = this.mirror_gen;
                                            this.mirror_window_dismissed = false;
                                            cx.spawn(async move |this, cx| {
                                                let decoded = cx
                                                    .background_executor()
                                                    .spawn(async move {
                                                        decode_to_render_image(&bytes)
                                                    })
                                                    .await;
                                                let _ = this.update(cx, |v, cx| {
                                                    if v.mirror_gen != gen_id {
                                                        return;
                                                    }
                                                    if let Some(frame) = decoded {
                                                        let win_title =
                                                            v.tr("AirPlay — RenkuOS");
                                                        v.present_received_frame(
                                                            frame,
                                                            &win_title,
                                                            true,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }
                                                });
                                            })
                                            .detach();
                                        }
                                    }))
                                    .child(self.tr("Show Window"))
                            }))
                            .children(has_active.then(|| {
                                div()
                                    .id("btn-receiver-disconnect")
                                    .cursor_pointer()
                                    .px(px(metrics.px_scaled(12.0)))
                                    .py(px(metrics.px_scaled(5.0)))
                                    .rounded(px(metrics.px_scaled(6.0)))
                                    .bg(rgb(pal.danger))
                                    .text_xs()
                                    .text_color(rgb(0xFFFFFF))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.disconnect_receiver_session(cx);
                                    }))
                                    .child(self.tr("Disconnect"))
                            }))
                    }))
            }))
    }
}

impl Drop for CastView {
    fn drop(&mut self) {
        self.disconnect_active_session_sync();
        if let Some(mut comp) = self.companion_receiver.take() {
            comp.stop();
        }
    }
}

fn decode_to_render_image(bytes: &[u8]) -> Option<DecodedFrame> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().ok()?;
    let max_dim = 1280u32;
    let resized = if decoded.width() > max_dim || decoded.height() > max_dim {
        decoded.resize(max_dim, max_dim, image::imageops::FilterType::Triangle)
    } else {
        decoded
    };
    let rgba = resized.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut bgra = rgba.into_raw();
    for px_chunk in bgra.as_chunks_mut::<4>().0 {
        px_chunk.swap(0, 2);
    }
    let buf = image::ImageBuffer::<image::Rgba<u8>, Vec<u8>>::from_raw(w, h, bgra)?;
    let frame = image::Frame::new(buf);
    Some(DecodedFrame {
        image: Arc::new(RenderImage::new(smallvec::smallvec![frame])),
        width: w,
        height: h,
    })
}

fn sanitize_ui_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn redact_stream_url(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let host = rest.split('/').next().unwrap_or("");
        let tail = rest.rsplit('/').next().unwrap_or("screen.mjpg");
        return format!("{scheme}://{host}/<redacted>/{tail}");
    }
    "<redacted>".into()
}

fn format_backoff_hint_with(err: &str, tr: impl Fn(&'static str) -> String) -> String {
    if let Some(rest) = err.split("retry after ").nth(1)
        && let Some(num_str) = rest.split('s').next()
        && let Ok(raw_secs) = num_str.trim().parse::<u32>()
        && raw_secs > 0
    {
        let secs = raw_secs.min(86_400);
        if secs >= 60 {
            let mins = secs.div_ceil(60).to_string();
            return format_localized_single_pass(
                &tr("Device is busy — wait ~{n} min and try again."),
                &[("{n}", &mins)],
            );
        }
        let secs_s = secs.to_string();
        return format_localized_single_pass(
            &tr("Device is busy — wait {n}s and try again."),
            &[("{n}", &secs_s)],
        );
    }
    tr("Device is busy — wait a moment and try again.")
}

fn friendly_connect_error_key(raw: &str) -> &'static str {
    if raw.contains("HAP error [02]") || raw.contains("proof verification failed") {
        return "Incorrect PIN — please try again.";
    }
    if raw.contains("PIN session expired") {
        return "PIN expired — enter the new code.";
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("unreachable")
        || lower.contains("no route")
    {
        return "Could not reach the device. Check that it is turned on and on the same Wi-Fi.";
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return "The device took too long to respond. Try again.";
    }
    if lower.contains("broken pipe")
        || lower.contains("reset by peer")
        || lower.contains("unexpected eof")
        || lower.contains("closed")
    {
        return "The connection was closed by the device. Try again.";
    }
    if lower.contains("screen") || lower.contains("jpeg") || lower.contains("bind") {
        return "Could not start screen sharing. Try again.";
    }
    "Could not connect to the device. Try again."
}

fn friendly_receiver_reject_key(reason: &str) -> &'static str {
    match reason {
        "AirPlay pairing PIN mismatch" | "Invalid PIN" => {
            "Connection rejected — incorrect PIN."
        }
        "Too many failed PIN attempts" => {
            "Too many wrong PIN attempts — wait a minute and try again."
        }
        "Non-LAN peer refused" => "Blocked a device outside your local Wi-Fi network.",
        "Receiver is Off" => "Receiving is turned off.",
        _ => "Incoming connection was declined.",
    }
}

fn friendly_receiver_start_error_key(raw: &str) -> &'static str {
    if raw.to_ascii_lowercase().contains("companion") {
        "Using built-in receiver for photos, videos, and RenkuOS mirroring."
    } else {
        "Could not start receiving on this network. Try again."
    }
}

fn extract_pin_digit(key: &str, key_char: Option<&str>) -> Option<char> {
    if let Some(ch_str) = key_char
        && ch_str.len() == 1
        && let Some(c) = ch_str.chars().next()
        && c.is_ascii_digit()
    {
        return Some(c);
    }
    if key.len() == 1
        && let Some(c) = key.chars().next()
        && c.is_ascii_digit()
    {
        return Some(c);
    }
    if let Some(rest) = key.strip_prefix("numpad")
        && rest.len() == 1
        && let Some(c) = rest.chars().next()
        && c.is_ascii_digit()
    {
        return Some(c);
    }
    None
}

fn sender_log(log: &mut Option<BoundedLog>, msg: &str) {
    if let Some(l) = log.as_mut() {
        l.write_line("sender", msg);
    }
}

fn open_real_cast_session(
    dev: &DiscoveredDevice,
    pin: Option<&str>,
    pending_hap: Option<PendingHapPairing>,
    probed_device_id: Option<&str>,
) -> Result<(mpsc::Sender<SenderCmd>, thread::JoinHandle<()>, String), String> {
    let mut slog = BoundedLog::open_private("sender.log");
    sender_log(
        &mut slog,
        &format!(
            "connect target={} ip={} port={} proto={:?} has_pin={} has_pending={}",
            dev.name,
            dev.ip,
            dev.port,
            dev.protocol,
            pin.is_some(),
            pending_hap.is_some()
        ),
    );
    match dev.protocol {
        CastProtocol::GoogleCast => {
            let mut stream_srv = ScreenStreamServer::start(dev.ip, 6)?;
            let mut client = CastV2Client::connect(dev.ip, dev.port)?;
            client.launch_default_media_receiver()?;
            client.load_media_and_confirm(
                &stream_srv.mjpeg_url,
                "image/jpeg",
                "RenkuOS Screen",
            )?;
            let (tx, rx) = mpsc::channel::<SenderCmd>();
            let worker = thread::spawn(move || {
                loop {
                    match rx.recv_timeout(Duration::from_secs(2)) {
                        Ok(SenderCmd::SetVolume(v)) => {
                            let _ = client.set_volume(v);
                        }
                        Ok(SenderCmd::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                            let _ = client.stop_active_app();
                            stream_srv.shutdown();
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if client.keepalive_tick().is_err() {
                                stream_srv.shutdown();
                                break;
                            }
                        }
                    }
                }
            });
            Ok((tx, worker, "Google Cast".into()))
        }
        CastProtocol::AirPlay | CastProtocol::RaopAudio => {
            let client = match (pending_hap, pin) {
                (Some(pending), Some(p)) if !p.is_empty() => {
                    match pending.finish_with_pin_and_creds(p) {
                        Ok((c, creds)) => {
                            sender_log(
                                &mut slog,
                                "HAP M3->M6 + Pair-Verify completed on live pending session",
                            );
                            let save_key = probed_device_id
                                .map(ToString::to_string)
                                .or_else(|| {
                                    AirPlayClient::probe_device_info(dev.ip, dev.port)
                                        .and_then(|i| i.device_id)
                                })
                                .unwrap_or_else(|| {
                                    String::from_utf8_lossy(&creds.atv_id).to_string()
                                });
                            if !save_key.is_empty() {
                                if let Err(e) = AirPlayPairingStore::save(&save_key, &creds) {
                                    sender_log(
                                        &mut slog,
                                        &format!("failed to save AirPlay pairing credentials: {e}"),
                                    );
                                } else {
                                    sender_log(
                                        &mut slog,
                                        "persisted AirPlay HAP credentials for future zero-PIN reconnect",
                                    );
                                }
                            }
                            c
                        }
                        Err(e)
                            if e.contains("HAP error [02]")
                                || e.contains("HAP error [03]")
                                || e.contains("proof verification failed")
                                || e.contains("PIN session expired") =>
                        {
                            sender_log(&mut slog, &format!("pending finish_with_pin rejected: {e}"));
                            return Err(e);
                        }
                        Err(e) => {
                            // Pending TCP socket dropped while waiting for PIN; fail closed as
                            // expired so the user enters the newly displayed TV PIN rather than
                            // silently re-submitting a stale PIN.
                            sender_log(
                                &mut slog,
                                &format!(
                                    "pending session closed before M3 ({e}); requesting fresh PIN"
                                ),
                            );
                            return Err("AirPlay PIN session expired".into());
                        }
                    }
                }
                _ => AirPlayClient::connect_hap_transient(dev.ip, dev.port, pin)
                    .inspect_err(|e| sender_log(&mut slog, &format!("HAP connect failed: {e}")))?,
            };
            start_airplay_streaming_session_with_log(dev, client, slog)
        }
    }
}

fn start_airplay_streaming_session(
    dev: &DiscoveredDevice,
    client: AirPlayClient,
) -> Result<(mpsc::Sender<SenderCmd>, thread::JoinHandle<()>, String), String> {
    let slog = BoundedLog::open_private("sender.log");
    start_airplay_streaming_session_with_log(dev, client, slog)
}

fn start_airplay_streaming_session_with_log(
    dev: &DiscoveredDevice,
    mut client: AirPlayClient,
    mut slog: Option<BoundedLog>,
) -> Result<(mpsc::Sender<SenderCmd>, thread::JoinHandle<()>, String), String> {
    sender_log(&mut slog, "HAP encrypted channel established");
    match client.send_options() {
        Ok(r) => sender_log(&mut slog, &format!("OPTIONS -> {}", r.status_line)),
        Err(e) => sender_log(&mut slog, &format!("OPTIONS err: {e}")),
    }
    let first_jpg = encode_screen_jpeg(1280, 720, 75)?;
    let photo_res = client.send_photo(&first_jpg);
    let photo_ok = match &photo_res {
        Ok(r) => {
            sender_log(
                &mut slog,
                &format!(
                    "PUT /photo #1 -> {} ({} bytes)",
                    r.status_line,
                    first_jpg.len()
                ),
            );
            r.status_code < 400
        }
        Err(e) => {
            sender_log(&mut slog, &format!("PUT /photo #1 err: {e}"));
            false
        }
    };
    let mut airplay2_session = None;
    let mut fallback_srv = if !photo_ok {
        let mut srv = ScreenStreamServer::start(dev.ip, 6)?;
        if client.has_pair_verify_secret() {
            if let Some(hw) = srv.enable_hls_hardware() {
                sender_log(&mut slog, &format!("HLS hardware encoder active: {hw}"));
            }
            sender_log(
                &mut slog,
                &format!(
                    "starting AirPlay 2 VideoV2 HLS url={}",
                    redact_stream_url(&srv.hls_url)
                ),
            );
            match client.start_airplay2_video_url(srv.local_ip, &srv.hls_url) {
                Ok(ap2) => {
                    sender_log(&mut slog, "AirPlay 2 VideoV2 HLS stream started (type 130)");
                    airplay2_session = Some(ap2);
                    Some(srv)
                }
                Err(ap2_err) => {
                    sender_log(
                        &mut slog,
                        &format!("AirPlay 2 VideoV2 failed ({ap2_err}); trying legacy POST /play"),
                    );
                    match client.send_play(&srv.mjpeg_url, 0.0) {
                        Ok(r) if r.status_code < 400 => {
                            sender_log(&mut slog, &format!("POST /play -> {}", r.status_line));
                            Some(srv)
                        }
                        Ok(r) => {
                            sender_log(
                                &mut slog,
                                &format!("POST /play rejected: {}", r.status_line),
                            );
                            srv.shutdown();
                            return Err(format!("AirPlay 2 streaming failed: {ap2_err}"));
                        }
                        Err(_) => {
                            srv.shutdown();
                            return Err(format!("AirPlay 2 streaming failed: {ap2_err}"));
                        }
                    }
                }
            }
        } else {
            sender_log(
                &mut slog,
                &format!(
                    "falling back to POST /play url={}",
                    redact_stream_url(&srv.mjpeg_url)
                ),
            );
            match client.send_play(&srv.mjpeg_url, 0.0) {
                Ok(r) if r.status_code < 400 => {
                    sender_log(&mut slog, &format!("POST /play -> {}", r.status_line));
                    Some(srv)
                }
                Ok(r) => {
                    sender_log(
                        &mut slog,
                        &format!("POST /play rejected: {}", r.status_line),
                    );
                    srv.shutdown();
                    return Err(format!("AirPlay /play rejected: {}", r.status_line));
                }
                Err(e) => {
                    sender_log(&mut slog, &format!("POST /play err: {e}"));
                    srv.shutdown();
                    return Err(format!("AirPlay /play failed: {e}"));
                }
            }
        }
    } else {
        None
    };
    let (tx, rx) = mpsc::channel::<SenderCmd>();
    let worker = thread::spawn(move || {
        let mut sent_frames: u64 = 1;
        let mut last_feedback = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(SenderCmd::SetVolume(_)) => {}
                Ok(SenderCmd::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    sender_log(&mut slog, "sender worker stopping by user request");
                    if let Some(ap2) = airplay2_session.take() {
                        client.stop_airplay2_video(ap2);
                    } else {
                        let _ = client.send_stop();
                    }
                    if let Some(mut srv) = fallback_srv.take() {
                        srv.shutdown();
                    }
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(ref ap2) = airplay2_session {
                        if ap2.is_ended() {
                            sender_log(&mut slog, "AirPlay 2 receiver ended playback");
                            if let Some(ap2_owned) = airplay2_session.take() {
                                client.stop_airplay2_video(ap2_owned);
                            }
                            if let Some(mut srv) = fallback_srv.take() {
                                srv.shutdown();
                            }
                            break;
                        }
                        if last_feedback.elapsed() >= Duration::from_secs(2) {
                            last_feedback = Instant::now();
                            if let Err(e) = client.send_feedback(ap2) {
                                sender_log(&mut slog, &format!("POST /feedback failed: {e}"));
                                if let Some(ap2_owned) = airplay2_session.take() {
                                    client.stop_airplay2_video(ap2_owned);
                                }
                                if let Some(mut srv) = fallback_srv.take() {
                                    srv.shutdown();
                                }
                                break;
                            }
                        }
                    } else if photo_ok && let Ok(jpg) = encode_screen_jpeg(1280, 720, 75) {
                        match client.send_photo(&jpg) {
                            Ok(r) if r.status_code < 400 => {
                                sent_frames += 1;
                                if sent_frames <= 3 || sent_frames.is_multiple_of(40) {
                                    sender_log(
                                        &mut slog,
                                        &format!("PUT /photo #{sent_frames} -> {}", r.status_line),
                                    );
                                }
                            }
                            Ok(r) => {
                                sender_log(
                                    &mut slog,
                                    &format!("PUT /photo failed status: {}", r.status_line),
                                );
                                break;
                            }
                            Err(e) => {
                                sender_log(&mut slog, &format!("PUT /photo err: {e}"));
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
    Ok((tx, worker, "AirPlay".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{
        AppContext, Application, Bounds, Keystroke, Modifiers, MouseDownEvent, MouseUpEvent,
        PlatformInput, Point, ScrollDelta, ScrollEvent, ScrollSource, TouchPhase, WindowBounds,
        WindowOptions, size,
    };
    use gpui_renku::RenkuPlatform;
    use renku_cast::airplay_client::AirPlayClient;
    use std::cell::Cell;
    use std::net::TcpListener;
    use std::rc::Rc;

    fn mouse_down(button: MouseButton, x: f32, y: f32) -> PlatformInput {
        mouse_down_count(button, x, y, 1)
    }

    fn mouse_down_count(button: MouseButton, x: f32, y: f32, click_count: usize) -> PlatformInput {
        PlatformInput::MouseDown(MouseDownEvent {
            button,
            position: Point::new(px(x), px(y)),
            modifiers: Modifiers::default(),
            click_count,
            first_mouse: false,
        })
    }

    fn mouse_up(button: MouseButton, x: f32, y: f32) -> PlatformInput {
        mouse_up_count(button, x, y, 1)
    }

    fn mouse_up_count(button: MouseButton, x: f32, y: f32, click_count: usize) -> PlatformInput {
        PlatformInput::MouseUp(MouseUpEvent {
            button,
            position: Point::new(px(x), px(y)),
            modifiers: Modifiers::default(),
            click_count,
        })
    }

    fn scroll_wheel(x: f32, y: f32, delta_y_px: f32) -> PlatformInput {
        PlatformInput::Scroll(ScrollEvent {
            position: Point::new(px(x), px(y)),
            delta: ScrollDelta::Pixels(Point::new(px(0.0), px(delta_y_px))),
            modifiers: Modifiers::default(),
            touch_phase: TouchPhase::Moved,
            source: ScrollSource::Pointer,
        })
    }

    fn key_down(key: &str) -> PlatformInput {
        key_down_mods(key, Modifiers::default())
    }

    fn key_down_mods(key: &str, modifiers: Modifiers) -> PlatformInput {
        PlatformInput::KeyDown(KeyDownEvent {
            keystroke: Keystroke {
                modifiers,
                key: key.to_string(),
                key_char: if key.len() == 1 {
                    Some(key.to_string())
                } else {
                    None
                },
            },
            is_held: false,
            prefer_character_input: false,
        })
    }

    fn make_test_jpeg() -> Vec<u8> {
        let w = 64u16;
        let h = 48u16;
        let mut rgb = vec![0u8; usize::from(w) * usize::from(h) * 3];
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let idx = (y * usize::from(w) + x) * 3;
                rgb[idx] = (x * 4) as u8;
                rgb[idx + 1] = (y * 5) as u8;
                rgb[idx + 2] = 0x90;
            }
        }
        let mut out = Vec::new();
        let encoder = jpeg_encoder::Encoder::new(&mut out, 75);
        encoder
            .encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb)
            .expect("encode test JPEG");
        out
    }

    fn unused_loopback_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral port");
        listener.local_addr().unwrap().port()
    }

    fn make_device(idx: u8, protocol: CastProtocol) -> DiscoveredDevice {
        DiscoveredDevice {
            name: format!("Test Device {idx}"),
            host: format!("test-device-{idx}.local"),
            ip: Ipv4Addr::new(192, 168, 86, 10 + idx),
            port: if protocol == CastProtocol::GoogleCast {
                8009
            } else {
                7000
            },
            protocol,
            model: protocol.label().into(),
        }
    }

    #[test]
    fn extracts_ascii_digits_from_key_char_key_and_numpad() {
        assert_eq!(extract_pin_digit("4", Some("4")), Some('4'));
        // Shifted French AZERTY key where key_char carries the translated digit
        assert_eq!(extract_pin_digit("&", Some("1")), Some('1'));
        assert_eq!(extract_pin_digit("9", None), Some('9'));
        assert_eq!(extract_pin_digit("numpad7", None), Some('7'));
        assert_eq!(extract_pin_digit("numpad0", None), Some('0'));
        assert_eq!(extract_pin_digit("a", Some("a")), None);
        assert_eq!(extract_pin_digit("enter", None), None);
    }

    #[test]
    fn formats_and_clamps_hap_backoff_retry_delay_hints() {
        let id = |s: &'static str| s.to_string();
        assert_eq!(
            format_backoff_hint_with("AirPlay M2 returned HAP error [03] (retry after 815s)", id),
            "Device is busy — wait ~14 min and try again."
        );
        assert_eq!(
            format_backoff_hint_with("AirPlay M2 returned HAP error [03] (retry after 30s)", id),
            "Device is busy — wait 30s and try again."
        );
        assert_eq!(
            format_backoff_hint_with("AirPlay M2 returned HAP error [03] (retry after 9999999s)", id),
            "Device is busy — wait ~1440 min and try again."
        );
        assert_eq!(
            format_backoff_hint_with("AirPlay M2 returned HAP error [03]", id),
            "Device is busy — wait a moment and try again."
        );
    }

    #[test]
    fn redacts_stream_url_token_and_strips_bidi_controls() {
        assert_eq!(
            redact_stream_url("http://192.168.86.33:49152/deadbeef01234567/screen.mjpg"),
            "http://192.168.86.33:49152/<redacted>/screen.mjpg"
        );
        assert_eq!(
            sanitize_ui_text("Video\u{202E}gpj.exe\x07\n", 64),
            "Videogpj.exe"
        );
    }

    #[test]
    fn headless_tabs_keyboard_scroll_and_rescan_clears_offline_preserving_active() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Sender,
                            ReceiverMode::Off,
                            false,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    dispatch(cx, mouse_down(MouseButton::Left, x, y));
                    dispatch(cx, mouse_up(MouseButton::Left, x, y));
                    draw(cx);
                };

                // Wait for initial live scan to settle
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(40))
                        .await;
                    if !handle.update(cx, |v, _, _| v.scanning).unwrap() {
                        break;
                    }
                }
                draw(cx);

                // 1. Send <-> Receive tab switching via real clicks
                click(cx, 105.0, 24.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.active_tab).unwrap(),
                    CastTab::Receiver,
                    "clicking Receive tab must switch to Receiver"
                );
                click(cx, 42.0, 24.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.active_tab).unwrap(),
                    CastTab::Sender,
                    "clicking Send tab must switch back to Sender"
                );

                // 2. Populate 6 devices (>4 visible rows) -> keyboard Up/Down + wheel scroll
                let six_devices: Vec<DiscoveredDevice> = (1..=6)
                    .map(|i| {
                        make_device(
                            i,
                            if i % 2 == 0 {
                                CastProtocol::GoogleCast
                            } else {
                                CastProtocol::AirPlay
                            },
                        )
                    })
                    .collect();
                let _ = handle.update(cx, |view, _, cx| {
                    view.devices = six_devices;
                    view.selected_device = Some(0);
                    view.device_scroll
                        .update_bounds(view.devices.len(), view.metrics.visible_device_rows);
                    cx.notify();
                });
                draw(cx);

                assert!(
                    handle
                        .update(cx, |v, _, _| v.device_scroll.is_scrollable())
                        .unwrap()
                );

                // Down 5 times reaches index 5 and scrolls viewport down
                for _ in 0..5 {
                    dispatch(cx, key_down("down"));
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.selected_device, Some(5));
                    assert!(
                        view.device_scroll.offset >= 2,
                        "selecting row 5 must advance scroll offset"
                    );
                });
                // Up wraps or steps back cleanly
                dispatch(cx, key_down("up"));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.selected_device).unwrap(),
                    Some(4)
                );

                // Mouse wheel scroll up & down on device list
                draw(cx);
                let before_wheel = handle.update(cx, |v, _, _| v.device_scroll.offset).unwrap();
                dispatch(cx, scroll_wheel(200.0, 180.0, 72.0));
                let after_wheel_up = handle.update(cx, |v, _, _| v.device_scroll.offset).unwrap();
                assert!(
                    after_wheel_up < before_wheel,
                    "scrolling wheel up must decrease device_scroll offset"
                );
                dispatch(cx, scroll_wheel(200.0, 180.0, -72.0));
                let after_wheel_down = handle.update(cx, |v, _, _| v.device_scroll.offset).unwrap();
                assert!(
                    after_wheel_down > after_wheel_up,
                    "scrolling wheel down must increase device_scroll offset"
                );

                // 3. Refresh clears stale offline devices when live scan returns 0 matches (Bug 3)
                click(cx, 415.0, 24.0);
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(40))
                        .await;
                    if !handle.update(cx, |v, _, _| v.scanning).unwrap() {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        !view.devices.iter().any(|d| d.name.starts_with("Test Device ")),
                        "live Refresh must clear stale offline devices when rescan does not find them"
                    );
                });

                // 4. Refresh preserves ONLY an actively streaming device when rescan returns 0 devices
                let active_dev = make_device(2, CastProtocol::GoogleCast);
                let offline_dev = make_device(3, CastProtocol::AirPlay);
                let _ = handle.update(cx, |view, _, cx| {
                    view.devices = vec![offline_dev, active_dev.clone()];
                    view.selected_device = Some(1);
                    view.device_scroll
                        .update_bounds(view.devices.len(), view.metrics.visible_device_rows);
                    view.sender_session = Some(ActiveSession {
                        peer_name: active_dev.name.clone(),
                        peer_ip: active_dev.ip,
                        protocol: active_dev.protocol,
                        media_title: "Google Cast".into(),
                        volume_pct: 80,
                        paused: false,
                        is_receiving: false,
                    });
                    view.apply_scan_results(Vec::new());
                    assert_eq!(view.devices.len(), 1);
                    assert_eq!(view.devices[0].ip, active_dev.ip);
                    assert_eq!(view.selected_device, Some(0));

                    // Once stopped, 0-device scan clears everything cleanly
                    view.sender_session = None;
                    view.apply_scan_results(Vec::new());
                    assert!(view.devices.is_empty());
                    assert_eq!(view.selected_device, None);
                    cx.notify();
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless tabs/scroll/rescan test did not complete");
    }

    #[test]
    fn headless_airplay_pin_dialog_auto_submit_backspace_cancel_backoff_and_cross_tab() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Sender,
                            ReceiverMode::Off,
                            true,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };

                draw(cx);

                // Use a closed loopback port so 4-digit auto-submit connects cleanly without LAN timeout
                let dev = DiscoveredDevice {
                    name: "Mock PIN Apple TV".into(),
                    host: "mock-pin._airplay._tcp.local".into(),
                    ip: Ipv4Addr::LOCALHOST,
                    port: unused_loopback_port(),
                    protocol: CastProtocol::AirPlay,
                    model: "AirPlay".into(),
                };

                // 1. Open PIN modal with wrong-PIN error, verify Backspace & digits while on Receive tab (Bug 1)
                let _ = handle.update(cx, |view, _, cx| {
                    view.pin_prompt_device = Some(dev.clone());
                    view.pin_input.clear();
                    view.pin_error = Some(view.tr("Incorrect PIN — please try again."));
                    view.active_tab = CastTab::Receiver;
                    cx.notify();
                });
                draw(cx);

                dispatch(cx, key_down("4"));
                dispatch(cx, key_down("2"));
                dispatch(cx, key_down("backspace"));
                dispatch(cx, key_down("7"));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(
                        view.pin_input, "47",
                        "PIN digits and Backspace must route to modal even on Receive tab"
                    );
                    assert!(view.pin_error.is_none());
                });

                // 2. Typing 3rd and 4th digit auto-submits even while active_tab == Receiver
                dispatch(cx, key_down("8"));
                dispatch(cx, key_down("9"));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.pin_input, "4789");
                    assert_eq!(
                        view.connecting_ip,
                        Some(dev.ip),
                        "4th digit must auto-submit pairing"
                    );
                });

                // 3. Escape cancels an in-flight PIN pairing even on Receive tab
                dispatch(cx, key_down("escape"));
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.pin_prompt_device.is_none());
                    assert!(view.pin_input.is_empty());
                    assert!(view.connecting_ip.is_none());
                });

                // 4. Verify Cancel button dismissal in the PIN dialog
                let _ = handle.update(cx, |view, _, cx| {
                    view.active_tab = CastTab::Sender;
                    view.pin_prompt_device = Some(dev.clone());
                    view.pin_error = Some(view.tr("Incorrect PIN — please try again."));
                    cx.notify();
                });
                draw(cx);
                // Click the Cancel button in the modal footer (index 0)
                dispatch(cx, mouse_down(MouseButton::Left, 274.0, 306.0));
                dispatch(cx, mouse_up(MouseButton::Left, 274.0, 306.0));
                draw(cx);
                assert!(
                    handle
                        .update(cx, |v, _, _| v.pin_prompt_device.is_none())
                        .unwrap(),
                    "clicking Cancel button in PIN modal must dismiss dialog"
                );

                // 5. Real loopback Apple TV returning HAP error [03] (Backoff) MUST NOT
                //    open the PIN dialog (no PIN is displayed on the TV) and MUST show
                //    the localized cooldown banner instead.
                let backoff_listener =
                    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind backoff mock");
                let backoff_port = backoff_listener.local_addr().unwrap().port();
                let backoff_srv = thread::spawn(move || {
                    use std::io::{Read, Write};
                    // Connection 1: GET /info -> binary plist with statusFlags 0x644
                    if let Ok((mut s1, _)) = backoff_listener.accept() {
                        let mut buf = [0u8; 1024];
                        let _ = s1.read(&mut buf);
                        let mut dict = plist::Dictionary::new();
                        dict.insert(
                            "deviceid".into(),
                            plist::Value::String("56:E1:04:5E:A2:82".into()),
                        );
                        dict.insert("statusFlags".into(), plist::Value::Integer(0x644u64.into()));
                        let mut body = Vec::new();
                        let _ = plist::Value::Dictionary(dict).to_writer_binary(&mut body);
                        let hdr = format!(
                            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = s1.write_all(hdr.as_bytes());
                        let _ = s1.write_all(&body);
                    }
                    // Connection 2: POST /pair-pin-start -> 200, POST /pair-setup M1 -> HAP [03] 120s
                    if let Ok((mut s2, _)) = backoff_listener.accept() {
                        let mut buf = [0u8; 2048];
                        let _ = s2.read(&mut buf);
                        let _ = s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                        let _ = s2.read(&mut buf);
                        let tlv = renku_cast::hap::tlv8_encode(&[
                            (renku_cast::hap::TLV_STATE, &[0x02]),
                            (renku_cast::hap::TLV_ERROR, &[0x03]),
                            (renku_cast::hap::TLV_RETRY_DELAY, &120u16.to_le_bytes()),
                        ]);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                            tlv.len()
                        );
                        let _ = s2.write_all(hdr.as_bytes());
                        let _ = s2.write_all(&tlv);
                    }
                });

                let bureau_dev = DiscoveredDevice {
                    name: "Bureau".into(),
                    host: "Bureau._airplay._tcp.local".into(),
                    ip: Ipv4Addr::LOCALHOST,
                    port: backoff_port,
                    protocol: CastProtocol::AirPlay,
                    model: "AppleTV14,1".into(),
                };
                let _ = handle.update(cx, |view, _, cx| {
                    view.devices = vec![bureau_dev];
                    view.selected_device = Some(0);
                    view.toggle_device_at(0, cx);
                });
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(25))
                        .await;
                    if handle
                        .update(cx, |v, _, _| v.connecting_ip.is_none())
                        .unwrap()
                    {
                        break;
                    }
                }
                let _ = backoff_srv.join();
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        view.pin_prompt_device.is_none(),
                        "HAP backoff [03] must NOT open PIN modal when TV shows no PIN"
                    );
                    assert!(
                        view.banner.as_ref().is_some_and(|(msg, is_err, _)| {
                            *is_err && msg == "Device is busy — wait ~2 min and try again."
                        }),
                        "expected backoff cooldown error banner, got: {:?}",
                        view.banner
                    );
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless PIN dialog test did not complete");
    }

    #[test]
    fn headless_receiver_modes_pin_rotation_and_ask_first_accept_decline_payload() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Receiver,
                            ReceiverMode::Off,
                            false,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    dispatch(cx, mouse_down(MouseButton::Left, x, y));
                    dispatch(cx, mouse_up(MouseButton::Left, x, y));
                    draw(cx);
                };

                draw(cx);

                // 1. Mode switches: Off -> Ask First -> Anyone on Wi-Fi -> Off
                assert_eq!(
                    handle.update(cx, |v, _, _| v.receiver.mode).unwrap(),
                    ReceiverMode::Off
                );
                // Click Ask First
                click(cx, 230.0, 138.0);
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.receiver.mode, ReceiverMode::AskFirst);
                    assert!(v.receiver_server.is_some());
                });

                // 2. New PIN rotation button (#btn-rotate-pin) updates pin_code
                let old_pin = handle.update(cx, |v, _, _| v.receiver.pin_code.clone()).unwrap();
                let mut rotated = false;
                for _ in 0..5 {
                    click(cx, 395.0, 214.0);
                    let cur_pin = handle.update(cx, |v, _, _| v.receiver.pin_code.clone()).unwrap();
                    assert_eq!(cur_pin.len(), 4);
                    if cur_pin != old_pin {
                        rotated = true;
                        break;
                    }
                }
                assert!(rotated, "clicking New PIN must rotate receiver.pin_code");

                // Click Anyone on Wi-Fi
                click(cx, 365.0, 138.0);
                assert_eq!(
                    handle.update(cx, |v, _, _| v.receiver.mode).unwrap(),
                    ReceiverMode::CurrentNetwork
                );
                // Click Off -> tears down receiver server
                click(cx, 95.0, 138.0);
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.receiver.mode, ReceiverMode::Off);
                    assert!(v.receiver_server.is_none());
                });

                // 3. AskFirst incoming PhotoReceived -> Accept delivers & displays buffered JPEG in MirrorView (Bug 2)
                click(cx, 230.0, 138.0);
                // Let SetPin settle on server thread
                cx.background_executor()
                    .timer(Duration::from_millis(60))
                    .await;
                let (srv_port, srv_pin) = handle
                    .update(cx, |v, _, _| {
                        (
                            v.receiver_server.as_ref().expect("server running").port,
                            v.receiver.pin_code.clone(),
                        )
                    })
                    .unwrap();
                let jpg = make_test_jpeg();
                let jpg_send = jpg.clone();
                cx.background_executor()
                    .spawn(async move {
                        let pending = AirPlayClient::begin_hap_pin_pairing(
                            Ipv4Addr::LOCALHOST,
                            srv_port,
                        )
                        .expect("begin HAP PIN pairing");
                        let mut cli = pending.finish_with_pin(&srv_pin).expect("finish PIN pairing");
                        let resp = cli.send_photo(&jpg_send).expect("send encrypted photo");
                        assert_eq!(resp.status_code, 200);
                    })
                    .await;

                for _ in 0..30 {
                    cx.background_executor()
                        .timer(Duration::from_millis(40))
                        .await;
                    if handle
                        .update(cx, |v, _, _| v.receiver.pending_consent.is_some())
                        .unwrap()
                    {
                        break;
                    }
                }
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    let req = view
                        .receiver
                        .pending_consent
                        .as_ref()
                        .expect("pending_consent must be populated");
                    assert_eq!(
                        req.payload,
                        ConsentPayload::Photo(jpg.clone()),
                        "PhotoReceived must buffer image bytes inside pending_consent"
                    );
                });

                // Click Accept (#btn-accept)
                click(cx, 398.0, 298.0);
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    let ready = handle
                        .update(cx, |v, _, _| {
                            v.last_received_jpeg.is_some() && v.mirror_window.is_some()
                        })
                        .unwrap();
                    if ready {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.receiver.pending_consent.is_none());
                    assert!(view.receiver.active_session.is_some());
                    assert_eq!(view.last_received_jpeg.as_deref(), Some(jpg.as_slice()));
                    assert!(
                        view.mirror_window.is_some(),
                        "Accept must decode buffered photo and open MirrorView"
                    );
                });

                // 4. AskFirst PlayRequested -> Accept handles buffered URL
                let _ = handle.update(cx, |view, _, cx| {
                    view.receiver.active_session = None;
                    view.close_mirror_window(cx);
                    view.handle_receiver_events(
                        vec![ReceiverEvent::PlayRequested {
                            peer_ip: Ipv4Addr::new(192, 168, 86, 77),
                            url: "http://192.168.86.77/demo.mp4".into(),
                        }],
                        cx,
                    );
                    cx.notify();
                });
                draw(cx);
                click(cx, 398.0, 298.0);
                let _ = handle.update(cx, |view, _, _| {
                    let sess = view
                        .receiver
                        .active_session
                        .as_ref()
                        .expect("Accept PlayRequested must activate session");
                    assert_eq!(sess.media_title, "http://192.168.86.77/demo.mp4");
                });

                // 5. AskFirst Decline & Escape drop buffered payload AND disconnect live peer on ReceiverServer
                for use_escape in [false, true] {
                    let _ = handle.update(cx, |view, _, cx| {
                        view.receiver.active_session = None;
                        view.close_mirror_window(cx);
                        cx.notify();
                    });
                    let (p, pin) = handle
                        .update(cx, |v, _, _| {
                            (
                                v.receiver_server.as_ref().unwrap().port,
                                v.receiver.pin_code.clone(),
                            )
                        })
                        .unwrap();
                    let jpg_dec = jpg.clone();
                    let client_bg = cx
                        .background_executor()
                        .spawn(async move {
                            let pending =
                                AirPlayClient::begin_hap_pin_pairing(Ipv4Addr::LOCALHOST, p)
                                    .expect("pair for decline");
                            let mut cli = pending.finish_with_pin(&pin).expect("finish pin");
                            assert_eq!(cli.send_photo(&jpg_dec).unwrap().status_code, 200);
                            cli
                        })
                        .await;

                    for _ in 0..30 {
                        cx.background_executor()
                            .timer(Duration::from_millis(40))
                            .await;
                        if handle
                            .update(cx, |v, _, _| v.receiver.pending_consent.is_some())
                            .unwrap()
                        {
                            break;
                        }
                    }
                    draw(cx);

                    if use_escape {
                        dispatch(cx, key_down("escape"));
                    } else {
                        click(cx, 324.0, 298.0);
                    }

                    let _ = handle.update(cx, |view, _, _| {
                        assert!(view.receiver.pending_consent.is_none());
                        assert!(view.receiver.active_session.is_none());
                        assert!(view.last_received_jpeg.is_none());
                        assert!(view.mirror_window.is_none());
                    });

                    // Verify ReceiverServer actually dropped the declined peer's live HAP socket
                    let peer_dropped = cx
                        .background_executor()
                        .spawn(async move {
                            let mut cli = client_bg;
                            for _ in 0..20 {
                                thread::sleep(Duration::from_millis(35));
                                if cli.send_options().is_err() {
                                    return true;
                                }
                            }
                            false
                        })
                        .await;
                    assert!(
                        peer_dropped,
                        "Decline/Escape must notify ReceiverServer to disconnect peer (use_escape={use_escape})"
                    );
                }

                // Clean shutdown
                let _ = handle.update(cx, |view, _, cx| {
                    view.set_receiver_mode(ReceiverMode::Off, cx);
                });
                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless receiver modes/consent test did not complete");
    }

    #[test]
    fn headless_active_sender_volume_stop_escape_and_idle_worker_disconnect() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Sender,
                            ReceiverMode::Off,
                            true,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    dispatch(cx, mouse_down(MouseButton::Left, x, y));
                    dispatch(cx, mouse_up(MouseButton::Left, x, y));
                    draw(cx);
                };

                // Put a Google Cast device at row 0 so volume buttons render at known row-0 coords
                let cast_dev = make_device(1, CastProtocol::GoogleCast);
                let (cmd_tx, cmd_rx) = mpsc::channel::<SenderCmd>();
                let (seen_tx, seen_rx) = mpsc::channel::<&'static str>();
                let worker = thread::spawn(move || {
                    while let Ok(cmd) = cmd_rx.recv() {
                        match cmd {
                            SenderCmd::SetVolume(v) if (v - 0.7).abs() < 0.02 => {
                                let _ = seen_tx.send("vol70");
                            }
                            SenderCmd::SetVolume(v) if (v - 0.8).abs() < 0.02 => {
                                let _ = seen_tx.send("vol80");
                            }
                            SenderCmd::SetVolume(_) => {
                                let _ = seen_tx.send("vol_other");
                            }
                            SenderCmd::Stop => {
                                let _ = seen_tx.send("stop");
                                break;
                            }
                        }
                    }
                });

                let _ = handle.update(cx, |view, _, cx| {
                    view.devices = vec![cast_dev.clone()];
                    view.selected_device = Some(0);
                    view.device_scroll
                        .update_bounds(1, view.metrics.visible_device_rows);
                    view.install_sender_session(
                        cmd_tx,
                        worker,
                        ActiveSession {
                            peer_name: cast_dev.name.clone(),
                            peer_ip: cast_dev.ip,
                            protocol: CastProtocol::GoogleCast,
                            media_title: "Google Cast".into(),
                            volume_pct: 80,
                            paused: false,
                            is_receiving: false,
                        },
                        cx,
                    );
                    cx.notify();
                });
                draw(cx);

                // 1. Click btn-vol-down -> 70%
                click(cx, 297.0, 115.0);
                assert_eq!(
                    handle
                        .update(cx, |v, _, _| v.sender_session.as_ref().map(|s| s.volume_pct))
                        .unwrap(),
                    Some(70)
                );
                assert_eq!(seen_rx.recv_timeout(Duration::from_secs(1)).ok(), Some("vol70"));

                // 2. Click btn-vol-up -> 80%
                click(cx, 361.0, 115.0);
                assert_eq!(
                    handle
                        .update(cx, |v, _, _| v.sender_session.as_ref().map(|s| s.volume_pct))
                        .unwrap(),
                    Some(80)
                );
                assert_eq!(seen_rx.recv_timeout(Duration::from_secs(1)).ok(), Some("vol80"));

                // 3. Click btn-disconnect ("Stop")
                click(cx, 406.0, 115.0);
                assert_eq!(seen_rx.recv_timeout(Duration::from_secs(1)).ok(), Some("stop"));
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.sender_session.is_none());
                    assert!(
                        v.banner
                            .as_ref()
                            .is_some_and(|(m, is_err, _)| m == "Stopped casting" && !*is_err)
                    );
                });

                // 4. Escape stops active sender session
                let (cmd_tx2, cmd_rx2) = mpsc::channel::<SenderCmd>();
                let (stop_tx2, stop_rx2) = mpsc::channel::<()>();
                let worker2 = thread::spawn(move || {
                    if let Ok(SenderCmd::Stop) = cmd_rx2.recv() {
                        let _ = stop_tx2.send(());
                    }
                });
                let _ = handle.update(cx, |view, _, cx| {
                    view.install_sender_session(
                        cmd_tx2,
                        worker2,
                        ActiveSession {
                            peer_name: cast_dev.name.clone(),
                            peer_ip: cast_dev.ip,
                            protocol: CastProtocol::GoogleCast,
                            media_title: "Google Cast".into(),
                            volume_pct: 80,
                            paused: false,
                            is_receiving: false,
                        },
                        cx,
                    );
                    cx.notify();
                });
                draw(cx);
                dispatch(cx, key_down("escape"));
                assert!(stop_rx2.recv_timeout(Duration::from_secs(1)).is_ok());
                assert!(
                    handle
                        .update(cx, |v, _, _| v.sender_session.is_none())
                        .unwrap()
                );

                // 5. Remote worker exit wakes view via cx.notify() while idle (Bug 4)
                let notified = Rc::new(Cell::new(false));
                let notified_obs = notified.clone();
                let _sub = handle
                    .update(cx, |_view, _window, cx| {
                        let entity = cx.entity().clone();
                        cx.observe(&entity, move |_, _, _| {
                            notified_obs.set(true);
                        })
                    })
                    .unwrap();

                let (cmd_tx3, _cmd_rx3) = mpsc::channel::<SenderCmd>();
                let worker3 = thread::spawn(move || {
                    thread::sleep(Duration::from_millis(40));
                });
                let _ = handle.update(cx, |view, _, cx| {
                    view.install_sender_session(
                        cmd_tx3,
                        worker3,
                        ActiveSession {
                            peer_name: cast_dev.name.clone(),
                            peer_ip: cast_dev.ip,
                            protocol: CastProtocol::AirPlay,
                            media_title: "AirPlay".into(),
                            volume_pct: 80,
                            paused: false,
                            is_receiving: false,
                        },
                        cx,
                    );
                });
                notified.set(false);

                for _ in 0..30 {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    let done = handle
                        .update(cx, |v, _, _| v.sender_session.is_none() && notified.get())
                        .unwrap();
                    if done {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        notified.get(),
                        "remote disconnect must wake view via cx.notify() while idle (Bug 4)"
                    );
                    assert!(view.sender_session.is_none());
                    assert!(
                        view.banner
                            .as_ref()
                            .is_some_and(|(m, is_err, _)| m == "Casting ended" && !*is_err)
                    );
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless sender session test did not complete");
    }

    #[test]
    fn headless_mirror_view_open_dismiss_and_show_window_reopen_flow() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Receiver,
                            ReceiverMode::Off,
                            false,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    dispatch(cx, mouse_down(MouseButton::Left, x, y));
                    dispatch(cx, mouse_up(MouseButton::Left, x, y));
                    draw(cx);
                };

                let jpg = make_test_jpeg();
                let _ = handle.update(cx, |view, _, cx| {
                    view.receiver.set_mode(ReceiverMode::CurrentNetwork);
                    view.decode_and_present_photo(Ipv4Addr::LOCALHOST, jpg.clone(), cx);
                    cx.notify();
                });

                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    if handle
                        .update(cx, |v, _, _| v.mirror_window.is_some())
                        .unwrap()
                    {
                        break;
                    }
                }
                let mirror_handle = handle
                    .update(cx, |v, _, _| v.mirror_window)
                    .unwrap()
                    .expect("MirrorView must open for received frame");

                // Simulate user closing the MirrorView window directly
                let _ = cx.update_window(mirror_handle.into(), |_, window, _| {
                    window.remove_window();
                });

                // Subsequent frame detects closed window and marks mirror_window_dismissed = true
                let frame2 = decode_to_render_image(&jpg).expect("decode second frame");
                let _ = handle.update(cx, |view, _, cx| {
                    view.present_received_frame(frame2, "AirPlay — 127.0.0.1", false, cx);
                    assert!(view.mirror_window.is_none());
                    assert!(view.mirror_window_dismissed);
                    assert!(view.last_received_jpeg.is_some());
                    cx.notify();
                });
                draw(cx);

                // Click "Show Window" (#reopen-mirror-window) on the left of the action row
                click(cx, 185.0, 318.0);
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    if handle
                        .update(cx, |v, _, _| {
                            !v.mirror_window_dismissed && v.mirror_window.is_some()
                        })
                        .unwrap()
                    {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        !view.mirror_window_dismissed,
                        "Show Window must clear mirror_window_dismissed"
                    );
                    assert!(
                        view.mirror_window.is_some(),
                        "Show Window must reopen MirrorView from last_received_jpeg"
                    );
                });

                // Click "Disconnect" (#btn-receiver-disconnect) on the right of the action row
                click(cx, 280.0, 318.0);
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        view.receiver.active_session.is_none(),
                        "clicking Disconnect button must clear active receiver session"
                    );
                    assert!(
                        view.mirror_window.is_none(),
                        "clicking Disconnect button must close MirrorView"
                    );
                    assert_eq!(
                        view.receiver.mode,
                        ReceiverMode::CurrentNetwork,
                        "clicking Disconnect button must keep Receiver mode enabled"
                    );
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless MirrorView reopen test did not complete");
    }

    #[test]
    fn scaled_chrome_metrics_scale_toolbar_scrollbar_pin_boxes_and_visible_rows_at_18pt() {
        let theme_12 = HaikuTheme::light();
        let m12 = ChromeMetrics::for_window(&theme_12, 440.0);
        assert_eq!(m12.scale, 1.0);
        assert_eq!(m12.toolbar_height, 48.0);
        assert_eq!(m12.visible_device_rows, 4);
        assert_eq!(m12.scrollbar_height, 288.0);
        assert_eq!(m12.pin_box_width, 46.0);
        assert_eq!(m12.pin_box_height, 54.0);
        assert_eq!(m12.pin_dialog_effective_width, 340.0);

        let mut theme_18 = HaikuTheme::light();
        theme_18.plain_font_size = 18.0;
        theme_18.bold_font_size = 18.0;
        let m18 = ChromeMetrics::for_window(&theme_18, 660.0);
        assert_eq!(m18.scale, 1.5);
        assert_eq!(m18.toolbar_height, 72.0);
        assert_eq!(m18.visible_device_rows, 4);
        assert_eq!(m18.scrollbar_height, 432.0);
        assert_eq!(m18.pin_box_width, 69.0);
        assert_eq!(m18.pin_box_height, 81.0);
        assert_eq!(m18.pin_box_gap, 15.0);
        assert_eq!(m18.pin_dialog_effective_width, 510.0);
        assert!(
            4.0 * m18.pin_box_width + 3.0 * m18.pin_box_gap + 36.0 <= m18.pin_dialog_effective_width,
            "4 scaled PIN boxes must fit inside scaled PIN dialog without clipping"
        );

        // Short viewport at 18pt dynamically lowers visible row count so cards & scrollbar never clip
        let m18_short = ChromeMetrics::for_window(&theme_18, 460.0);
        assert_eq!(m18_short.visible_device_rows, 2);
        assert_eq!(m18_short.scrollbar_height, 216.0);

        // Tall viewport at 18pt dynamically expands visible row count
        let m18_tall = ChromeMetrics::for_window(&theme_18, 900.0);
        assert_eq!(m18_tall.visible_device_rows, 6);
        assert_eq!(m18_tall.scrollbar_height, 648.0);

        // Companion receiver poll interval must be coarse when idle and fast only when active
        assert_eq!(companion_poll_interval(true), Duration::from_millis(33));
        assert!(companion_poll_interval(false) >= Duration::from_millis(250));
    }

    #[test]
    fn friendly_error_mappers_hide_raw_protocol_and_network_jargon() {
        let fr = Catalog::load_for_locale(Some("fr-FR"));
        for raw in [
            "AirPlay M2 returned HAP error [02]",
            "AirPlay PIN session expired",
            "TCP connect failed: Connection refused (os error 111)",
            "CastV2 TLS handshake timed out",
            "AirPlay 2 streaming failed: RTSP/1.0 470 Connection Authorization Required",
            "unexpected eof from peer",
            "screen capture JPEG encode failed",
        ] {
            let key = friendly_connect_error_key(raw);
            let localized = fr.tr(key);
            assert_ne!(localized, key, "key {key:?} must be translated in fr.catkeys");
            for banned in ["HAP", "RTSP", "CastV2", "TLS", "os error", "FairPlay"] {
                assert!(
                    !localized.contains(banned),
                    "localized error {localized:?} must not leak {banned}"
                );
            }
        }
        for reason in [
            "AirPlay pairing PIN mismatch",
            "Invalid PIN",
            "Too many failed PIN attempts",
            "Non-LAN peer refused",
            "Receiver is Off",
            "other",
        ] {
            let key = friendly_receiver_reject_key(reason);
            assert_ne!(fr.tr(key), key, "reject key {key:?} must be translated in fr.catkeys");
        }
        for raw in [
            "companion receiver exited immediately (exit status: 1)",
            "failed to bind receiver on port 7000: Address already in use",
        ] {
            let key = friendly_receiver_start_error_key(raw);
            assert_ne!(fr.tr(key), key, "start key {key:?} must be translated in fr.catkeys");
        }
    }

    #[test]
    fn headless_ttl_banner_auto_dismisses_at_idle_and_cancels_stale_timer() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Sender,
                            ReceiverMode::Off,
                            true,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let notified = Rc::new(Cell::new(false));
                let notified_obs = notified.clone();
                let _sub = handle
                    .update(cx, |_view, _window, cx| {
                        let entity = cx.entity().clone();
                        cx.observe(&entity, move |_, _, _| {
                            notified_obs.set(true);
                        })
                    })
                    .unwrap();

                // 1. Short-TTL banner auto-dismisses at 0 Hz idle without any user/draw events
                let _ = handle.update(cx, |view, _, cx| {
                    view.set_banner_with_ttl("Stopped casting", false, Duration::from_millis(60), cx);
                });
                notified.set(false);

                for _ in 0..20 {
                    cx.background_executor()
                        .timer(Duration::from_millis(20))
                        .await;
                    let cleared = handle
                        .update(cx, |v, _, _| v.banner.is_none() && notified.get())
                        .unwrap();
                    if cleared {
                        break;
                    }
                }
                let _ = handle.update(cx, |v, _, _| {
                    assert!(v.banner.is_none(), "TTL banner must auto-dismiss while idle");
                    assert!(notified.get(), "TTL expiry must wake view via cx.notify()");
                });

                // 2. Replacing a short-TTL banner cancels the earlier timer cleanly
                let _ = handle.update(cx, |view, _, cx| {
                    view.set_banner_with_ttl("First", false, Duration::from_millis(40), cx);
                    view.set_banner_with_ttl("Second", true, Duration::from_millis(220), cx);
                });
                cx.background_executor()
                    .timer(Duration::from_millis(90))
                    .await;
                let _ = handle.update(cx, |v, _, _| {
                    assert!(
                        v.banner.as_ref().is_some_and(|(m, _, _)| m == "Second"),
                        "cancelled first timer must not clear replacement banner"
                    );
                });
                for _ in 0..25 {
                    cx.background_executor()
                        .timer(Duration::from_millis(20))
                        .await;
                    if handle.update(cx, |v, _, _| v.banner.is_none()).unwrap() {
                        break;
                    }
                }
                assert!(handle.update(cx, |v, _, _| v.banner.is_none()).unwrap());

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless TTL banner test did not complete");
    }

    #[test]
    fn headless_card_single_click_selects_cast_button_and_shortcuts_work() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(460.0), px(440.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Sender,
                            ReceiverMode::Off,
                            true,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let click = |cx: &mut gpui::AsyncApp, x: f32, y: f32| {
                    dispatch(cx, mouse_down(MouseButton::Left, x, y));
                    dispatch(cx, mouse_up(MouseButton::Left, x, y));
                    draw(cx);
                };

                // Populate 2 loopback devices backed by live listening sockets so connect
                // attempts stay in-flight long enough to observe `connecting_ip` deterministically
                let hold_listener_0 =
                    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind hold listener 0");
                let hold_port_0 = hold_listener_0.local_addr().unwrap().port();
                let hold_listener_1 =
                    TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
                        .expect("bind hold listener 1");
                let hold_port_1 = hold_listener_1.local_addr().unwrap().port();
                let dev0 = DiscoveredDevice {
                    name: "Alpha TV".into(),
                    host: "alpha.local".into(),
                    ip: Ipv4Addr::LOCALHOST,
                    port: hold_port_0,
                    protocol: CastProtocol::AirPlay,
                    model: "AirPlay".into(),
                };
                let dev1 = DiscoveredDevice {
                    name: "Beta Hub".into(),
                    host: "beta.local".into(),
                    ip: Ipv4Addr::new(127, 0, 0, 2),
                    port: hold_port_1,
                    protocol: CastProtocol::GoogleCast,
                    model: "Google Cast".into(),
                };
                let _ = handle.update(cx, |view, _, cx| {
                    view.devices = vec![dev0.clone(), dev1.clone()];
                    view.selected_device = Some(0);
                    view.device_scroll
                        .update_bounds(2, view.metrics.visible_device_rows);
                    cx.notify();
                });
                draw(cx);

                let gen_before_select = handle.update(cx, |v, _, _| v.connect_gen).unwrap();

                // 1. Single-clicking row 1 card body selects row 1 WITHOUT starting a cast
                click(cx, 120.0, 192.0);
                let _ = handle.update(cx, |v, _, _| {
                    assert_eq!(v.selected_device, Some(1), "single click must select device card");
                    assert_eq!(
                        v.connect_gen, gen_before_select,
                        "single-clicking device card body must NOT start casting"
                    );
                    assert_eq!(v.connecting_ip, None);
                });

                // 2. Clicking the explicit "Cast" button on row 1 starts casting
                click(cx, 408.0, 192.0);
                let _ = handle.update(cx, |v, _, cx| {
                    assert!(
                        v.connect_gen > gen_before_select,
                        "clicking Cast button must initiate connection"
                    );
                    assert_eq!(
                        v.connecting_ip,
                        Some(dev1.ip),
                        "clicking Cast button must start casting to selected device"
                    );
                    v.disconnect_active_session_async(cx);
                });
                draw(cx);

                let gen_before_dbl = handle.update(cx, |v, _, _| v.connect_gen).unwrap();
                // 3. Double-clicking row 0 card starts casting
                dispatch(cx, mouse_down_count(MouseButton::Left, 120.0, 115.0, 2));
                dispatch(cx, mouse_up_count(MouseButton::Left, 120.0, 115.0, 2));
                draw(cx);
                let _ = handle.update(cx, |v, _, cx| {
                    assert_eq!(v.selected_device, Some(0));
                    assert!(v.connect_gen > gen_before_dbl);
                    assert_eq!(
                        v.connecting_ip,
                        Some(dev0.ip),
                        "double-clicking device card must start casting"
                    );
                    v.disconnect_active_session_async(cx);
                });
                drop(hold_listener_0);
                drop(hold_listener_1);

                // 4. Keyboard shortcuts: Alt+2 -> Receiver, Cmd+1 -> Sender, F5 & Cmd+R -> Refresh
                let alt = Modifiers {
                    alt: true,
                    ..Modifiers::default()
                };
                let cmd = Modifiers {
                    platform: true,
                    ..Modifiers::default()
                };
                dispatch(cx, key_down_mods("2", alt));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.active_tab).unwrap(),
                    CastTab::Receiver
                );
                dispatch(cx, key_down_mods("1", cmd));
                assert_eq!(
                    handle.update(cx, |v, _, _| v.active_tab).unwrap(),
                    CastTab::Sender
                );
                dispatch(cx, key_down("f5"));
                assert!(
                    handle.update(cx, |v, _, _| v.scanning).unwrap(),
                    "F5 on Sender tab must trigger Refresh"
                );
                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    if !handle.update(cx, |v, _, _| v.scanning).unwrap() {
                        break;
                    }
                }
                dispatch(cx, key_down_mods("r", cmd));
                assert!(
                    handle.update(cx, |v, _, _| v.scanning).unwrap(),
                    "Cmd+R on Sender tab must trigger Refresh"
                );

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get(), "headless card select vs Cast button test did not complete");
    }

    #[test]
    fn headless_18pt_pin_caret_blink_and_receiver_disconnect_button() {
        let platform = RenkuPlatform::new_headless_software(5_000);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(690.0), px(660.0)), cx);
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                |window, cx| {
                    let mut theme = HaikuTheme::light();
                    theme.plain_font_size = 18.0;
                    theme.bold_font_size = 18.0;
                    window.set_rem_size(px(24.0));
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| {
                        CastView::new(
                            theme,
                            catalog,
                            CastTab::Receiver,
                            ReceiverMode::Off,
                            false,
                            window,
                            cx,
                        )
                    })
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };

                draw(cx);

                // 1. Verify 18pt chrome metrics & CaretBlinkState arm/disarm on PIN modal
                let dev = make_device(1, CastProtocol::AirPlay);
                let _ = handle.update(cx, |view, _, cx| {
                    assert_eq!(view.metrics.toolbar_height, 72.0);
                    assert_eq!(view.metrics.pin_box_width, 69.0);
                    assert_eq!(view.metrics.pin_box_height, 81.0);
                    assert_eq!(view.metrics.scrollbar_height, 432.0);
                    assert!(!view.pin_caret_blink.is_timer_armed());
                    view.pin_prompt_device = Some(dev);
                    view.pin_caret_blink.reset();
                    cx.notify();
                });
                draw(cx);
                assert!(
                    handle
                        .update(cx, |v, _, _| v.pin_caret_blink.is_timer_armed())
                        .unwrap(),
                    "PIN dialog active slot must arm CaretBlinkState timer"
                );
                let _ = handle.update(cx, |view, _, cx| {
                    view.cancel_pin_prompt();
                    cx.notify();
                });
                draw(cx);
                assert!(
                    !handle
                        .update(cx, |v, _, _| v.pin_caret_blink.is_timer_armed())
                        .unwrap(),
                    "dismissing PIN dialog must disarm CaretBlinkState (0 Hz idle)"
                );

                // 2. Active incoming Receiver session -> Disconnect ends session while keeping Receiver enabled
                let _ = handle.update(cx, |view, _, cx| {
                    view.set_receiver_mode(ReceiverMode::CurrentNetwork, cx);
                    cx.notify();
                });
                cx.background_executor()
                    .timer(Duration::from_millis(60))
                    .await;
                let srv_port = handle
                    .update(cx, |v, _, _| {
                        v.receiver_server.as_ref().expect("receiver started").port
                    })
                    .unwrap();
                let jpg = make_test_jpeg();
                let jpg_send = jpg.clone();
                let client_bg = cx
                    .background_executor()
                    .spawn(async move {
                        let mut cli = AirPlayClient::connect_hap_transient(
                            Ipv4Addr::LOCALHOST,
                            srv_port,
                            None,
                        )
                        .expect("transient HAP pair");
                        assert_eq!(cli.send_photo(&jpg_send).unwrap().status_code, 200);
                        cli
                    })
                    .await;

                for _ in 0..40 {
                    cx.background_executor()
                        .timer(Duration::from_millis(35))
                        .await;
                    let active = handle
                        .update(cx, |v, _, _| {
                            v.receiver.active_session.is_some() && v.mirror_window.is_some()
                        })
                        .unwrap();
                    if active {
                        break;
                    }
                }
                draw(cx);

                // Trigger Receiver Disconnect (same handler wired to #btn-receiver-disconnect)
                let _ = handle.update(cx, |view, _, cx| {
                    assert!(view.receiver.active_session.is_some());
                    assert!(view.mirror_window.is_some());
                    view.disconnect_receiver_session(cx);
                });
                draw(cx);

                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.receiver.active_session.is_none());
                    assert!(view.mirror_window.is_none());
                    assert!(view.last_received_jpeg.is_none());
                    assert_eq!(
                        view.receiver.mode,
                        ReceiverMode::CurrentNetwork,
                        "Disconnect must NOT turn Receiver mode Off"
                    );
                    assert!(view.receiver_server.is_some());
                    assert!(
                        view.banner
                            .as_ref()
                            .is_some_and(|(m, is_err, _)| m == "Disconnected" && !*is_err)
                    );
                });

                // Verify the live peer connection was dropped on ReceiverServer
                let peer_dropped = cx
                    .background_executor()
                    .spawn(async move {
                        let mut cli = client_bg;
                        for _ in 0..20 {
                            thread::sleep(Duration::from_millis(35));
                            if cli.send_options().is_err() {
                                return true;
                            }
                        }
                        false
                    })
                    .await;
                assert!(
                    peer_dropped,
                    "Disconnect button must drop active peer socket on ReceiverServer"
                );

                let _ = handle.update(cx, |view, _, cx| {
                    view.set_receiver_mode(ReceiverMode::Off, cx);
                });
                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(
            passed.get(),
            "headless 18pt PIN caret + receiver disconnect test did not complete"
        );
    }
}
