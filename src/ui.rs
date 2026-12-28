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
use renku_cast::i18n::Catalog;
use renku_cast::mdns::{CastProtocol, DiscoveredDevice, discover_lan_devices};
use renku_cast::receiver::{
    ActiveSession, ConsentRequest, ReceiverMode, ReceiverState, compute_mirror_window_size,
    is_lan_ipv4,
};
use renku_cast::receiver_server::{ReceiverEvent, ReceiverServer};
use renku_cast::stream_server::{ScreenStreamServer, encode_screen_jpeg};
use renku_kit::HaikuTheme;
use renku_kit::animation::{Edge, Motion, RenkuAnimateExt, Transition, ms};
use renku_kit::dialog::{DialogAction, DialogSpec, renku_dialog_modal_animated};
use renku_kit::scrollbar::{ScrollBarState, renku_vertical_scrollbar};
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

const VISIBLE_DEVICE_ROWS: usize = 4;
const SCROLLBAR_HEIGHT_PX: f32 = 288.0;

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
    catalog: Catalog,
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
    pin_prompt_device: Option<DiscoveredDevice>,
    pin_input: String,
    pin_error: Option<String>,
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
}

impl CastView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        initial_tab: CastTab,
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
            });
        }

        let selected_device = if devices.is_empty() { None } else { Some(0) };
        let device_scroll = ScrollBarState::with_bounds(devices.len(), VISIBLE_DEVICE_ROWS);
        let entity_close = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_window, cx| {
            let _ = entity_close.update(cx, |view, cx| {
                view.close_mirror_window(cx);
            });
            true
        });
        let mut view = Self {
            focus_handle,
            theme,
            catalog,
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
            pin_prompt_device: None,
            pin_input: String::new(),
            pin_error: None,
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
        };
        if !demo_mode {
            view.rescan(cx);
        }
        view
    }

    fn tr(&self, key: &str) -> String {
        self.catalog.tr(key).to_string()
    }

    fn set_banner(&mut self, msg: impl Into<String>, is_error: bool) {
        self.banner = Some((msg.into(), is_error, Instant::now()));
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
                if !found.is_empty() {
                    view.devices = found;
                    view.device_scroll
                        .update_bounds(view.devices.len(), VISIBLE_DEVICE_ROWS);
                    if view.selected_device.is_none_or(|i| i >= view.devices.len()) {
                        view.selected_device = Some(0);
                    }
                }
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
            self.set_banner(self.tr("Stopped casting"), false);
            cx.notify();
            return;
        }

        if self.connecting_ip.is_some() {
            return;
        }
        if !is_lan_ipv4(dev.ip) {
            self.set_banner(self.tr("Device is not on your local Wi-Fi network"), true);
            cx.notify();
            return;
        }

        self.disconnect_active_session_async(cx);
        self.pin_prompt_device = None;
        self.pin_input.clear();
        self.pin_error = None;
        self.pending_hap = None;
        self.start_connect_with_pin(dev, None, cx);
    }

    fn cancel_pin_prompt(&mut self) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        self.connecting_ip = None;
        self.pin_prompt_device = None;
        self.pin_input.clear();
        self.pin_error = None;
        self.pending_hap = None;
        self.banner = None;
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
        self.banner = None;
        if pin.is_some() {
            self.pin_error = None;
        }
        let pending_hap = self.pending_hap.take();
        cx.notify();

        enum PinPromptError {
            WrongPin,
            Expired,
            Backoff(String),
        }

        enum ConnectOutcome {
            Connected(mpsc::Sender<SenderCmd>, thread::JoinHandle<()>, String),
            NeedPin {
                pending: Option<PendingHapPairing>,
                error: Option<PinPromptError>,
            },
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
                    // On initial click (no PIN typed yet), check GET /info statusFlags so
                    // Apple TVs advertising PIN / OneTimePairingRequired (0x200) open a single
                    // clean M1->M2 pairing session without triggering HAP error [03] backoff.
                    if is_airplay
                        && pin_bg.is_none()
                        && pending_hap.is_none()
                        && AirPlayClient::info_requires_pin(dev_bg.ip, dev_bg.port)
                    {
                        return match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                            Ok(pending) => ConnectOutcome::NeedPin {
                                pending: Some(pending),
                                error: None,
                            },
                            Err(e) if e.contains("HAP error [03]") => ConnectOutcome::NeedPin {
                                pending: None,
                                error: Some(PinPromptError::Backoff(e)),
                            },
                            Err(e) => ConnectOutcome::Failed(e),
                        };
                    }

                    match open_real_cast_session(&dev_bg, pin_bg.as_deref(), pending_hap) {
                        Ok((tx, handle, detail)) => ConnectOutcome::Connected(tx, handle, detail),
                        Err(err) => {
                            let wrong_pin = err.contains("HAP error [02]");
                            let backoff = err.contains("HAP error [03]");
                            let expired = err.contains("PIN session expired");
                            if is_airplay && backoff {
                                // Never hammer Apple TV during HAP backoff (doing so extends RetryDelay).
                                ConnectOutcome::NeedPin {
                                    pending: None,
                                    error: Some(PinPromptError::Backoff(err)),
                                }
                            } else if is_airplay && expired {
                                match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                                    Ok(next_pending) => ConnectOutcome::NeedPin {
                                        pending: Some(next_pending),
                                        error: Some(PinPromptError::Expired),
                                    },
                                    Err(e) if e.contains("HAP error [03]") => {
                                        ConnectOutcome::NeedPin {
                                            pending: None,
                                            error: Some(PinPromptError::Backoff(e)),
                                        }
                                    }
                                    Err(e) => ConnectOutcome::Failed(e),
                                }
                            } else if is_airplay && wrong_pin {
                                // Brief pause so receiver clears prior M1 before opening a fresh M1->M2.
                                thread::sleep(Duration::from_millis(650));
                                match AirPlayClient::begin_hap_pin_pairing(dev_bg.ip, dev_bg.port) {
                                    Ok(next_pending) => ConnectOutcome::NeedPin {
                                        pending: Some(next_pending),
                                        error: pin_bg.is_some().then_some(PinPromptError::WrongPin),
                                    },
                                    Err(e) if e.contains("HAP error [03]") => {
                                        ConnectOutcome::NeedPin {
                                            pending: None,
                                            error: Some(PinPromptError::Backoff(e)),
                                        }
                                    }
                                    Err(_) => ConnectOutcome::NeedPin {
                                        pending: None,
                                        error: pin_bg.is_some().then_some(PinPromptError::WrongPin),
                                    },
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
                        view.pending_hap = None;
                        view.session_cmd_tx = Some(cmd_tx);
                        view.session_worker = Some(worker);
                        view.sender_session = Some(ActiveSession {
                            peer_name: dev.name.clone(),
                            peer_ip: dev.ip,
                            protocol: dev.protocol,
                            media_title: detail,
                            volume_pct: 80,
                            paused: false,
                            is_receiving: false,
                        });
                        view.banner = None;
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
                            PinPromptError::Backoff(raw) => view.format_backoff_localized(&raw),
                        });
                        view.pending_hap = pending;
                        view.banner = None;
                    }
                    ConnectOutcome::Failed(err) => {
                        view.pin_prompt_device = None;
                        view.pin_input.clear();
                        view.pin_error = None;
                        view.pending_hap = None;
                        view.set_banner(err, true);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn disconnect_active_session_async(&mut self, cx: &mut Context<Self>) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        self.connecting_ip = None;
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
        if let Some(tx) = self.session_cmd_tx.take() {
            let _ = tx.send(SenderCmd::Stop);
        }
        if let Some(worker) = self.session_worker.take() {
            let _ = worker.join();
        }
        self.sender_session = None;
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
                self.set_banner(err, true);
            } else {
                self.banner = None;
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
                    self.set_banner(err, true);
                } else {
                    self.banner = None;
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
                                let changed = !events.is_empty();
                                let mut latest_photo: Option<(Ipv4Addr, Vec<u8>)> = None;
                                for ev in events {
                                    match ev {
                                        ReceiverEvent::Listening { .. } => {}
                                        ReceiverEvent::PinPrompt { .. } => {
                                            view.set_banner(
                                                view.tr("Pairing requested — enter PIN shown above"),
                                                false,
                                            );
                                        }
                                        ReceiverEvent::PhotoReceived {
                                            peer_ip,
                                            image_bytes,
                                        } => {
                                            if view.receiver.mode == ReceiverMode::AskFirst
                                                && view
                                                    .receiver
                                                    .active_session
                                                    .as_ref()
                                                    .is_none_or(|s| s.peer_ip != peer_ip)
                                            {
                                                view.receiver.pending_consent =
                                                    Some(ConsentRequest {
                                                        sender_name: format!("{peer_ip}"),
                                                        sender_ip: peer_ip,
                                                        protocol: CastProtocol::AirPlay,
                                                    });
                                            } else {
                                                latest_photo = Some((peer_ip, image_bytes));
                                            }
                                        }
                                        ReceiverEvent::PlayRequested { peer_ip, url } => {
                                            if view.receiver.mode == ReceiverMode::AskFirst {
                                                view.receiver.pending_consent =
                                                    Some(ConsentRequest {
                                                        sender_name: format!("{peer_ip}"),
                                                        sender_ip: peer_ip,
                                                        protocol: CastProtocol::AirPlay,
                                                    });
                                            } else {
                                                let safe_title = sanitize_ui_text(&url, 128);
                                                view.receiver.active_session =
                                                    Some(ActiveSession {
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
                                        }
                                        ReceiverEvent::Stopped { .. } => {
                                            latest_photo = None;
                                            view.receiver.active_session = None;
                                            view.close_mirror_window(cx);
                                        }
                                        ReceiverEvent::FairPlayUnsupported { .. } => {
                                            view.set_banner(
                                                view.tr("iPhone Screen Mirroring requires Apple FairPlay. Cast Photos, Videos, or mirror from RenkuOS instead."),
                                                true,
                                            );
                                        }
                                        ReceiverEvent::Rejected { reason, .. } => {
                                            view.set_banner(reason, true);
                                        }
                                    }
                                }
                                if !view.decoding_frame
                                    && let Some((peer_ip, bytes)) = latest_photo
                                {
                                    view.decoding_frame = true;
                                    let gen_id = view.mirror_gen;
                                    view.last_received_jpeg = Some(bytes.clone());
                                    cx.spawn(async move |this, cx| {
                                        let decoded = cx
                                            .background_executor()
                                            .spawn(async move { decode_to_render_image(&bytes) })
                                            .await;
                                        let _ = this.update(cx, |v, cx| {
                                            v.decoding_frame = false;
                                            if v.mirror_gen != gen_id
                                                || v.receiver.mode == ReceiverMode::Off
                                            {
                                                return;
                                            }
                                            if let Some(frame) = decoded {
                                                let title = format!("AirPlay — {peer_ip}");
                                                v.present_received_frame(frame, &title, false, cx);
                                                v.receiver.active_session = Some(ActiveSession {
                                                    peer_name: format!("{peer_ip}"),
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
                                if changed {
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
                self.set_banner(err, true);
            }
        }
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
            self.banner = None;
            return;
        }

        if let Some(bin) = find_companion_binary() {
            self._receiver_poll_task = None;
            let old_srv = self.receiver_server.take();
            let old_comp = self.companion_receiver.take();
            let pin_code = self.receiver.pin_code.clone();
            self.banner = None;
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
                            view.banner = None;
                            view._receiver_poll_task = Some(cx.spawn(async move |this, cx| {
                                loop {
                                    cx.background_executor()
                                        .timer(Duration::from_millis(33))
                                        .await;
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
                                                            v.present_received_frame(
                                                                frame,
                                                                "AirPlay — RenkuOS",
                                                                false,
                                                                cx,
                                                            );
                                                            if v.receiver.active_session.is_none() {
                                                                v.receiver.active_session =
                                                                    Some(ActiveSession {
                                                                        peer_name: "AirPlay".into(),
                                                                        peer_ip: Ipv4Addr::LOCALHOST,
                                                                        protocol: CastProtocol::AirPlay,
                                                                        media_title: "Screen Mirroring"
                                                                            .into(),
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
        if self.pin_prompt_device.is_some() && self.active_tab == CastTab::Sender {
            if key == "escape" {
                self.cancel_pin_prompt();
                cx.notify();
                return;
            }
            if self.connecting_ip.is_some() {
                return;
            }
            let mods = &event.keystroke.modifiers;
            if mods.control || mods.platform || mods.alt {
                return;
            }
            if key == "backspace" || key == "delete" {
                self.pin_input.pop();
                self.pin_error = None;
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
        match key {
            "escape" => {
                if self.sender_session.is_some() || self.connecting_ip.is_some() {
                    self.disconnect_active_session_async(cx);
                    self.set_banner(self.tr("Stopped casting"), false);
                    cx.notify();
                } else if self.receiver.pending_consent.is_some() {
                    self.receiver.decline_pending();
                    cx.notify();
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
        let track_h = (SCROLLBAR_HEIGHT_PX - arrow_count * m.scrollbar_breadth).max(m.min_knob_size);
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
        if let Some((_, is_err, ts)) = &self.banner {
            let ttl = if *is_err {
                Duration::from_secs(8)
            } else {
                Duration::from_secs(3)
            };
            if ts.elapsed() > ttl {
                self.banner = None;
            }
        }
        if let Some(ref w) = self.session_worker
            && w.is_finished()
        {
            if let Some(h) = self.session_worker.take() {
                let _ = h.join();
            }
            self.session_cmd_tx = None;
            self.sender_session = None;
            self.set_banner(self.tr("Casting ended"), false);
        }
        let pal = self.palette();

        // Compact single toolbar: [ Send | Receive ] + Refresh (on Send tab)
        let toolbar = div()
            .w_full()
            .h(px(48.0))
            .px(px(14.0))
            .bg(rgb(pal.surface))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .p(px(3.0))
                    .rounded(px(8.0))
                    .bg(rgb(pal.bg))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .items_center()
                    .gap(px(2.0))
                    .child(
                        div()
                            .id("tab-sender")
                            .px(px(14.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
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
                            .px(px(14.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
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
                    .px(px(12.0))
                    .py(px(6.0))
                    .rounded(px(7.0))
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
            CastTab::Sender => self.render_sender(pal, cx).into_any_element(),
            CastTab::Receiver => self.render_receiver(pal, cx).into_any_element(),
        };

        let banner_el = self.banner.as_ref().map(|(msg, is_err, _)| {
            div()
                .w_full()
                .px(px(12.0))
                .py(px(8.0))
                .rounded(px(8.0))
                .bg(rgb(if *is_err { pal.error_bg } else { pal.card }))
                .border_1()
                .border_color(rgb(if *is_err { pal.danger } else { pal.border }))
                .text_xs()
                .text_color(rgb(if *is_err { pal.danger } else { pal.text }))
                .child(msg.clone())
        });

        let pin_dialog = self.render_pin_dialog(pal, cx);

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
                    .p(px(14.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(body)
                    .children(banner_el),
            )
            .children(pin_dialog)
    }
}

impl CastView {
    fn render_pin_dialog(&self, pal: CastPalette, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let dev = self.pin_prompt_device.clone()?;
        let is_pairing = self.connecting_ip == Some(dev.ip);
        let can_pair = self.pin_input.len() == 4 && !is_pairing;
        let pin_val = self.pin_input.clone();
        let has_err = self.pin_error.is_some();
        let digits: Vec<Option<char>> = (0..4)
            .map(|i| self.pin_input.chars().nth(i))
            .collect();
        let active_idx = self.pin_input.len().min(3);

        let digit_boxes = div()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(10.0))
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
                div()
                    .w(px(46.0))
                    .h(px(54.0))
                    .rounded(px(8.0))
                    .bg(rgb(pal.surface))
                    .border_1()
                    .border_color(rgb(border_col))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xl()
                    .text_color(rgb(if ch.is_some() { pal.text } else { pal.muted }))
                    .child(match ch {
                        Some(c) => c.to_string(),
                        None if is_active => "_".to_string(),
                        None => "•".to_string(),
                    })
            }));

        let pair_label = if is_pairing {
            self.tr("Connecting…")
        } else {
            self.tr("Pair")
        };
        let spec = DialogSpec::new(self.tr("Enter AirPlay PIN"))
            .subtitle(format!(
                "{} ({})",
                self.tr("Enter the 4-digit PIN shown on your TV"),
                dev.name
            ))
            .error(self.pin_error.clone())
            .width(340.0)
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

    fn render_sender(&self, pal: CastPalette, cx: &mut Context<Self>) -> impl IntoElement {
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
            .gap(px(8.0))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(self.tr("Nearby Devices")),
            )
            .child(if devices.is_empty() {
                div()
                    .w_full()
                    .p(px(24.0))
                    .rounded(px(10.0))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.0))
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
                            .mt(px(4.0))
                            .px(px(14.0))
                            .py(px(7.0))
                            .rounded(px(7.0))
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
                let end = offset.saturating_add(VISIBLE_DEVICE_ROWS).min(devices.len());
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
                    .gap(px(8.0))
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
                                .gap(px(6.0))
                                .children(supports_vol.then(|| {
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id("btn-vol-down")
                                                .px(px(9.0))
                                                .py(px(5.0))
                                                .rounded(px(6.0))
                                                .bg(rgb(pal.surface))
                                                .border_1()
                                                .border_color(rgb(pal.border))
                                                .cursor_pointer()
                                                .text_xs()
                                                .on_click(cx.listener(|this, _, _, cx| {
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
                                                .px(px(9.0))
                                                .py(px(5.0))
                                                .rounded(px(6.0))
                                                .bg(rgb(pal.surface))
                                                .border_1()
                                                .border_color(rgb(pal.border))
                                                .cursor_pointer()
                                                .text_xs()
                                                .on_click(cx.listener(|this, _, _, cx| {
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
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(rgb(pal.danger))
                                        .text_color(rgb(0xFFFFFF))
                                        .cursor_pointer()
                                        .text_xs()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.disconnect_active_session_async(cx);
                                            this.set_banner(this.tr("Stopped casting"), false);
                                            cx.notify();
                                        }))
                                        .child(self.tr("Stop")),
                                )
                                .into_any_element()
                        } else if is_connecting {
                            div()
                                .px(px(10.0))
                                .py(px(5.0))
                                .rounded(px(6.0))
                                .bg(rgb(pal.surface))
                                .text_xs()
                                .text_color(rgb(pal.muted))
                                .child(self.tr("Connecting…"))
                                .into_any_element()
                        } else {
                            div()
                                .px(px(12.0))
                                .py(px(6.0))
                                .rounded(px(6.0))
                                .bg(rgb(if is_selected { pal.accent } else { pal.surface }))
                                .border_1()
                                .border_color(rgb(if is_selected {
                                    pal.accent
                                } else {
                                    pal.border
                                }))
                                .text_xs()
                                .text_color(rgb(if is_selected { 0xFFFFFF } else { pal.text }))
                                .child(self.tr("Cast"))
                                .into_any_element()
                        };

                        div()
                            .id(SharedString::from(format!("dev-{i}")))
                            .w_full()
                            .px(px(14.0))
                            .py(px(12.0))
                            .rounded(px(10.0))
                            .border_1()
                            .border_color(rgb(border_col))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !is_active {
                                    this.toggle_device_at(i, cx);
                                }
                            }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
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
                    div().h(px(SCROLLBAR_HEIGHT_PX)).child(renku_vertical_scrollbar(
                        &self.theme,
                        &self.device_scroll,
                        SCROLLBAR_HEIGHT_PX,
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
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .flex()
                            .items_start()
                            .gap(px(8.0))
                            .on_scroll(cx.listener(Self::on_scroll))
                            .child(list_col)
                            .children(scrollbar_el),
                    )
                    .into_any_element()
            })
    }

    fn render_receiver(&self, pal: CastPalette, cx: &mut Context<Self>) -> impl IntoElement {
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
            .gap(px(12.0))
            // Calm mode selector card
            .child(
                div()
                    .p(px(14.0))
                    .rounded(px(10.0))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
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
                            .p(px(3.0))
                            .rounded(px(8.0))
                            .bg(rgb(pal.bg))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .children(modes.into_iter().map(|(m, label)| {
                                let active_m = self.receiver.mode == m;
                                div()
                                    .id(SharedString::from(format!("rmode-{}", m.label())))
                                    .flex_1()
                                    .py(px(6.0))
                                    .rounded(px(6.0))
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
                    .p(px(14.0))
                    .rounded(px(10.0))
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
                            .gap(px(10.0))
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(self.tr("Pairing PIN"))
                            .child(
                                div()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(pal.surface))
                                    .text_sm()
                                    .text_color(rgb(pal.text))
                                    .child(self.receiver.pin_code.clone()),
                            ),
                    )
                    .child(
                        div()
                            .id("btn-rotate-pin")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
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
                    .p(px(14.0))
                    .rounded(px(10.0))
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
                            .gap(px(3.0))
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
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-decline")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(pal.surface))
                                    .cursor_pointer()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.receiver.decline_pending();
                                        cx.notify();
                                    }))
                                    .child(self.tr("Decline")),
                            )
                            .child(
                                div()
                                    .id("btn-accept")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(pal.green))
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.receiver.accept_pending();
                                        cx.notify();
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
                div()
                    .flex_1()
                    .min_h(px(120.0))
                    .w_full()
                    .p(px(16.0))
                    .rounded(px(10.0))
                    .bg(rgb(pal.surface))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(match active {
                        Some(ref s) => format!("{} — {}", s.peer_name, s.media_title),
                        None => self.tr("Waiting for a device to connect…"),
                    })
                    .children(is_mirroring.then(|| {
                        div()
                            .id("reopen-mirror-window")
                            .cursor_pointer()
                            .px(px(12.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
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
                                            .spawn(async move { decode_to_render_image(&bytes) })
                                            .await;
                                        let _ = this.update(cx, |v, cx| {
                                            if v.mirror_gen != gen_id {
                                                return;
                                            }
                                            if let Some(frame) = decoded {
                                                v.present_received_frame(
                                                    frame,
                                                    "AirPlay — RenkuOS",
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
        return format!("{scheme}://{host}/<redacted>/screen.mjpg");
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
            let mins = secs.div_ceil(60);
            return tr("Device is busy — wait ~{n} min and try again.")
                .replace("{n}", &mins.to_string());
        }
        return tr("Device is busy — wait {n}s and try again.")
            .replace("{n}", &secs.to_string());
    }
    tr("Device is busy — wait a moment and try again.")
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
            let mut client = match (pending_hap, pin) {
                (Some(pending), Some(p)) if !p.is_empty() => match pending.finish_with_pin(p) {
                    Ok(c) => {
                        sender_log(&mut slog, "HAP M3->M4 completed on live pending session");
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
                            &format!("pending session closed before M3 ({e}); requesting fresh PIN"),
                        );
                        return Err("AirPlay PIN session expired".into());
                    }
                },
                _ => AirPlayClient::connect_hap_transient(dev.ip, dev.port, pin)
                    .inspect_err(|e| sender_log(&mut slog, &format!("HAP connect failed: {e}")))?,
            };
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
                        &format!("PUT /photo #1 -> {} ({} bytes)", r.status_line, first_jpg.len()),
                    );
                    r.status_code < 400
                }
                Err(e) => {
                    sender_log(&mut slog, &format!("PUT /photo #1 err: {e}"));
                    false
                }
            };
            let mut fallback_srv = if !photo_ok {
                let mut srv = ScreenStreamServer::start(dev.ip, 6)?;
                sender_log(
                    &mut slog,
                    &format!("falling back to POST /play url={}", redact_stream_url(&srv.mjpeg_url)),
                );
                match client.send_play(&srv.mjpeg_url, 0.0) {
                    Ok(r) if r.status_code < 400 => {
                        sender_log(&mut slog, &format!("POST /play -> {}", r.status_line));
                        Some(srv)
                    }
                    Ok(r) => {
                        sender_log(&mut slog, &format!("POST /play rejected: {}", r.status_line));
                        srv.shutdown();
                        return Err(format!("AirPlay /play rejected: {}", r.status_line));
                    }
                    Err(e) => {
                        sender_log(&mut slog, &format!("POST /play err: {e}"));
                        srv.shutdown();
                        return Err(format!("AirPlay /play failed: {e}"));
                    }
                }
            } else {
                None
            };
            let (tx, rx) = mpsc::channel::<SenderCmd>();
            let worker = thread::spawn(move || {
                let mut sent_frames: u64 = 1;
                loop {
                    match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(SenderCmd::SetVolume(_)) => {}
                        Ok(SenderCmd::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                            sender_log(&mut slog, "sender worker stopping by user request");
                            let _ = client.send_stop();
                            if let Some(mut srv) = fallback_srv.take() {
                                srv.shutdown();
                            }
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if photo_ok && let Ok(jpg) = encode_screen_jpeg(1280, 720, 75) {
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
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_pin_digit, format_backoff_hint_with, redact_stream_url, sanitize_ui_text};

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
}
