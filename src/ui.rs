// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use gpui::{
    Context, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent, ParentElement, Render,
    SharedString, StatefulInteractiveElement, Styled, Window, div, px, rgb, rgba,
};
use renku_cast::mdns::{CastProtocol, DiscoveredDevice, discover_lan_devices};
use renku_cast::receiver::{
    ActiveSession, ConsentRequest, ReceiverMode, ReceiverState, is_lan_ipv4,
};
use renku_cast::i18n::Catalog;
use renku_kit::HaikuTheme;
use renku_kit::animation::{Edge, Motion, RenkuAnimateExt, Transition, ms};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastTab {
    Sender,
    Receiver,
}

pub struct CastView {
    focus_handle: FocusHandle,
    theme: HaikuTheme,
    catalog: Catalog,
    active_tab: CastTab,
    scanning: bool,
    devices: Vec<DiscoveredDevice>,
    selected_device: Option<usize>,
    sender_session: Option<ActiveSession>,
    receiver: ReceiverState,
    toast: Option<(String, Instant)>,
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
                    name: "Living Room Apple TV 4K".into(),
                    host: "Living-Room-Apple-TV._airplay._tcp.local".into(),
                    ip: Ipv4Addr::new(192, 168, 86, 24),
                    port: 7000,
                    protocol: CastProtocol::AirPlay,
                    model: "AirPlay 2 • 4K HDR".into(),
                },
                DiscoveredDevice {
                    name: "Studio HomePod mini".into(),
                    host: "Studio-HomePod._raop._tcp.local".into(),
                    ip: Ipv4Addr::new(192, 168, 86, 31),
                    port: 7000,
                    protocol: CastProtocol::RaopAudio,
                    model: "AirPlay Audio • Lossless".into(),
                },
                DiscoveredDevice {
                    name: "Office Chromecast Ultra".into(),
                    host: "Office-Chromecast._googlecast._tcp.local".into(),
                    ip: Ipv4Addr::new(192, 168, 86, 45),
                    port: 8009,
                    protocol: CastProtocol::GoogleCast,
                    model: "Google Cast v2 • Port 8009".into(),
                },
            ];
            receiver.set_mode(ReceiverMode::AskFirst);
            receiver.pending_consent = Some(ConsentRequest {
                sender_name: "MacBook Pro (LAN)".into(),
                sender_ip: Ipv4Addr::new(192, 168, 86, 19),
                protocol: CastProtocol::AirPlay,
            });
        }

        let selected_device = if devices.is_empty() { None } else { Some(0) };
        let mut view = Self {
            focus_handle,
            theme,
            catalog,
            active_tab: initial_tab,
            scanning: false,
            devices,
            selected_device,
            sender_session: None,
            receiver,
            toast: None,
        };
        if !demo_mode {
            view.rescan(cx);
        }
        view
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn rescan(&mut self, cx: &mut Context<Self>) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        cx.spawn(async move |this, cx| {
            let found = cx
                .background_executor()
                .spawn(async { discover_lan_devices(Duration::from_millis(350)) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.scanning = false;
                if !found.is_empty() {
                    view.devices = found;
                    if view.selected_device.is_none() {
                        view.selected_device = Some(0);
                    }
                }
                view.set_toast(format!("Found {} device(s) on local network", view.devices.len()));
                cx.notify();
            });
        })
        .detach();
    }

    fn connect_selected(&mut self, media_title: &str) {
        let Some(idx) = self.selected_device else {
            self.set_toast("Select a device first");
            return;
        };
        let Some(dev) = self.devices.get(idx).cloned() else {
            return;
        };
        if !is_lan_ipv4(dev.ip) {
            self.set_toast("Refused: target device is not on a private LAN");
            return;
        }
        self.sender_session = Some(ActiveSession {
            peer_name: dev.name.clone(),
            peer_ip: dev.ip,
            protocol: dev.protocol,
            media_title: media_title.to_string(),
            volume_pct: 80,
            paused: false,
            is_receiving: false,
        });
        self.set_toast(format!("Casting to {} ({})", dev.name, dev.protocol.label()));
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key.as_str() == "escape" {
            self.receiver.pending_consent = None;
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
            }
        } else {
            CastPalette {
                bg: 0xEEF1F6,
                surface: 0xF8F9FB,
                card: 0xFFFFFF,
                border: 0xD2D8E2,
                text: 0x1B1F26,
                muted: 0x5E6673,
                accent: 0x2F7CF6,
                green: 0x1D9A56,
                danger: 0xDC3545,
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
}

impl Render for CastView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some((_, ts)) = &self.toast
            && ts.elapsed() > Duration::from_secs(4)
        {
            self.toast = None;
        }
        let pal = self.palette();

        // Header with Sender / Receiver mode switcher
        let header = div()
            .w_full()
            .h(px(52.0))
            .px(px(16.0))
            .bg(rgb(pal.surface))
            .border_b_1()
            .border_color(rgb(pal.border))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        div()
                            .w(px(28.0))
                            .h(px(28.0))
                            .rounded(px(8.0))
                            .bg(rgb(pal.accent))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(rgb(0xFFFFFF))
                            .child("RC"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(div().text_sm().child("Cast"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child("AirPlay & Google Cast"),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("tab-sender")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(7.0))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(if self.active_tab == CastTab::Sender {
                                0xFFFFFF
                            } else {
                                pal.text
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_tab = CastTab::Sender;
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Cast to Device").to_string())
                            .animated("tab-sender-anim", Motion::snappy())
                            .bg(if self.active_tab == CastTab::Sender {
                                pal.accent
                            } else {
                                pal.card
                            }),
                    )
                    .child(
                        div()
                            .id("tab-receiver")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(7.0))
                            .cursor_pointer()
                            .text_xs()
                            .text_color(rgb(if self.active_tab == CastTab::Receiver {
                                0xFFFFFF
                            } else {
                                pal.text
                            }))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_tab = CastTab::Receiver;
                                cx.notify();
                            }))
                            .child(self.catalog.tr("Receiver").to_string())
                            .animated("tab-recv-anim", Motion::snappy())
                            .bg(if self.active_tab == CastTab::Receiver {
                                pal.accent
                            } else {
                                pal.card
                            }),
                    ),
            );

        let body = match self.active_tab {
            CastTab::Sender => self.render_sender(pal, cx).into_any_element(),
            CastTab::Receiver => self.render_receiver(pal, cx).into_any_element(),
        };

        let status = self
            .toast
            .as_ref()
            .map(|(s, _)| s.clone())
            .unwrap_or_else(|| {
                format!(
                    "Local network  •  Receiver: {}",
                    self.receiver.mode.label()
                )
            });

        div()
            .size_full()
            .track_focus(&self.focus_handle)
            .bg(rgb(pal.bg))
            .text_color(rgb(pal.text))
            .flex()
            .flex_col()
            .on_key_down(cx.listener(Self::on_key_down))
            .child(header)
            .child(div().flex_1().w_full().p(px(16.0)).child(body))
            .child(
                div()
                    .w_full()
                    .h(px(28.0))
                    .px(px(14.0))
                    .bg(rgb(pal.surface))
                    .border_t_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_xs()
                    .text_color(rgb(pal.muted))
                    .child(status)
                    .child("Local Network"),
            )
    }
}

impl CastView {
    fn render_sender(&self, pal: CastPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let devices = self.devices.clone();
        let has_selection = self.selected_device.is_some();
        let active_session = self.sender_session.clone();

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child(format!("DISCOVERED LAN DEVICES ({})", devices.len())),
                    )
                    .child(
                        div()
                            .id("btn-rescan")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(rgb(pal.card))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rescan(cx);
                                cx.notify();
                            }))
                            .child(if self.scanning {
                                "Scanning…"
                            } else {
                                "Scan Network"
                            }),
                    ),
            )
            // Device cards or calm empty state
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
                            .child("No AirPlay or Google Cast devices found"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(pal.muted))
                            .child("Make sure your TV or speaker is powered on and on the same Wi-Fi network."),
                    )
                    .child(
                        div()
                            .id("btn-empty-scan")
                            .mt(px(4.0))
                            .px(px(14.0))
                            .py(px(6.0))
                            .rounded(px(7.0))
                            .bg(rgb(pal.accent))
                            .text_color(rgb(0xFFFFFF))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.rescan(cx);
                                cx.notify();
                            }))
                            .child("Scan Again"),
                    )
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .children(devices.into_iter().enumerate().map(|(i, dev)| {
                        let sel = self.selected_device == Some(i);
                        let badge_col = match dev.protocol {
                            CastProtocol::AirPlay => 0x3B82F6,
                            CastProtocol::RaopAudio => 0x8B5CF6,
                            CastProtocol::GoogleCast => 0x10B981,
                        };
                        div()
                            .id(SharedString::from(format!("dev-{i}")))
                            .w_full()
                            .p(px(12.0))
                            .rounded(px(10.0))
                            .border_1()
                            .border_color(rgb(if sel { pal.accent } else { pal.border }))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_between()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected_device = Some(i);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(div().text_sm().child(dev.name))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(pal.muted))
                                            .child(format!("{}  •  {}:{}", dev.model, dev.ip, dev.port)),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(rgb(badge_col))
                                    .text_xs()
                                    .text_color(rgb(0xFFFFFF))
                                    .child(dev.protocol.label()),
                            )
                            .animated(SharedString::from(format!("dev-card-{i}")), Motion::snappy())
                            .bg(if sel { pal.surface } else { pal.card })
                    }))
                    .into_any_element()
            })
            // Action buttons for selected device
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("btn-mirror")
                            .px(px(14.0))
                            .py(px(7.0))
                            .rounded(px(7.0))
                            .bg(rgb(if has_selection { pal.accent } else { pal.surface }))
                            .text_color(rgb(if has_selection { 0xFFFFFF } else { pal.muted }))
                            .border_1()
                            .border_color(rgb(if has_selection { pal.accent } else { pal.border }))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.connect_selected("Mirroring Display");
                                cx.notify();
                            }))
                            .child("Mirror Screen"),
                    )
                    .child(
                        div()
                            .id("btn-audio")
                            .px(px(14.0))
                            .py(px(7.0))
                            .rounded(px(7.0))
                            .bg(rgb(if has_selection { pal.card } else { pal.surface }))
                            .border_1()
                            .border_color(rgb(pal.border))
                            .text_color(rgb(if has_selection { pal.text } else { pal.muted }))
                            .cursor_pointer()
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.connect_selected("Streaming System Audio");
                                cx.notify();
                            }))
                            .child("Stream Audio"),
                    ),
            )
            // Active Session Card
            .children(active_session.map(|sess| {
                div()
                    .w_full()
                    .p(px(14.0))
                    .rounded(px(10.0))
                    .bg(rgb(pal.card))
                    .border_1()
                    .border_color(rgb(pal.green))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.green))
                                    .child(format!("ACTIVE • {} ({})", sess.peer_name, sess.peer_ip)),
                            )
                            .child(div().text_sm().child(sess.media_title)),
                    )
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
                                this.sender_session = None;
                                this.set_toast("Disconnected cast session");
                                cx.notify();
                            }))
                            .child("Disconnect"),
                    )
                    .animated("active-session-card", Motion::ease_out(ms(160)))
                    .transition(true, Transition::opacity_from(0.5))
            }))
    }

    fn render_receiver(&self, pal: CastPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let modes = [
            ReceiverMode::Off,
            ReceiverMode::AskFirst,
            ReceiverMode::CurrentNetwork,
        ];
        let pending = self.receiver.pending_consent.clone();
        let active = self.receiver.active_session.clone();

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(14.0))
            // Access Policy Bar
            .child(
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
                            .flex_col()
                            .gap(px(4.0))
                            .child(div().text_sm().child("AirPlay & Google Cast Receiver"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child("Off by default • LAN-only bind • 4-digit PIN"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .children(modes.into_iter().map(|m| {
                                let active_m = self.receiver.mode == m;
                                div()
                                    .id(SharedString::from(format!("rmode-{}", m.label())))
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .text_xs()
                                    .text_color(rgb(if active_m { 0xFFFFFF } else { pal.text }))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.receiver.set_mode(m);
                                        cx.notify();
                                    }))
                                    .child(m.label())
                                    .animated(
                                        SharedString::from(format!("rmode-anim-{}", m.label())),
                                        Motion::snappy(),
                                    )
                                    .bg(if active_m { pal.accent } else { pal.surface })
                            })),
                    ),
            )
            // PIN Badge
            .child(
                div()
                    .p(px(12.0))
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
                            .child("Pairing PIN:")
                            .child(
                                div()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(pal.surface))
                                    .text_sm()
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
                                cx.notify();
                            }))
                            .child("New PIN"),
                    ),
            )
            // Animated Incoming Cast Consent Prompt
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
                            .child(
                                div()
                                    .text_sm()
                                    .child(format!("Incoming {} Request", req.protocol.label())),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(pal.muted))
                                    .child(format!("From {} ({})", req.sender_name, req.sender_ip)),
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
                                    .child("Decline"),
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
                                    .child("Accept"),
                            ),
                    )
                    .animated("consent-card", Motion::snappy())
                    .transition(
                        true,
                        Transition::move_edge(Edge::Top, 12.0)
                            .combined(Transition::opacity_from(0.5)),
                    )
            }))
            // Receiver Playback Viewport
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .rounded(px(12.0))
                    .bg(rgb(0x111318))
                    .border_1()
                    .border_color(rgb(pal.border))
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xFFFFFF))
                            .child(match active {
                                Some(ref s) => format!("▶ {} — {}", s.peer_name, s.media_title),
                                None => format!(
                                    "Receiver Ready ({}) — Waiting for LAN sender",
                                    self.receiver.mode.label()
                                ),
                            }),
                    )
                    .child(
                        div()
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(rgba(0xFFFFFF18))
                            .text_xs()
                            .text_color(rgb(0xC5CEDB))
                            .child("Advertising _airplay._tcp & _googlecast._tcp when enabled"),
                    ),
            )
    }
}
