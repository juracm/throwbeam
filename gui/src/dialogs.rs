// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use iced::widget::{button, column, container, row, scrollable, svg, text, text_input, Space};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Theme};
use throwbeam_core::{classify_direct_ip, validate_direct_ip_target};

use crate::i18n::Locale;
use crate::inspector::{
    ellipsize_chars, mix_rgb, pill_button_primary, pill_button_secondary, studio_root_style,
    studio_scrollable_style, throwbeam_input_style, AP_BLUE, AP_ORANGE, AP_PILL_BORDER,
    AP_PILL_HOVER, AP_PILL_IDLE, AP_PILL_PRESSED, AP_RED, AP_SHEET_BORDER, AP_SHEET_GLASS,
    AP_TEXT_PRIMARY, AP_TEXT_SECONDARY, AP_TROUGH_DARK,
};

const CHECKBOX_CHECK_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" fill="none">
  <path d="M2.8 7.3L5.6 10.1L11.2 4.1" stroke="#FFFFFF" stroke-width="2.0" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##;

fn checkbox_check_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(CHECKBOX_CHECK_SVG))
        .clone()
}

/// Network-scope evaluation for the Direct-IP modal input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectIpInputPolicy {
    /// Safe LAN/link-local/loopback IP literal or non-IP hostname (checked again after DNS lookup).
    Allowed,
    /// Cloud instance metadata address (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`).
    BlockedCloudMetadata,
    /// Unspecified (`0.0.0.0`, `::`), multicast, or broadcast (`255.255.255.255`) address.
    BlockedInvalidScope,
    /// Public / non-LAN routable IP requiring explicit user opt-in ("Allow non-LAN IP").
    RequiresNonLanConfirmation,
}

/// Parses a literal IPv4/IPv6 address from user Direct-IP input (`IP`, `IP:PORT`, `[IPv6]`, `[IPv6]:PORT`).
pub fn parse_direct_ip_literal(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(v6) = inner.parse::<Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    None
}

/// Evaluates Direct-IP input against `throwbeam_core`'s `classify_direct_ip` and
/// `validate_direct_ip_target` policies.
pub fn evaluate_direct_ip_input(raw: &str) -> DirectIpInputPolicy {
    let Some(ip) = parse_direct_ip_literal(raw) else {
        return DirectIpInputPolicy::Allowed;
    };
    if validate_direct_ip_target(ip, false).is_ok() {
        return DirectIpInputPolicy::Allowed;
    }
    if classify_direct_ip(ip).is_cloud_metadata() {
        return DirectIpInputPolicy::BlockedCloudMetadata;
    }
    if validate_direct_ip_target(ip, true).is_err() {
        return DirectIpInputPolicy::BlockedInvalidScope;
    }
    DirectIpInputPolicy::RequiresNonLanConfirmation
}

fn non_lan_toggle_row_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (AP_PILL_HOVER, mix_rgb(AP_PILL_BORDER, AP_ORANGE, 0.45)),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_PILL_BORDER),
        button::Status::Active | button::Status::Disabled => {
            (AP_TROUGH_DARK, mix_rgb(AP_PILL_BORDER, AP_ORANGE, 0.35))
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_PRIMARY,
        border: Border {
            color: border,
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

fn checkbox_box_style(checked: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| {
        let (bg, border_color) = if checked {
            (AP_BLUE, AP_BLUE)
        } else {
            (AP_PILL_IDLE, AP_PILL_BORDER)
        };
        container::Style {
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_color,
                width: 1.5,
                radius: 5.0.into(),
            },
            shadow: Shadow::default(),
            ..Default::default()
        }
    }
}

fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_SHEET_GLASS)),
        border: Border {
            color: AP_SHEET_BORDER,
            width: 1.0,
            radius: 24.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

#[inline]
fn is_valid_four_digit_pin(pin: &str) -> bool {
    let trimmed = pin.trim();
    trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit())
}

/// View rendered for interactive 4-digit `SessionEvent::PinRequired` ThrowBeam pairing.
pub fn view_pin_modal<'a, Message: Clone + 'a>(
    locale: Locale,
    device_name: &'a str,
    pin_value: &'a str,
    error_text: Option<&'a str>,
    on_input: impl Fn(String) -> Message + 'a,
    on_submit: Message,
    on_cancel: Message,
) -> Element<'a, Message> {
    let safe_device = ellipsize_chars(device_name, 52);
    let subtitle = locale.pin_modal_subtitle(&safe_device);
    let mut col = column![
        text(locale.pin_modal_title())
            .size(18)
            .color(AP_TEXT_PRIMARY)
            .wrapping(text::Wrapping::None),
        text(subtitle)
            .size(13)
            .color(AP_TEXT_SECONDARY)
            .wrapping(text::Wrapping::WordOrGlyph),
        text_input("0000", pin_value)
            .on_input(on_input)
            .on_submit(on_submit.clone())
            .style(throwbeam_input_style)
            .size(18)
            .padding([8, 14]),
    ]
    .spacing(9)
    .max_width(420);

    if let Some(err) = error_text {
        col = col.push(
            text(ellipsize_chars(err, 140))
                .size(12)
                .color(AP_RED)
                .wrapping(text::Wrapping::WordOrGlyph),
        );
    }

    let submit_label = text(locale.btn_ok())
        .size(13)
        .wrapping(text::Wrapping::None);
    let submit_btn = if is_valid_four_digit_pin(pin_value) {
        button(submit_label)
            .style(pill_button_primary)
            .padding([8, 22])
            .on_press(on_submit)
    } else {
        button(submit_label)
            .style(pill_button_primary)
            .padding([8, 22])
    };

    col = col.push(
        row![
            Space::new().width(Length::Fill),
            button(
                text(locale.btn_cancel())
                    .size(13)
                    .wrapping(text::Wrapping::None)
            )
            .style(pill_button_secondary)
            .padding([8, 18])
            .on_press(on_cancel),
            submit_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    let card = container(col)
        .padding([16, 20])
        .width(Length::Fill)
        .style(modal_card_style);

    let scroll = scrollable(
        container(card)
            .padding(14)
            .width(Length::Fill)
            .center_x(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .direction(scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(4)
            .scroller_width(4)
            .margin(2),
    ))
    .style(studio_scrollable_style);

    container(scroll)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(studio_root_style)
        .into()
}

/// View rendered for Direct-IP connection (`IP[:PORT]` unicast `GET /info` probe) with
/// non-LAN / cloud-metadata SSRF guardrails.
#[allow(clippy::too_many_arguments)]
pub fn view_direct_ip_modal<'a, Message: Clone + 'a>(
    locale: Locale,
    ip_value: &'a str,
    busy: bool,
    allow_non_lan: bool,
    force_show_non_lan_toggle: bool,
    error_text: Option<&'a str>,
    on_input: impl Fn(String) -> Message + 'a,
    on_toggle_allow_non_lan: impl Fn(bool) -> Message + 'a,
    on_submit: Message,
    on_cancel: Message,
) -> Element<'a, Message> {
    let policy = evaluate_direct_ip_input(ip_value);
    let is_hard_blocked = matches!(
        policy,
        DirectIpInputPolicy::BlockedCloudMetadata | DirectIpInputPolicy::BlockedInvalidScope
    );
    let needs_non_lan_confirm = !is_hard_blocked
        && (policy == DirectIpInputPolicy::RequiresNonLanConfirmation || force_show_non_lan_toggle);
    let can_submit = !busy
        && !ip_value.trim().is_empty()
        && !is_hard_blocked
        && (!needs_non_lan_confirm || allow_non_lan);

    let mut col = column![
        text(locale.direct_ip_modal_title())
            .size(18)
            .color(AP_TEXT_PRIMARY)
            .wrapping(text::Wrapping::None),
        text(locale.direct_ip_modal_subtitle())
            .size(13)
            .color(AP_TEXT_SECONDARY)
            .wrapping(text::Wrapping::WordOrGlyph),
        text_input("192.168.1.50", ip_value)
            .on_input(on_input)
            .on_submit(on_submit.clone())
            .style(throwbeam_input_style)
            .size(15)
            .padding([8, 14]),
    ]
    .spacing(9)
    .max_width(440);

    if needs_non_lan_confirm {
        let check_indicator: Element<'a, Message> = if allow_non_lan {
            container(svg(checkbox_check_handle()).width(11).height(11))
                .width(18)
                .height(18)
                .center_x(18)
                .center_y(18)
                .style(checkbox_box_style(true))
                .into()
        } else {
            container(Space::new().width(11).height(11))
                .width(18)
                .height(18)
                .style(checkbox_box_style(false))
                .into()
        };

        let toggle_btn = button(
            row![
                check_indicator,
                text(locale.direct_ip_allow_non_lan())
                    .size(12)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(9)
            .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .width(Length::Fill)
        .style(non_lan_toggle_row_style)
        .on_press_maybe((!busy).then(|| on_toggle_allow_non_lan(!allow_non_lan)));

        col = col
            .push(
                text(locale.direct_ip_non_lan_warning())
                    .size(12)
                    .color(AP_ORANGE)
                    .wrapping(text::Wrapping::WordOrGlyph),
            )
            .push(toggle_btn);
    }

    let policy_error: Option<&'a str> = match policy {
        DirectIpInputPolicy::BlockedCloudMetadata => Some(locale.direct_ip_error_cloud_metadata()),
        DirectIpInputPolicy::BlockedInvalidScope => Some(locale.direct_ip_error_invalid_scope()),
        _ => None,
    };

    if let Some(err) = policy_error.or(error_text) {
        col = col.push(
            text(ellipsize_chars(err, 160))
                .size(12)
                .color(AP_RED)
                .wrapping(text::Wrapping::WordOrGlyph),
        );
    }

    let submit_btn = if can_submit {
        button(
            text(locale.btn_connect())
                .size(13)
                .wrapping(text::Wrapping::None),
        )
        .style(pill_button_primary)
        .padding([8, 20])
        .on_press(on_submit)
    } else if busy {
        button(
            text(locale.status_connecting())
                .size(13)
                .wrapping(text::Wrapping::None),
        )
        .style(pill_button_primary)
        .padding([8, 20])
    } else {
        button(
            text(locale.btn_connect())
                .size(13)
                .wrapping(text::Wrapping::None),
        )
        .style(pill_button_primary)
        .padding([8, 20])
    };

    col = col.push(
        row![
            Space::new().width(Length::Fill),
            button(
                text(locale.btn_cancel())
                    .size(13)
                    .wrapping(text::Wrapping::None)
            )
            .style(pill_button_secondary)
            .padding([8, 18])
            .on_press(on_cancel),
            submit_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    let card = container(col)
        .padding([16, 20])
        .width(Length::Fill)
        .style(modal_card_style);

    let scroll = scrollable(
        container(card)
            .padding(14)
            .width(Length::Fill)
            .center_x(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .direction(scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(4)
            .scroller_width(4)
            .margin(2),
    ))
    .style(studio_scrollable_style);

    container(scroll)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(studio_root_style)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::throwbeam_theme;

    #[test]
    fn test_four_digit_pin_validation() {
        assert!(is_valid_four_digit_pin("3939"));
        assert!(is_valid_four_digit_pin(" 0420 "));
        assert!(!is_valid_four_digit_pin(""));
        assert!(!is_valid_four_digit_pin("123"));
        assert!(!is_valid_four_digit_pin("12345"));
        assert!(!is_valid_four_digit_pin("12a4"));
    }

    #[test]
    fn test_modal_card_style_is_tiny_skia_shadow_free() {
        let theme = throwbeam_theme();
        let style = modal_card_style(&theme);
        assert_eq!(style.shadow.color.a, 0.0);
        assert_eq!(style.shadow.blur_radius, 0.0);
        assert_eq!(style.border.color.a, 1.0);
        match style.background {
            Some(Background::Color(c)) => assert_eq!(c.a, 1.0),
            _ => panic!("modal card must use solid Background::Color"),
        }
        for checked in [false, true] {
            let cb = checkbox_box_style(checked)(&theme);
            assert_eq!(cb.shadow.color.a, 0.0);
            assert_eq!(cb.border.color.a, 1.0);
            match cb.background {
                Some(Background::Color(c)) => assert_eq!(c.a, 1.0),
                _ => panic!("checkbox box must use solid Background::Color"),
            }
        }
        for status in [
            button::Status::Active,
            button::Status::Hovered,
            button::Status::Pressed,
            button::Status::Disabled,
        ] {
            let st = non_lan_toggle_row_style(&theme, status);
            assert_eq!(st.shadow.color.a, 0.0);
            assert_eq!(st.border.color.a, 1.0);
            match st.background {
                Some(Background::Color(c)) => assert_eq!(c.a, 1.0),
                _ => panic!("non-LAN toggle row must use solid Background::Color"),
            }
        }
        let svg_str = std::str::from_utf8(CHECKBOX_CHECK_SVG).expect("valid utf-8 svg");
        assert!(svg_str.starts_with("<svg ") && svg_str.ends_with("</svg>"));
    }

    #[test]
    fn test_direct_ip_input_policy_classifies_lan_metadata_invalid_and_public() {
        // Safe LAN, link-local, loopback, and hostnames are allowed directly
        for allowed in [
            "192.168.1.50",
            "192.168.1.50:7000",
            "10.0.0.15",
            "172.16.4.20:7000",
            "127.0.0.1:7000",
            "::1",
            "[::1]:7000",
            "169.254.10.20",
            "fe80::1",
            "living-room.local",
            "",
        ] {
            assert_eq!(
                evaluate_direct_ip_input(allowed),
                DirectIpInputPolicy::Allowed,
                "expected Allowed for '{allowed}'"
            );
        }

        // Cloud metadata endpoints (IPv4, IPv4:port, IPv4-mapped IPv6, AWS IPv6) always blocked
        for meta in [
            "169.254.169.254",
            "169.254.169.254:7000",
            "::ffff:169.254.169.254",
            "[::ffff:169.254.169.254]:7000",
            "fd00:ec2::254",
            "[fd00:ec2::254]:7000",
        ] {
            assert_eq!(
                evaluate_direct_ip_input(meta),
                DirectIpInputPolicy::BlockedCloudMetadata,
                "expected BlockedCloudMetadata for '{meta}'"
            );
        }

        // Unspecified, multicast, and broadcast always blocked
        for invalid in [
            "0.0.0.0",
            "0.0.0.0:7000",
            "::",
            "[::]:7000",
            "224.0.0.251",
            "239.255.255.250:7000",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert_eq!(
                evaluate_direct_ip_input(invalid),
                DirectIpInputPolicy::BlockedInvalidScope,
                "expected BlockedInvalidScope for '{invalid}'"
            );
        }

        // Public routable non-LAN IPs require explicit confirmation
        for public in [
            "8.8.8.8",
            "1.1.1.1:7000",
            "203.0.113.42",
            "2001:4860:4860::8888",
            "[2001:4860:4860::8888]:7000",
        ] {
            assert_eq!(
                evaluate_direct_ip_input(public),
                DirectIpInputPolicy::RequiresNonLanConfirmation,
                "expected RequiresNonLanConfirmation for '{public}'"
            );
        }
    }
}
