// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use iced::widget::{button, column, container, row, scrollable, text, text_input, Space};
use iced::{Alignment, Background, Border, Element, Length, Shadow, Theme};

use crate::i18n::Locale;
use crate::inspector::{
    ellipsize_chars, pill_button_primary, pill_button_secondary, studio_root_style,
    studio_scrollable_style, throwbeam_input_style, AP_RED, AP_SHEET_BORDER, AP_SHEET_GLASS,
    AP_TEXT_PRIMARY, AP_TEXT_SECONDARY,
};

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

/// View rendered for Direct-IP connection (`IP[:PORT]` unicast `GET /info` probe).
pub fn view_direct_ip_modal<'a, Message: Clone + 'a>(
    locale: Locale,
    ip_value: &'a str,
    busy: bool,
    error_text: Option<&'a str>,
    on_input: impl Fn(String) -> Message + 'a,
    on_submit: Message,
    on_cancel: Message,
) -> Element<'a, Message> {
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

    if let Some(err) = error_text {
        col = col.push(
            text(ellipsize_chars(err, 160))
                .size(12)
                .color(AP_RED)
                .wrapping(text::Wrapping::WordOrGlyph),
        );
    }

    let submit_btn = if !busy && !ip_value.trim().is_empty() {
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
    }
}
