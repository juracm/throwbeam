// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Compile-time exhaustive localization for `throwbeam-gui`.
//!
//! Supports the 8 most common desktop languages (`English`, `Español`, `Français`, `Deutsch`,
//! `Português`, `Italiano`, `简体中文`, `日本語`) with zero external crate dependencies,
//! automatic POSIX/XDG locale detection, and exhaustive `match self` tables so missing keys are
//! impossible at compile time.

use std::borrow::Cow;

use throwbeam_core::{CongestionLevel, StreamQualityPreset};

use crate::tray::CaptureModeChoice;

/// Supported desktop UI languages for `throwbeam-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    En,
    Es,
    Fr,
    De,
    Pt,
    It,
    Zh,
    Ja,
}

impl Locale {
    /// All supported locales in menu presentation order.
    pub const ALL: [Self; 8] = [
        Self::En,
        Self::Es,
        Self::Fr,
        Self::De,
        Self::Pt,
        Self::It,
        Self::Zh,
        Self::Ja,
    ];

    /// Returns all supported locales in menu presentation order.
    pub const fn all() -> &'static [Locale] {
        &Self::ALL
    }

    /// Returns the BCP-47 / ISO 639-1 language code for this locale.
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Pt => "pt",
            Self::It => "it",
            Self::Zh => "zh",
            Self::Ja => "ja",
        }
    }

    /// Returns the endonym (native display name) for this locale.
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Es => "Español",
            Self::Fr => "Français",
            Self::De => "Deutsch",
            Self::Pt => "Português",
            Self::It => "Italiano",
            Self::Zh => "简体中文",
            Self::Ja => "日本語",
        }
    }

    /// Parses a BCP-47 or POSIX locale tag (e.g. `"es"`, `"es_MX.UTF-8"`, `"es-419"`, `"pt_BR"`,
    /// `"zh_CN.UTF-8"`, `"zh-Hans"`, `"ja_JP.UTF-8"`), case-insensitively.
    ///
    /// Rejects `"C"`, `"POSIX"`, empty strings, malformed tags, and unsupported languages.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Strip optional POSIX `@modifier` and `.codeset` suffixes (e.g. `es_ES.UTF-8@euro`).
        let without_modifier = trimmed.split_once('@').map_or(trimmed, |(left, _)| left);
        let base = without_modifier
            .split_once('.')
            .map_or(without_modifier, |(left, _)| left);
        if base.is_empty() {
            return None;
        }

        let mut parts = base.split(['-', '_']);
        let primary = parts.next()?;
        if primary.is_empty() || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        for subtag in parts {
            if subtag.is_empty() || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
        }

        if primary.eq_ignore_ascii_case("en") {
            Some(Self::En)
        } else if primary.eq_ignore_ascii_case("es") {
            Some(Self::Es)
        } else if primary.eq_ignore_ascii_case("fr") {
            Some(Self::Fr)
        } else if primary.eq_ignore_ascii_case("de") {
            Some(Self::De)
        } else if primary.eq_ignore_ascii_case("pt") {
            Some(Self::Pt)
        } else if primary.eq_ignore_ascii_case("it") {
            Some(Self::It)
        } else if primary.eq_ignore_ascii_case("zh") {
            Some(Self::Zh)
        } else if primary.eq_ignore_ascii_case("ja") {
            Some(Self::Ja)
        } else {
            None
        }
    }

    /// Resolves the active locale from standard environment variable values in priority order:
    /// `THROWBEAM_LANG` -> `LC_ALL` -> `LC_MESSAGES` -> `LANG` -> `LANGUAGE` (`:`-separated list),
    /// falling back to [`Locale::En`].
    pub fn detect_from_vars(
        throwbeam_lang: Option<&str>,
        lc_all: Option<&str>,
        lc_messages: Option<&str>,
        lang: Option<&str>,
        language: Option<&str>,
    ) -> Self {
        for tag in [throwbeam_lang, lc_all, lc_messages, lang]
            .into_iter()
            .flatten()
        {
            if let Some(locale) = Self::from_tag(tag) {
                return locale;
            }
        }
        if let Some(list) = language {
            for entry in list.split(':') {
                if let Some(locale) = Self::from_tag(entry) {
                    return locale;
                }
            }
        }
        Self::En
    }

    /// Detects the active locale from the current process environment.
    pub fn detect_from_env() -> Self {
        let throwbeam_lang = std::env::var("THROWBEAM_LANG").ok();
        let lc_all = std::env::var("LC_ALL").ok();
        let lc_messages = std::env::var("LC_MESSAGES").ok();
        let lang = std::env::var("LANG").ok();
        let language = std::env::var("LANGUAGE").ok();
        Self::detect_from_vars(
            throwbeam_lang.as_deref(),
            lc_all.as_deref(),
            lc_messages.as_deref(),
            lang.as_deref(),
            language.as_deref(),
        )
    }

    // ========================================================================
    // Capture Mode Labels, Badges & Stop Verbs
    // ========================================================================

    /// Full capture-mode label shown inside each receiver's tray submenu.
    pub const fn mode_tray_label(self, mode: CaptureModeChoice) -> &'static str {
        match mode {
            CaptureModeChoice::PrimaryMonitor => match self {
                Self::En => "Mirror Display",
                Self::Es => "Duplicar pantalla",
                Self::Fr => "Recopier l’écran",
                Self::De => "Bildschirm spiegeln",
                Self::Pt => "Espelhar tela",
                Self::It => "Duplica schermo",
                Self::Zh => "镜像屏幕",
                Self::Ja => "画面をミラーリング",
            },
            CaptureModeChoice::Virtual1080p60 => match self {
                Self::En => "Extend Display",
                Self::Es => "Extender pantalla",
                Self::Fr => "Étendre l’écran",
                Self::De => "Bildschirm erweitern",
                Self::Pt => "Estender tela",
                Self::It => "Estendi schermo",
                Self::Zh => "扩展屏幕",
                Self::Ja => "画面を拡張",
            },
            CaptureModeChoice::SingleWindow => match self {
                Self::En => "Share Single Window…",
                Self::Es => "Compartir una ventana…",
                Self::Fr => "Partager une fenêtre…",
                Self::De => "Einzelnes Fenster teilen…",
                Self::Pt => "Compartilhar janela…",
                Self::It => "Condividi una finestra…",
                Self::Zh => "共享单个窗口…",
                Self::Ja => "単一ウィンドウを共有…",
            },
            CaptureModeChoice::AudioOnly => self.mode_tray_audio_only(),
        }
    }

    /// Compact capture-mode label sized for the 4-way segmented control in the Control Sheet.
    pub const fn mode_segment_label(
        self,
        mode: CaptureModeChoice,
        is_switching_window: bool,
    ) -> &'static str {
        match mode {
            CaptureModeChoice::PrimaryMonitor => match self {
                Self::En => "Mirror",
                Self::Es => "Duplicar",
                Self::Fr => "Recopier",
                Self::De => "Spiegeln",
                Self::Pt => "Espelhar",
                Self::It => "Duplica",
                Self::Zh => "镜像",
                Self::Ja => "ミラー",
            },
            CaptureModeChoice::Virtual1080p60 => match self {
                Self::En => "Extend",
                Self::Es => "Extender",
                Self::Fr => "Étendre",
                Self::De => "Erweitern",
                Self::Pt => "Estender",
                Self::It => "Estendi",
                Self::Zh => "扩展",
                Self::Ja => "拡張",
            },
            CaptureModeChoice::SingleWindow => {
                if is_switching_window {
                    match self {
                        Self::En => "Switch…",
                        Self::Es => "Cambiar…",
                        Self::Fr => "Changer…",
                        Self::De => "Wechseln…",
                        Self::Pt => "Trocar…",
                        Self::It => "Cambia…",
                        Self::Zh => "切换…",
                        Self::Ja => "切替…",
                    }
                } else {
                    match self {
                        Self::En => "Window…",
                        Self::Es => "Ventana…",
                        Self::Fr => "Fenêtre…",
                        Self::De => "Fenster…",
                        Self::Pt => "Janela…",
                        Self::It => "Finestra…",
                        Self::Zh => "窗口…",
                        Self::Ja => "ウィンドウ",
                    }
                }
            }
            CaptureModeChoice::AudioOnly => self.mode_segment_audio(),
        }
    }

    /// Concise status badge for an active capture mode.
    pub const fn mode_active_badge(self, mode: CaptureModeChoice) -> &'static str {
        match mode {
            CaptureModeChoice::PrimaryMonitor => match self {
                Self::En => "Mirroring",
                Self::Es => "Duplicando",
                Self::Fr => "Recopie",
                Self::De => "Spiegelung",
                Self::Pt => "Espelhando",
                Self::It => "Duplicazione",
                Self::Zh => "镜像中",
                Self::Ja => "ミラーリング中",
            },
            CaptureModeChoice::Virtual1080p60 => match self {
                Self::En => "Extended",
                Self::Es => "Extendido",
                Self::Fr => "Étendu",
                Self::De => "Erweitert",
                Self::Pt => "Estendido",
                Self::It => "Esteso",
                Self::Zh => "已扩展",
                Self::Ja => "拡張中",
            },
            CaptureModeChoice::SingleWindow => match self {
                Self::En => "Window",
                Self::Es => "Ventana",
                Self::Fr => "Fenêtre",
                Self::De => "Fenster",
                Self::Pt => "Janela",
                Self::It => "Finestra",
                Self::Zh => "窗口",
                Self::Ja => "ウィンドウ",
            },
            CaptureModeChoice::AudioOnly => self.mode_active_badge_audio_only(),
        }
    }

    /// Top-level tray action verb for stopping an active session.
    pub const fn mode_stop_verb(self, mode: CaptureModeChoice) -> &'static str {
        match mode {
            CaptureModeChoice::PrimaryMonitor => match self {
                Self::En => "Stop Mirroring",
                Self::Es => "Detener duplicación",
                Self::Fr => "Arrêter la recopie",
                Self::De => "Spiegelung beenden",
                Self::Pt => "Parar espelhamento",
                Self::It => "Interrompi duplicazione",
                Self::Zh => "停止镜像",
                Self::Ja => "ミラーリングを停止",
            },
            CaptureModeChoice::Virtual1080p60 => match self {
                Self::En => "Stop Extended Display",
                Self::Es => "Detener pantalla extendida",
                Self::Fr => "Arrêter l’écran étendu",
                Self::De => "Erweiterten Bildschirm beenden",
                Self::Pt => "Parar tela estendida",
                Self::It => "Interrompi schermo esteso",
                Self::Zh => "停止扩展屏幕",
                Self::Ja => "拡張ディスプレイを停止",
            },
            CaptureModeChoice::SingleWindow => match self {
                Self::En => "Stop Window Sharing",
                Self::Es => "Dejar de compartir ventana",
                Self::Fr => "Arrêter le partage de fenêtre",
                Self::De => "Fensterfreigabe beenden",
                Self::Pt => "Parar compartilhamento de janela",
                Self::It => "Interrompi condivisione finestra",
                Self::Zh => "停止共享窗口",
                Self::Ja => "ウィンドウ共有を停止",
            },
            CaptureModeChoice::AudioOnly => self.mode_stop_verb_audio_only(),
        }
    }

    // ========================================================================
    // Top-Bar Tray Menu & Status Line
    // ========================================================================

    pub const fn tray_status_ready(self) -> &'static str {
        match self {
            Self::En => "ThrowBeam · Ready",
            Self::Es => "ThrowBeam · Listo",
            Self::Fr => "ThrowBeam · Prêt",
            Self::De => "ThrowBeam · Bereit",
            Self::Pt => "ThrowBeam · Pronto",
            Self::It => "ThrowBeam · Pronto",
            Self::Zh => "ThrowBeam · 就绪",
            Self::Ja => "ThrowBeam · 準備完了",
        }
    }

    pub const fn tray_status_choose_display(self) -> &'static str {
        match self {
            Self::En => "Choose Display or Window…",
            Self::Es => "Elige una pantalla o ventana…",
            Self::Fr => "Choisir un écran ou une fenêtre…",
            Self::De => "Bildschirm oder Fenster wählen…",
            Self::Pt => "Escolha uma tela ou janela…",
            Self::It => "Scegli schermo o finestra…",
            Self::Zh => "选择屏幕或窗口…",
            Self::Ja => "画面またはウィンドウを選択…",
        }
    }

    pub fn tray_status_connecting(self, target: &str) -> String {
        match self {
            Self::En => format!("Connecting to {target}…"),
            Self::Es => format!("Conectando con {target}…"),
            Self::Fr => format!("Connexion à {target}…"),
            Self::De => format!("Verbindung zu {target}…"),
            Self::Pt => format!("Conectando a {target}…"),
            Self::It => format!("Connessione a {target}…"),
            Self::Zh => format!("正在连接 {target}…"),
            Self::Ja => format!("{target} に接続中…"),
        }
    }

    pub fn tray_status_code_required(self, device_name: &str) -> String {
        match self {
            Self::En => format!("Code Required — {device_name}"),
            Self::Es => format!("Código requerido — {device_name}"),
            Self::Fr => format!("Code requis — {device_name}"),
            Self::De => format!("Code erforderlich — {device_name}"),
            Self::Pt => format!("Código necessário — {device_name}"),
            Self::It => format!("Codice richiesto — {device_name}"),
            Self::Zh => format!("需要验证码 — {device_name}"),
            Self::Ja => format!("コード入力が必要 — {device_name}"),
        }
    }

    pub const fn status_disconnecting(self) -> &'static str {
        match self {
            Self::En => "Disconnecting…",
            Self::Es => "Desconectando…",
            Self::Fr => "Déconnexion…",
            Self::De => "Verbindung wird getrennt…",
            Self::Pt => "Desconectando…",
            Self::It => "Disconnessione…",
            Self::Zh => "正在断开连接…",
            Self::Ja => "切断中…",
        }
    }

    pub fn tray_status_error(self, err: &str) -> String {
        match self {
            Self::En => format!("Error: {err}"),
            Self::Es => format!("Error: {err}"),
            Self::Fr => format!("Erreur : {err}"),
            Self::De => format!("Fehler: {err}"),
            Self::Pt => format!("Erro: {err}"),
            Self::It => format!("Errore: {err}"),
            Self::Zh => format!("错误：{err}"),
            Self::Ja => format!("エラー: {err}"),
        }
    }

    pub const fn searching_for_receivers(self) -> &'static str {
        match self {
            Self::En => "Searching for Receivers…",
            Self::Es => "Buscando receptores…",
            Self::Fr => "Recherche de récepteurs…",
            Self::De => "Suche nach Empfängern…",
            Self::Pt => "Procurando receptores…",
            Self::It => "Ricerca ricevitori…",
            Self::Zh => "正在搜索接收器…",
            Self::Ja => "レシーバーを検索中…",
        }
    }

    pub const fn no_receivers_found(self) -> &'static str {
        match self {
            Self::En => "No receivers found",
            Self::Es => "No se encontraron receptores",
            Self::Fr => "Aucun récepteur trouvé",
            Self::De => "Keine Empfänger gefunden",
            Self::Pt => "Nenhum receptor encontrado",
            Self::It => "Nessun ricevitore trovato",
            Self::Zh => "未找到接收器",
            Self::Ja => "レシーバーが見つかりません",
        }
    }

    pub const fn tray_discovery_unavailable(self) -> &'static str {
        match self {
            Self::En => "Discovery unavailable — Refresh or Connect by IP",
            Self::Es => "Detección no disponible — Actualizar o Conectar por IP",
            Self::Fr => "Détection indisponible — Actualiser ou Connexion par IP",
            Self::De => "Suche nicht verfügbar — Aktualisieren oder Per IP verbinden",
            Self::Pt => "Detecção indisponível — Atualizar ou Conectar por IP",
            Self::It => "Ricerca non disponibile — Aggiorna o Connetti per IP",
            Self::Zh => "自动发现不可用 — 请刷新或通过 IP 连接",
            Self::Ja => "自動検出を利用できません — 更新または IP で接続",
        }
    }

    pub const fn tray_change_shared_window(self) -> &'static str {
        match self {
            Self::En => "Change Shared Window…",
            Self::Es => "Cambiar ventana compartida…",
            Self::Fr => "Changer la fenêtre partagée…",
            Self::De => "Geteiltes Fenster wechseln…",
            Self::Pt => "Trocar janela compartilhada…",
            Self::It => "Cambia finestra condivisa…",
            Self::Zh => "更换共享窗口…",
            Self::Ja => "共有ウィンドウを変更…",
        }
    }

    pub const fn tray_disconnect(self) -> &'static str {
        match self {
            Self::En => "Disconnect",
            Self::Es => "Desconectar",
            Self::Fr => "Déconnecter",
            Self::De => "Trennen",
            Self::Pt => "Desconectar",
            Self::It => "Disconnetti",
            Self::Zh => "断开连接",
            Self::Ja => "切断",
        }
    }

    pub const fn connect_by_ip(self) -> &'static str {
        match self {
            Self::En => "Connect by IP…",
            Self::Es => "Conectar por IP…",
            Self::Fr => "Connexion par IP…",
            Self::De => "Per IP verbinden…",
            Self::Pt => "Conectar por IP…",
            Self::It => "Connetti per IP…",
            Self::Zh => "通过 IP 连接…",
            Self::Ja => "IP で接続…",
        }
    }

    pub const fn tray_refresh_receivers(self) -> &'static str {
        match self {
            Self::En => "Refresh Receivers",
            Self::Es => "Actualizar receptores",
            Self::Fr => "Actualiser les récepteurs",
            Self::De => "Empfänger aktualisieren",
            Self::Pt => "Atualizar receptores",
            Self::It => "Aggiorna ricevitori",
            Self::Zh => "刷新接收器",
            Self::Ja => "レシーバーを再検索",
        }
    }

    pub const fn tray_controls(self) -> &'static str {
        match self {
            Self::En => "ThrowBeam Controls…",
            Self::Es => "Controles de ThrowBeam…",
            Self::Fr => "Contrôles ThrowBeam…",
            Self::De => "ThrowBeam-Steuerung…",
            Self::Pt => "Controles do ThrowBeam…",
            Self::It => "Controlli ThrowBeam…",
            Self::Zh => "ThrowBeam 控制面板…",
            Self::Ja => "ThrowBeam コントロール…",
        }
    }

    pub const fn tray_language(self) -> &'static str {
        match self {
            Self::En => "Language",
            Self::Es => "Idioma",
            Self::Fr => "Langue",
            Self::De => "Sprache",
            Self::Pt => "Idioma",
            Self::It => "Lingua",
            Self::Zh => "语言",
            Self::Ja => "言語",
        }
    }

    pub const fn tray_quit(self) -> &'static str {
        match self {
            Self::En => "Quit ThrowBeam",
            Self::Es => "Salir de ThrowBeam",
            Self::Fr => "Quitter ThrowBeam",
            Self::De => "ThrowBeam beenden",
            Self::Pt => "Sair do ThrowBeam",
            Self::It => "Esci da ThrowBeam",
            Self::Zh => "退出 ThrowBeam",
            Self::Ja => "ThrowBeam を終了",
        }
    }

    // ========================================================================
    // Control Sheet Header, Discovery Cards & Receiver Pills
    // ========================================================================

    pub const fn wireless_display_noun(self) -> &'static str {
        match self {
            Self::En => "wireless display",
            Self::Es => "pantalla inalámbrica",
            Self::Fr => "écran sans fil",
            Self::De => "drahtloser Bildschirm",
            Self::Pt => "tela sem fio",
            Self::It => "schermo wireless",
            Self::Zh => "无线显示器",
            Self::Ja => "ワイヤレスディスプレイ",
        }
    }

    pub const fn header_searching_network(self) -> &'static str {
        match self {
            Self::En => "Searching local network…",
            Self::Es => "Buscando en la red local…",
            Self::Fr => "Recherche sur le réseau local…",
            Self::De => "Suche im lokalen Netzwerk…",
            Self::Pt => "Procurando na rede local…",
            Self::It => "Ricerca sulla rete locale…",
            Self::Zh => "正在搜索局域网…",
            Self::Ja => "ローカルネットワークを検索中…",
        }
    }

    pub const fn header_discovery_unavailable(self) -> &'static str {
        match self {
            Self::En => "Network discovery unavailable",
            Self::Es => "Detección de red no disponible",
            Self::Fr => "Détection réseau indisponible",
            Self::De => "Netzwerksuche nicht verfügbar",
            Self::Pt => "Detecção de rede indisponível",
            Self::It => "Ricerca di rete non disponibile",
            Self::Zh => "网络发现不可用",
            Self::Ja => "ネットワーク検出を利用できません",
        }
    }

    pub fn header_receivers_refreshing(self, count: usize) -> Cow<'static, str> {
        if count == 1 {
            Cow::Borrowed(match self {
                Self::En => "1 receiver · Refreshing…",
                Self::Es => "1 receptor · Actualizando…",
                Self::Fr => "1 récepteur · Actualisation…",
                Self::De => "1 Empfänger · Aktualisiere…",
                Self::Pt => "1 receptor · Atualizando…",
                Self::It => "1 ricevitore · Aggiornamento…",
                Self::Zh => "1 台接收器 · 正在刷新…",
                Self::Ja => "1 台のレシーバー · 更新中…",
            })
        } else {
            Cow::Owned(match self {
                Self::En => format!("{count} receivers · Refreshing…"),
                Self::Es => format!("{count} receptores · Actualizando…"),
                Self::Fr => format!("{count} récepteurs · Actualisation…"),
                Self::De => format!("{count} Empfänger · Aktualisiere…"),
                Self::Pt => format!("{count} receptores · Atualizando…"),
                Self::It => format!("{count} ricevitori · Aggiornamento…"),
                Self::Zh => format!("{count} 台接收器 · 正在刷新…"),
                Self::Ja => format!("{count} 台のレシーバー · 更新中…"),
            })
        }
    }

    pub fn header_receivers_available(self, count: usize) -> Cow<'static, str> {
        if count == 1 {
            Cow::Borrowed(match self {
                Self::En => "1 receiver available",
                Self::Es => "1 receptor disponible",
                Self::Fr => "1 récepteur disponible",
                Self::De => "1 Empfänger verfügbar",
                Self::Pt => "1 receptor disponível",
                Self::It => "1 ricevitore disponibile",
                Self::Zh => "已发现 1 台接收器",
                Self::Ja => "1 台のレシーバーが利用可能",
            })
        } else {
            Cow::Owned(match self {
                Self::En => format!("{count} receivers available"),
                Self::Es => format!("{count} receptores disponibles"),
                Self::Fr => format!("{count} récepteurs disponibles"),
                Self::De => format!("{count} Empfänger verfügbar"),
                Self::Pt => format!("{count} receptores disponíveis"),
                Self::It => format!("{count} ricevitori disponibili"),
                Self::Zh => format!("已发现 {count} 台接收器"),
                Self::Ja => format!("{count} 台のレシーバーが利用可能"),
            })
        }
    }

    pub const fn header_choose_display(self) -> &'static str {
        match self {
            Self::En => "Choose a display or window…",
            Self::Es => "Elige una pantalla o ventana…",
            Self::Fr => "Choisissez un écran ou une fenêtre…",
            Self::De => "Bildschirm oder Fenster auswählen…",
            Self::Pt => "Escolha uma tela ou janela…",
            Self::It => "Scegli uno schermo o una finestra…",
            Self::Zh => "请选择屏幕或窗口…",
            Self::Ja => "ディスプレイまたはウィンドウを選択…",
        }
    }

    pub const fn status_connecting(self) -> &'static str {
        match self {
            Self::En => "Connecting…",
            Self::Es => "Conectando…",
            Self::Fr => "Connexion…",
            Self::De => "Verbinde…",
            Self::Pt => "Conectando…",
            Self::It => "Connessione…",
            Self::Zh => "正在连接…",
            Self::Ja => "接続中…",
        }
    }

    pub const fn header_enter_pin(self) -> &'static str {
        match self {
            Self::En => "Enter the 4-digit code shown on TV",
            Self::Es => "Introduce el código de 4 dígitos de la TV",
            Self::Fr => "Saisissez le code à 4 chiffres affiché sur la TV",
            Self::De => "4-stelligen Code vom Fernseher eingeben",
            Self::Pt => "Digite o código de 4 dígitos exibido na TV",
            Self::It => "Inserisci il codice a 4 cifre mostrato sulla TV",
            Self::Zh => "请输入电视上显示的 4 位验证码",
            Self::Ja => "テレビに表示された 4 桁のコードを入力",
        }
    }

    pub const fn lossless_audio(self) -> &'static str {
        match self {
            Self::En => "Lossless Audio",
            Self::Es => "Audio sin pérdida",
            Self::Fr => "Audio sans perte",
            Self::De => "Verlustfreies Audio",
            Self::Pt => "Áudio sem perdas",
            Self::It => "Audio senza perdita",
            Self::Zh => "无损音频",
            Self::Ja => "ロスレスオーディオ",
        }
    }

    pub const fn header_moving_back(self) -> &'static str {
        match self {
            Self::En => "Moving back to this computer…",
            Self::Es => "Volviendo a este equipo…",
            Self::Fr => "Retour vers cet ordinateur…",
            Self::De => "Wechsle zurück zu diesem Computer…",
            Self::Pt => "Voltando para este computador…",
            Self::It => "Ritorno a questo computer…",
            Self::Zh => "正在切回本机…",
            Self::Ja => "このコンピュータに戻しています…",
        }
    }

    pub const fn header_interrupted(self) -> &'static str {
        match self {
            Self::En => "ThrowBeam Interrupted",
            Self::Es => "ThrowBeam interrumpido",
            Self::Fr => "ThrowBeam interrompu",
            Self::De => "ThrowBeam unterbrochen",
            Self::Pt => "ThrowBeam interrompido",
            Self::It => "ThrowBeam interrotto",
            Self::Zh => "ThrowBeam 已中断",
            Self::Ja => "ThrowBeam が中断されました",
        }
    }

    pub const fn move_to_this_computer(self) -> &'static str {
        match self {
            Self::En => "Move to This Computer",
            Self::Es => "Volver a este equipo",
            Self::Fr => "Revenir à cet ordinateur",
            Self::De => "Auf diesen Computer wechseln",
            Self::Pt => "Mover para este computador",
            Self::It => "Sposta su questo computer",
            Self::Zh => "切回此电脑",
            Self::Ja => "このコンピュータに戻す",
        }
    }

    pub const fn empty_scanning_body(self) -> &'static str {
        match self {
            Self::En => {
                "Looking for compatible wireless displays and speakers on your local network."
            }
            Self::Es => "Buscando pantallas inalámbricas y altavoces compatibles en tu red local.",
            Self::Fr => {
                "Recherche d’écrans sans fil et d’enceintes compatibles sur votre réseau local."
            }
            Self::De => {
                "Suche nach kompatiblen drahtlosen Bildschirmen und Lautsprechern im lokalen Netzwerk."
            }
            Self::Pt => {
                "Procurando telas sem fio e alto-falantes compatíveis na sua rede local."
            }
            Self::It => {
                "Ricerca di schermi wireless e altoparlanti compatibili sulla rete locale."
            }
            Self::Zh => "正在局域网中搜索兼容的无线显示器和扬声器。",
            Self::Ja => {
                "ローカルネットワーク上の対応ワイヤレスディスプレイやスピーカーを検索しています。"
            }
        }
    }

    pub const fn empty_ready_body(self) -> &'static str {
        match self {
            Self::En => {
                "Ensure your wireless display or speaker is awake on the same network, then click Refresh or Connect by IP below."
            }
            Self::Es => {
                "Comprueba que la pantalla inalámbrica o el altavoz esté encendido en la misma red y pulsa Actualizar o Conectar por IP abajo."
            }
            Self::Fr => {
                "Vérifiez que votre écran sans fil ou enceinte est allumé sur le même réseau, puis cliquez sur Actualiser ou Connexion par IP ci-dessous."
            }
            Self::De => {
                "Stelle sicher, dass der drahtlose Bildschirm oder Lautsprecher im selben Netzwerk aktiv ist, und klicke unten auf Aktualisieren oder Per IP verbinden."
            }
            Self::Pt => {
                "Verifique se a tela sem fio ou o alto-falante está ativo na mesma rede e clique em Atualizar ou Conectar por IP abaixo."
            }
            Self::It => {
                "Assicurati che lo schermo wireless o l’altoparlante sia attivo sulla stessa rete, quindi fai clic su Aggiorna o Connetti per IP qui sotto."
            }
            Self::Zh => {
                "请确保无线显示器或扬声器已唤醒并处于同一网络，然后点击刷新按钮或下方的「通过 IP 连接」。"
            }
            Self::Ja => {
                "ワイヤレスディスプレイやスピーカーが同じネットワーク上で起動していることを確認し、更新ボタンまたは下の「IP で接続」をクリックしてください。"
            }
        }
    }

    pub const fn empty_error_body_generic(self) -> &'static str {
        match self {
            Self::En => {
                "Automatic search could not reach local discovery. Try Refresh again or use Connect by IP below."
            }
            Self::Es => {
                "La búsqueda automática no pudo acceder a la detección local. Intenta Actualizar de nuevo o usa Conectar por IP abajo."
            }
            Self::Fr => {
                "La recherche automatique n’a pas pu joindre la détection locale. Essayez d’Actualiser à nouveau ou utilisez Connexion par IP ci-dessous."
            }
            Self::De => {
                "Die automatische Suche konnte die lokale Erkennung nicht erreichen. Versuche erneut zu aktualisieren oder nutze unten Per IP verbinden."
            }
            Self::Pt => {
                "A busca automática não conseguiu acessar a detecção local. Tente Atualizar novamente ou use Conectar por IP abaixo."
            }
            Self::It => {
                "La ricerca automatica non ha raggiunto il rilevamento locale. Prova ad Aggiornare o usa Connetti per IP qui sotto."
            }
            Self::Zh => "自动搜索无法访问本地网络发现服务。请重试刷新，或使用下方的「通过 IP 连接」。",
            Self::Ja => {
                "自動検索でローカル検出に接続できませんでした。もう一度更新するか、下の「IP で接続」をお使いください。"
            }
        }
    }

    pub fn empty_error_body_with_detail(self, detail: &str) -> String {
        match self {
            Self::En => format!("Try Refresh again or use Connect by IP below ({detail})."),
            Self::Es => {
                format!("Intenta Actualizar de nuevo o usa Conectar por IP abajo ({detail}).")
            }
            Self::Fr => format!(
                "Essayez d’Actualiser à nouveau ou utilisez Connexion par IP ci-dessous ({detail})."
            ),
            Self::De => format!(
                "Versuche erneut zu aktualisieren oder nutze unten Per IP verbinden ({detail})."
            ),
            Self::Pt => {
                format!("Tente Atualizar novamente ou use Conectar por IP abaixo ({detail}).")
            }
            Self::It => format!("Prova ad Aggiornare o usa Connetti per IP qui sotto ({detail})."),
            Self::Zh => format!("请重试刷新，或使用下方的「通过 IP 连接」（{detail}）。"),
            Self::Ja => {
                format!("もう一度更新するか、下の「IP で接続」をお使いください（{detail}）。")
            }
        }
    }

    pub const fn pill_select_display(self) -> &'static str {
        match self {
            Self::En => "Select display or window…",
            Self::Es => "Selecciona pantalla o ventana…",
            Self::Fr => "Sélectionnez un écran ou une fenêtre…",
            Self::De => "Bildschirm oder Fenster wählen…",
            Self::Pt => "Selecione tela ou janela…",
            Self::It => "Seleziona schermo o finestra…",
            Self::Zh => "请选择屏幕或窗口…",
            Self::Ja => "ディスプレイまたはウィンドウを選択…",
        }
    }

    pub const fn pill_enter_pin(self) -> &'static str {
        match self {
            Self::En => "Enter 4-digit code shown on TV…",
            Self::Es => "Introduce el código de 4 dígitos de la TV…",
            Self::Fr => "Saisissez le code à 4 chiffres sur la TV…",
            Self::De => "4-stelligen Code vom TV eingeben…",
            Self::Pt => "Digite o código de 4 dígitos na TV…",
            Self::It => "Inserisci il codice a 4 cifre sulla TV…",
            Self::Zh => "请输入电视显示的 4 位验证码…",
            Self::Ja => "テレビの 4 桁コードを入力…",
        }
    }

    pub const fn pill_direct_ip(self) -> &'static str {
        match self {
            Self::En => "Direct IP",
            Self::Es => "IP directa",
            Self::Fr => "IP directe",
            Self::De => "Direkte IP",
            Self::Pt => "IP direto",
            Self::It => "IP diretto",
            Self::Zh => "直连 IP",
            Self::Ja => "ダイレクト IP",
        }
    }

    // ========================================================================
    // Floating Audio Card & Stream Diagnostics Drawer
    // ========================================================================

    pub const fn timing_short_ptp_locked(self) -> &'static str {
        match self {
            Self::En => "PTP Locked",
            Self::Es => "PTP sincronizado",
            Self::Fr => "PTP verrouillé",
            Self::De => "PTP synchron",
            Self::Pt => "PTP sincronizado",
            Self::It => "PTP agganciato",
            Self::Zh => "PTP 已锁定",
            Self::Ja => "PTP 同期済み",
        }
    }

    pub const fn timing_short_ntp_locked(self) -> &'static str {
        match self {
            Self::En => "NTP Locked",
            Self::Es => "NTP sincronizado",
            Self::Fr => "NTP verrouillé",
            Self::De => "NTP synchron",
            Self::Pt => "NTP sincronizado",
            Self::It => "NTP agganciato",
            Self::Zh => "NTP 已锁定",
            Self::Ja => "NTP 同期済み",
        }
    }

    pub const fn timing_short_syncing(self) -> &'static str {
        match self {
            Self::En => "Clock Syncing",
            Self::Es => "Sincronizando reloj",
            Self::Fr => "Synchro horloge",
            Self::De => "Taktsynchronisation",
            Self::Pt => "Sincronizando relógio",
            Self::It => "Sincronizzazione clock",
            Self::Zh => "时钟同步中",
            Self::Ja => "クロック同期中",
        }
    }

    pub fn floating_encode_latency(self, timing_short: &str, encode_ms: f64) -> String {
        match self {
            Self::En => format!("{timing_short}  ·  avg {encode_ms:.1} ms encode"),
            Self::Es => format!("{timing_short}  ·  {encode_ms:.1} ms codif. media"),
            Self::Fr => format!("{timing_short}  ·  encodage moy. {encode_ms:.1} ms"),
            Self::De => format!("{timing_short}  ·  Ø {encode_ms:.1} ms Kodierung"),
            Self::Pt => format!("{timing_short}  ·  média {encode_ms:.1} ms codif."),
            Self::It => format!("{timing_short}  ·  codifica media {encode_ms:.1} ms"),
            Self::Zh => format!("{timing_short}  ·  平均编码 {encode_ms:.1} ms"),
            Self::Ja => format!("{timing_short}  ·  平均エンコード {encode_ms:.1} ms"),
        }
    }

    pub const fn floating_idle_primary(self) -> &'static str {
        match self {
            Self::En => "This Computer  ·  System Audio",
            Self::Es => "Este equipo  ·  Audio del sistema",
            Self::Fr => "Cet ordinateur  ·  Audio système",
            Self::De => "Dieser Computer  ·  Systemaudio",
            Self::Pt => "Este computador  ·  Áudio do sistema",
            Self::It => "Questo computer  ·  Audio di sistema",
            Self::Zh => "此电脑  ·  系统音频",
            Self::Ja => "このコンピュータ  ·  システム音声",
        }
    }

    pub const fn floating_idle_secondary_tray(self) -> &'static str {
        match self {
            Self::En => "Active in top bar  ·  Stream diagnostics",
            Self::Es => "Activo en barra superior  ·  Diagnóstico",
            Self::Fr => "Actif dans la barre  ·  Diagnostics du flux",
            Self::De => "In der oberen Leiste aktiv  ·  Stream-Diagnose",
            Self::Pt => "Ativo na barra superior  ·  Diagnóstico",
            Self::It => "Attivo nella barra superiore  ·  Diagnostica",
            Self::Zh => "已在顶部栏运行  ·  流媒体诊断",
            Self::Ja => "トップバーで稼働中  ·  ストリーム診断",
        }
    }

    pub const fn floating_idle_secondary_standalone(self) -> &'static str {
        match self {
            Self::En => "Standalone mode  ·  Stream diagnostics",
            Self::Es => "Modo independiente  ·  Diagnóstico",
            Self::Fr => "Mode autonome  ·  Diagnostics du flux",
            Self::De => "Eigenständiger Modus  ·  Stream-Diagnose",
            Self::Pt => "Modo independente  ·  Diagnóstico",
            Self::It => "Modalità autonoma  ·  Diagnostica",
            Self::Zh => "独立窗口模式  ·  流媒体诊断",
            Self::Ja => "スタンドアロン  ·  ストリーム診断",
        }
    }

    pub const fn btn_hide(self) -> &'static str {
        match self {
            Self::En => "Hide",
            Self::Es => "Ocultar",
            Self::Fr => "Masquer",
            Self::De => "Ausblenden",
            Self::Pt => "Ocultar",
            Self::It => "Nascondi",
            Self::Zh => "收起",
            Self::Ja => "隠す",
        }
    }

    pub const fn diag_title(self) -> &'static str {
        match self {
            Self::En => "Stream Diagnostics",
            Self::Es => "Diagnóstico del flujo",
            Self::Fr => "Diagnostics du flux",
            Self::De => "Stream-Diagnose",
            Self::Pt => "Diagnóstico do fluxo",
            Self::It => "Diagnostica flusso",
            Self::Zh => "流媒体诊断",
            Self::Ja => "ストリーム診断",
        }
    }

    pub const fn diag_copy_report(self) -> &'static str {
        match self {
            Self::En => "Copy Report",
            Self::Es => "Copiar informe",
            Self::Fr => "Copier le rapport",
            Self::De => "Bericht kopieren",
            Self::Pt => "Copiar relatório",
            Self::It => "Copia rapporto",
            Self::Zh => "复制报告",
            Self::Ja => "レポートをコピー",
        }
    }

    pub const fn diag_pipeline(self) -> &'static str {
        match self {
            Self::En => "Pipeline",
            Self::Es => "Canalización",
            Self::Fr => "Pipeline",
            Self::De => "Pipeline",
            Self::Pt => "Pipeline",
            Self::It => "Pipeline",
            Self::Zh => "流水线",
            Self::Ja => "パイプライン",
        }
    }

    pub const fn diag_pipeline_standby(self) -> &'static str {
        match self {
            Self::En => "Idle — Pipeline Standby",
            Self::Es => "Inactivo — En espera",
            Self::Fr => "Inactif — En veille",
            Self::De => "Inaktiv — Bereitschaft",
            Self::Pt => "Inativo — Em espera",
            Self::It => "Inattivo — In attesa",
            Self::Zh => "空闲 — 流水线待机",
            Self::Ja => "待機中 — パイプライン待機",
        }
    }

    pub const fn diag_canvas_encode(self) -> &'static str {
        match self {
            Self::En => "Canvas & Encode",
            Self::Es => "Lienzo y codif.",
            Self::Fr => "Image et encodage",
            Self::De => "Bild & Kodierung",
            Self::Pt => "Tela e codif.",
            Self::It => "Canvas e codifica",
            Self::Zh => "画面与编码",
            Self::Ja => "映像とエンコード",
        }
    }

    pub fn diag_canvas_standby(self, fps: u32) -> String {
        match self {
            Self::En => format!("Standby ({fps} fps target)"),
            Self::Es => format!("En espera (objetivo {fps} fps)"),
            Self::Fr => format!("En veille ({fps} fps cible)"),
            Self::De => format!("Bereitschaft (Ziel {fps} fps)"),
            Self::Pt => format!("Em espera (meta {fps} fps)"),
            Self::It => format!("In attesa (target {fps} fps)"),
            Self::Zh => format!("待机（目标 {fps} fps）"),
            Self::Ja => format!("待機中（目標 {fps} fps）"),
        }
    }

    pub const fn diag_clock_sync(self) -> &'static str {
        match self {
            Self::En => "Clock Sync",
            Self::Es => "Sincr. reloj",
            Self::Fr => "Synchro horloge",
            Self::De => "Taktsync",
            Self::Pt => "Sincr. relógio",
            Self::It => "Sincr. clock",
            Self::Zh => "时钟同步",
            Self::Ja => "クロック同期",
        }
    }

    pub fn diag_timing_ptp_clock(self, clock_id: u64) -> String {
        match self {
            Self::En => format!("PTP 0xD7 Phase-Locked (ClockID 0x{clock_id:016X})"),
            Self::Es => format!("PTP 0xD7 sincronizado (ClockID 0x{clock_id:016X})"),
            Self::Fr => format!("PTP 0xD7 verrouillé (ClockID 0x{clock_id:016X})"),
            Self::De => format!("PTP 0xD7 synchron (ClockID 0x{clock_id:016X})"),
            Self::Pt => format!("PTP 0xD7 sincronizado (ClockID 0x{clock_id:016X})"),
            Self::It => format!("PTP 0xD7 agganciato (ClockID 0x{clock_id:016X})"),
            Self::Zh => format!("PTP 0xD7 锁相（ClockID 0x{clock_id:016X}）"),
            Self::Ja => format!("PTP 0xD7 位相同期（ClockID 0x{clock_id:016X}）"),
        }
    }

    pub const fn diag_timing_ptp_port_override(self) -> &'static str {
        match self {
            Self::En => "PTP 0xD7 Phase-Locked (Port Override)",
            Self::Es => "PTP 0xD7 sincronizado (puerto directo)",
            Self::Fr => "PTP 0xD7 verrouillé (port forcé)",
            Self::De => "PTP 0xD7 synchron (Port-Override)",
            Self::Pt => "PTP 0xD7 sincronizado (porta direta)",
            Self::It => "PTP 0xD7 agganciato (porta forzata)",
            Self::Zh => "PTP 0xD7 锁相（端口覆盖）",
            Self::Ja => "PTP 0xD7 位相同期（ポート指定）",
        }
    }

    pub const fn diag_timing_ntp_fallback(self) -> &'static str {
        match self {
            Self::En => "NTP 0xD4 Phase-Locked (Fallback)",
            Self::Es => "NTP 0xD4 sincronizado (respaldo)",
            Self::Fr => "NTP 0xD4 verrouillé (secours)",
            Self::De => "NTP 0xD4 synchron (Fallback)",
            Self::Pt => "NTP 0xD4 sincronizado (alternativo)",
            Self::It => "NTP 0xD4 agganciato (fallback)",
            Self::Zh => "NTP 0xD4 锁相（回退）",
            Self::Ja => "NTP 0xD4 位相同期（フォールバック）",
        }
    }

    pub const fn diag_timing_ntp_direct(self) -> &'static str {
        match self {
            Self::En => "NTP 0xD4 Phase-Locked (0xD2/0xD3)",
            Self::Es => "NTP 0xD4 sincronizado (0xD2/0xD3)",
            Self::Fr => "NTP 0xD4 verrouillé (0xD2/0xD3)",
            Self::De => "NTP 0xD4 synchron (0xD2/0xD3)",
            Self::Pt => "NTP 0xD4 sincronizado (0xD2/0xD3)",
            Self::It => "NTP 0xD4 agganciato (0xD2/0xD3)",
            Self::Zh => "NTP 0xD4 锁相（0xD2/0xD3）",
            Self::Ja => "NTP 0xD4 位相同期（0xD2/0xD3）",
        }
    }

    pub const fn diag_not_negotiated(self) -> &'static str {
        match self {
            Self::En => "Not Negotiated",
            Self::Es => "No negociado",
            Self::Fr => "Non négocié",
            Self::De => "Nicht ausgehandelt",
            Self::Pt => "Não negociado",
            Self::It => "Non negoziato",
            Self::Zh => "未协商",
            Self::Ja => "未ネゴシエーション",
        }
    }

    pub const fn diag_cipher_wifi(self) -> &'static str {
        match self {
            Self::En => "Cipher & Wi-Fi",
            Self::Es => "Cifrado y Wi-Fi",
            Self::Fr => "Chiffrement et Wi-Fi",
            Self::De => "Chiffre & WLAN",
            Self::Pt => "Cifra e Wi-Fi",
            Self::It => "Cifratura e Wi-Fi",
            Self::Zh => "加密与 Wi-Fi",
            Self::Ja => "暗号化と Wi-Fi",
        }
    }

    pub const fn diag_standby_lower(self) -> &'static str {
        match self {
            Self::En => "standby",
            Self::Es => "en espera",
            Self::Fr => "en veille",
            Self::De => "Bereitschaft",
            Self::Pt => "em espera",
            Self::It => "in attesa",
            Self::Zh => "待机",
            Self::Ja => "待機中",
        }
    }

    pub const fn diag_wired_na(self) -> &'static str {
        match self {
            Self::En => "Wired / N/A",
            Self::Es => "Cable / N/D",
            Self::Fr => "Filaire / N/D",
            Self::De => "Kabel / k. A.",
            Self::Pt => "Cabo / N/D",
            Self::It => "Cavo / N/D",
            Self::Zh => "有线 / 无",
            Self::Ja => "有線 / なし",
        }
    }

    pub const fn diag_video_sent(self) -> &'static str {
        match self {
            Self::En => "Video Sent",
            Self::Es => "Vídeo enviado",
            Self::Fr => "Vidéo envoyée",
            Self::De => "Gesendetes Video",
            Self::Pt => "Vídeo enviado",
            Self::It => "Video inviato",
            Self::Zh => "已发视频",
            Self::Ja => "送信映像",
        }
    }

    pub fn diag_video_frames(self, frames: u64, bytes_formatted: &str) -> String {
        match self {
            Self::En => format!("{frames} frames ({bytes_formatted})"),
            Self::Es => format!("{frames} fotogramas ({bytes_formatted})"),
            Self::Fr => format!("{frames} images ({bytes_formatted})"),
            Self::De => format!("{frames} Frames ({bytes_formatted})"),
            Self::Pt => format!("{frames} quadros ({bytes_formatted})"),
            Self::It => format!("{frames} fotogrammi ({bytes_formatted})"),
            Self::Zh => format!("{frames} 帧（{bytes_formatted}）"),
            Self::Ja => format!("{frames} フレーム（{bytes_formatted}）"),
        }
    }

    pub const fn diag_keepalives_overruns(self) -> &'static str {
        match self {
            Self::En => "Keepalives / Overruns",
            Self::Es => "Keepalives / Desbordes",
            Self::Fr => "Maintiens / Débord.",
            Self::De => "Keepalives / Überläufe",
            Self::Pt => "Keepalives / Excessos",
            Self::It => "Keepalive / Sovraccar.",
            Self::Zh => "保活 / 溢出",
            Self::Ja => "キープアライブ / 超過",
        }
    }

    pub const fn diag_audio_format(self) -> &'static str {
        match self {
            Self::En => "Audio Format",
            Self::Es => "Formato de audio",
            Self::Fr => "Format audio",
            Self::De => "Audioformat",
            Self::Pt => "Formato de áudio",
            Self::It => "Formato audio",
            Self::Zh => "音频格式",
            Self::Ja => "音声形式",
        }
    }

    pub const fn diag_audio_standby(self, boost: bool) -> &'static str {
        if boost {
            match self {
                Self::En => "Standby (+4.5 dB)",
                Self::Es => "En espera (+4.5 dB)",
                Self::Fr => "En veille (+4,5 dB)",
                Self::De => "Bereitschaft (+4,5 dB)",
                Self::Pt => "Em espera (+4,5 dB)",
                Self::It => "In attesa (+4,5 dB)",
                Self::Zh => "待机 (+4.5 dB)",
                Self::Ja => "待機中 (+4.5 dB)",
            }
        } else {
            match self {
                Self::En => "Standby (0 dB)",
                Self::Es => "En espera (0 dB)",
                Self::Fr => "En veille (0 dB)",
                Self::De => "Bereitschaft (0 dB)",
                Self::Pt => "Em espera (0 dB)",
                Self::It => "In attesa (0 dB)",
                Self::Zh => "待机 (0 dB)",
                Self::Ja => "待機中 (0 dB)",
            }
        }
    }

    pub const fn diag_audio_packets(self) -> &'static str {
        match self {
            Self::En => "Audio Packets",
            Self::Es => "Paquetes audio",
            Self::Fr => "Paquets audio",
            Self::De => "Audiopakete",
            Self::Pt => "Pacotes de áudio",
            Self::It => "Pacchetti audio",
            Self::Zh => "音频包",
            Self::Ja => "音声パケット",
        }
    }

    pub fn diag_audio_packets_val(self, packets: u64, links: u32, peak_pct: u32) -> String {
        match self {
            Self::En => format!("{packets} ({links} links, {peak_pct}%)"),
            Self::Es => format!("{packets} ({links} enlaces, {peak_pct}%)"),
            Self::Fr => format!("{packets} ({links} liens, {peak_pct}%)"),
            Self::De => format!("{packets} ({links} Links, {peak_pct}%)"),
            Self::Pt => format!("{packets} ({links} enlaces, {peak_pct}%)"),
            Self::It => format!("{packets} ({links} colleg., {peak_pct}%)"),
            Self::Zh => format!("{packets}（{links} 路连接，{peak_pct}%）"),
            Self::Ja => format!("{packets}（{links} リンク、{peak_pct}%）"),
        }
    }

    pub const fn diag_nacks_heartbeats(self) -> &'static str {
        match self {
            Self::En => "NACKs / Heartbeats",
            Self::Es => "NACKs / Latidos",
            Self::Fr => "NACK / Pulsations",
            Self::De => "NACKs / Heartbeats",
            Self::Pt => "NACKs / Batimentos",
            Self::It => "NACK / Heartbeat",
            Self::Zh => "NACK / 心跳",
            Self::Ja => "NACK / ハートビート",
        }
    }

    pub const fn doctor_copy_collecting(self) -> &'static str {
        match self {
            Self::En => "Collecting privacy-redacted report…",
            Self::Es => "Recopilando informe sin datos privados…",
            Self::Fr => "Collecte du rapport anonymisé…",
            Self::De => "Erstelle anonymisierten Bericht…",
            Self::Pt => "Coletando relatório anonimizado…",
            Self::It => "Raccolta rapporto anonimizzato…",
            Self::Zh => "正在生成隐私脱敏诊断报告…",
            Self::Ja => "プライバシー保護レポートを作成中…",
        }
    }

    pub const fn doctor_copy_copied(self) -> &'static str {
        match self {
            Self::En => "Copied diagnostic report to clipboard.",
            Self::Es => "Informe de diagnóstico copiado al portapapeles.",
            Self::Fr => "Rapport de diagnostic copié dans le presse-papiers.",
            Self::De => "Diagnosebericht in die Zwischenablage kopiert.",
            Self::Pt => "Relatório de diagnóstico copiado para a área de transferência.",
            Self::It => "Rapporto diagnostico copiato negli appunti.",
            Self::Zh => "诊断报告已复制到剪贴板。",
            Self::Ja => "診断レポートをクリップボードにコピーしました。",
        }
    }

    pub const fn btn_quit(self) -> &'static str {
        match self {
            Self::En => "Quit",
            Self::Es => "Salir",
            Self::Fr => "Quitter",
            Self::De => "Beenden",
            Self::Pt => "Sair",
            Self::It => "Esci",
            Self::Zh => "退出",
            Self::Ja => "終了",
        }
    }

    // ========================================================================
    // Window Titles & Pairing / Connect-by-IP Modals
    // ========================================================================

    pub fn window_title_pin(self, device_name: &str) -> String {
        match self {
            Self::En => format!("ThrowBeam — Pair {device_name}"),
            Self::Es => format!("ThrowBeam — Vincular {device_name}"),
            Self::Fr => format!("ThrowBeam — Jumeler {device_name}"),
            Self::De => format!("ThrowBeam — {device_name} koppeln"),
            Self::Pt => format!("ThrowBeam — Parear {device_name}"),
            Self::It => format!("ThrowBeam — Abbina {device_name}"),
            Self::Zh => format!("ThrowBeam — 配对 {device_name}"),
            Self::Ja => format!("ThrowBeam — {device_name} とペアリング"),
        }
    }

    pub const fn window_title_direct_ip(self) -> &'static str {
        match self {
            Self::En => "ThrowBeam — Connect to Display",
            Self::Es => "ThrowBeam — Conectar a pantalla",
            Self::Fr => "ThrowBeam — Connexion à un écran",
            Self::De => "ThrowBeam — Mit Bildschirm verbinden",
            Self::Pt => "ThrowBeam — Conectar à tela",
            Self::It => "ThrowBeam — Connetti allo schermo",
            Self::Zh => "ThrowBeam — 连接到显示器",
            Self::Ja => "ThrowBeam — ディスプレイに接続",
        }
    }

    pub const fn pin_modal_title(self) -> &'static str {
        match self {
            Self::En => "ThrowBeam Code",
            Self::Es => "Código de ThrowBeam",
            Self::Fr => "Code ThrowBeam",
            Self::De => "ThrowBeam-Code",
            Self::Pt => "Código ThrowBeam",
            Self::It => "Codice ThrowBeam",
            Self::Zh => "ThrowBeam 验证码",
            Self::Ja => "ThrowBeam コード",
        }
    }

    pub fn pin_modal_subtitle(self, device_name: &str) -> String {
        match self {
            Self::En => format!("Enter the 4-digit code shown on “{device_name}”."),
            Self::Es => format!("Introduce el código de 4 dígitos mostrado en «{device_name}»."),
            Self::Fr => {
                format!("Saisissez le code à 4 chiffres affiché sur « {device_name} ».")
            }
            Self::De => {
                format!("Gib den 4-stelligen Code ein, der auf „{device_name}“ angezeigt wird.")
            }
            Self::Pt => format!("Digite o código de 4 dígitos exibido em “{device_name}”."),
            Self::It => format!("Inserisci il codice a 4 cifre mostrato su «{device_name}»."),
            Self::Zh => format!("请输入“{device_name}”上显示的 4 位验证码。"),
            Self::Ja => format!("「{device_name}」に表示された 4 桁のコードを入力してください。"),
        }
    }

    pub const fn pin_error_four_digits(self) -> &'static str {
        match self {
            Self::En => "Please enter all 4 digits.",
            Self::Es => "Introduce los 4 dígitos.",
            Self::Fr => "Veuillez saisir les 4 chiffres.",
            Self::De => "Bitte gib alle 4 Ziffern ein.",
            Self::Pt => "Digite todos os 4 dígitos.",
            Self::It => "Inserisci tutte le 4 cifre.",
            Self::Zh => "请输入完整的 4 位数字。",
            Self::Ja => "4 桁の数字をすべて入力してください。",
        }
    }

    pub const fn btn_cancel(self) -> &'static str {
        match self {
            Self::En => "Cancel",
            Self::Es => "Cancelar",
            Self::Fr => "Annuler",
            Self::De => "Abbrechen",
            Self::Pt => "Cancelar",
            Self::It => "Annulla",
            Self::Zh => "取消",
            Self::Ja => "キャンセル",
        }
    }

    pub const fn btn_ok(self) -> &'static str {
        match self {
            Self::En => "OK",
            Self::Es => "Aceptar",
            Self::Fr => "OK",
            Self::De => "OK",
            Self::Pt => "OK",
            Self::It => "OK",
            Self::Zh => "确定",
            Self::Ja => "OK",
        }
    }

    pub const fn direct_ip_modal_title(self) -> &'static str {
        match self {
            Self::En => "Connect to Display",
            Self::Es => "Conectar a pantalla",
            Self::Fr => "Connexion à un écran",
            Self::De => "Mit Bildschirm verbinden",
            Self::Pt => "Conectar à tela",
            Self::It => "Connetti allo schermo",
            Self::Zh => "连接到显示器",
            Self::Ja => "ディスプレイに接続",
        }
    }

    pub const fn direct_ip_modal_subtitle(self) -> &'static str {
        match self {
            Self::En => {
                "Enter the IP address of a wireless display or receiver (default port 7000)."
            }
            Self::Es => {
                "Introduce la dirección IP de una pantalla o receptor inalámbrico (puerto 7000 por defecto)."
            }
            Self::Fr => {
                "Saisissez l’adresse IP d’un écran sans fil ou récepteur (port 7000 par défaut)."
            }
            Self::De => {
                "Gib die IP-Adresse eines drahtlosen Bildschirms oder Empfängers ein (Standardport 7000)."
            }
            Self::Pt => {
                "Digite o endereço IP de uma tela ou receptor sem fio (porta padrão 7000)."
            }
            Self::It => {
                "Inserisci l’indirizzo IP di uno schermo wireless o ricevitore (porta predefinita 7000)."
            }
            Self::Zh => "输入无线显示器或接收器的 IP 地址（默认端口 7000）。",
            Self::Ja => {
                "ワイヤレスディスプレイまたはレシーバーの IP アドレスを入力してください（既定ポート 7000）。"
            }
        }
    }

    pub const fn btn_connect(self) -> &'static str {
        match self {
            Self::En => "Connect",
            Self::Es => "Conectar",
            Self::Fr => "Connecter",
            Self::De => "Verbinden",
            Self::Pt => "Conectar",
            Self::It => "Connetti",
            Self::Zh => "连接",
            Self::Ja => "接続",
        }
    }

    pub fn direct_ip_probe_failed(self, err: &str) -> String {
        match self {
            Self::En => format!("Probe failed: {err}"),
            Self::Es => format!("Error al sondear: {err}"),
            Self::Fr => format!("Échec de la détection : {err}"),
            Self::De => format!("Verbindungsprüfung fehlgeschlagen: {err}"),
            Self::Pt => format!("Falha na verificação: {err}"),
            Self::It => format!("Verifica non riuscita: {err}"),
            Self::Zh => format!("探测失败：{err}"),
            Self::Ja => format!("接続確認に失敗しました: {err}"),
        }
    }

    pub fn direct_ip_error_macos(self, device_name: &str) -> String {
        match self {
            Self::En => format!(
                "{device_name} is a macOS computer (unsupported as a ThrowBeam display target)."
            ),
            Self::Es => format!(
                "{device_name} es un ordenador macOS (no compatible como pantalla de destino de ThrowBeam)."
            ),
            Self::Fr => format!(
                "{device_name} est un ordinateur macOS (non pris en charge comme écran cible ThrowBeam)."
            ),
            Self::De => format!(
                "{device_name} ist ein macOS-Computer (als ThrowBeam-Zielbildschirm nicht unterstützt)."
            ),
            Self::Pt => format!(
                "{device_name} é um computador macOS (não compatível como destino de tela do ThrowBeam)."
            ),
            Self::It => format!(
                "{device_name} è un computer macOS (non supportato come schermo di destinazione ThrowBeam)."
            ),
            Self::Zh => {
                format!("{device_name} 是一台 macOS 电脑（不支持作为 ThrowBeam 显示目标）。")
            }
            Self::Ja => format!(
                "{device_name} は macOS コンピュータのため、ThrowBeam の出力先には対応していません。"
            ),
        }
    }

    #[allow(dead_code)]
    pub fn direct_ip_error_no_mirror(self, device_name: &str) -> String {
        match self {
            Self::En => format!("{device_name} does not advertise screen mirroring."),
            Self::Es => format!("{device_name} no anuncia duplicación de pantalla."),
            Self::Fr => format!("{device_name} n’annonce pas la recopie d’écran."),
            Self::De => format!("{device_name} meldet keine Bildschirmspiegelung."),
            Self::Pt => format!("{device_name} não anuncia espelhamento de tela."),
            Self::It => format!("{device_name} non supporta la duplicazione dello schermo."),
            Self::Zh => format!("{device_name} 未声明支持屏幕镜像。"),
            Self::Ja => format!("{device_name} は画面ミラーリングに対応していません。"),
        }
    }

    // ========================================================================
    // Quality Presets (Control Sheet Selector & Tooltips)
    // ========================================================================

    /// Section or submenu label for stream quality preset selection.
    pub const fn quality_section_label(self) -> &'static str {
        match self {
            Self::En => "Quality",
            Self::Es => "Calidad",
            Self::Fr => "Qualité",
            Self::De => "Qualität",
            Self::Pt => "Qualidade",
            Self::It => "Qualità",
            Self::Zh => "画质",
            Self::Ja => "画質",
        }
    }

    /// Compact selector label for any [`StreamQualityPreset`].
    pub const fn quality_preset_label(self, preset: StreamQualityPreset) -> &'static str {
        match preset {
            StreamQualityPreset::Auto => self.quality_preset_auto(),
            StreamQualityPreset::FullHd60 => self.quality_preset_1080p60(),
            StreamQualityPreset::FullHd30 => self.quality_preset_1080p30(),
            StreamQualityPreset::Hd60 => self.quality_preset_720p60(),
        }
    }

    /// Compact selector label for the adaptive `Auto` quality preset.
    pub const fn quality_preset_auto(self) -> &'static str {
        match self {
            Self::En => "Auto",
            Self::Es => "Auto",
            Self::Fr => "Auto",
            Self::De => "Auto",
            Self::Pt => "Auto",
            Self::It => "Auto",
            Self::Zh => "自动",
            Self::Ja => "自動",
        }
    }

    /// Compact selector label for the `1080p60` quality preset.
    pub const fn quality_preset_1080p60(self) -> &'static str {
        match self {
            Self::En
            | Self::Es
            | Self::Fr
            | Self::De
            | Self::Pt
            | Self::It
            | Self::Zh
            | Self::Ja => "1080p60",
        }
    }

    /// Compact selector label for the `1080p30` quality preset.
    pub const fn quality_preset_1080p30(self) -> &'static str {
        match self {
            Self::En
            | Self::Es
            | Self::Fr
            | Self::De
            | Self::Pt
            | Self::It
            | Self::Zh
            | Self::Ja => "1080p30",
        }
    }

    /// Compact selector label for the `720p60` quality preset.
    pub const fn quality_preset_720p60(self) -> &'static str {
        match self {
            Self::En
            | Self::Es
            | Self::Fr
            | Self::De
            | Self::Pt
            | Self::It
            | Self::Zh
            | Self::Ja => "720p60",
        }
    }

    /// Subtitle / tooltip description for the adaptive `Auto` quality preset.
    #[allow(dead_code)]
    pub const fn quality_preset_auto_desc(self) -> &'static str {
        match self {
            Self::En => "Adaptive (up to 1080p60)",
            Self::Es => "Adaptativa (hasta 1080p60)",
            Self::Fr => "Adaptative (jusqu’à 1080p60)",
            Self::De => "Adaptiv (bis 1080p60)",
            Self::Pt => "Adaptável (até 1080p60)",
            Self::It => "Adattiva (fino a 1080p60)",
            Self::Zh => "自适应（最高 1080p60）",
            Self::Ja => "自動調整（最大 1080p60）",
        }
    }

    /// Subtitle / tooltip description for the `1080p60` quality preset.
    #[allow(dead_code)]
    pub const fn quality_preset_1080p60_desc(self) -> &'static str {
        match self {
            Self::En => "Smooth 60 fps",
            Self::Es => "Fluido a 60 fps",
            Self::Fr => "Fluide à 60 fps",
            Self::De => "Flüssige 60 fps",
            Self::Pt => "Fluido a 60 fps",
            Self::It => "Fluido a 60 fps",
            Self::Zh => "流畅 60 fps",
            Self::Ja => "滑らかな 60 fps",
        }
    }

    /// Subtitle / tooltip description for the `1080p30` quality preset.
    #[allow(dead_code)]
    pub const fn quality_preset_1080p30_desc(self) -> &'static str {
        match self {
            Self::En => "Lower CPU (30 fps)",
            Self::Es => "Menor uso de CPU (30 fps)",
            Self::Fr => "Charge CPU réduite (30 fps)",
            Self::De => "Geringere CPU-Last (30 fps)",
            Self::Pt => "Menor uso de CPU (30 fps)",
            Self::It => "Minor carico CPU (30 fps)",
            Self::Zh => "更低 CPU 占用（30 fps）",
            Self::Ja => "CPU 負荷軽減（30 fps）",
        }
    }

    /// Subtitle / tooltip description for the `720p60` quality preset.
    #[allow(dead_code)]
    pub const fn quality_preset_720p60_desc(self) -> &'static str {
        match self {
            Self::En => "Compact 720p60",
            Self::Es => "720p60 compacto",
            Self::Fr => "720p60 compact",
            Self::De => "Kompakt 720p60",
            Self::Pt => "720p60 compacto",
            Self::It => "720p60 compatto",
            Self::Zh => "轻量 720p60",
            Self::Ja => "軽量 720p60",
        }
    }

    // ========================================================================
    // Audio-Only Casting Mode & Audio Speakers
    // ========================================================================

    /// Compact mode segment label for Audio-Only mode (sized for a 4-way segmented control).
    pub const fn mode_segment_audio(self) -> &'static str {
        match self {
            Self::En => "Audio",
            Self::Es => "Audio",
            Self::Fr => "Audio",
            Self::De => "Audio",
            Self::Pt => "Áudio",
            Self::It => "Audio",
            Self::Zh => "仅音频",
            Self::Ja => "音声のみ",
        }
    }

    /// Explicit mode label for Audio-Only mode ("Audio Only").
    #[allow(dead_code)]
    pub const fn mode_segment_audio_only(self) -> &'static str {
        match self {
            Self::En => "Audio Only",
            Self::Es => "Solo audio",
            Self::Fr => "Audio seul",
            Self::De => "Nur Audio",
            Self::Pt => "Somente áudio",
            Self::It => "Solo audio",
            Self::Zh => "仅音频",
            Self::Ja => "音声のみ",
        }
    }

    /// Receiver submenu action label for starting an Audio-Only stream.
    pub const fn mode_tray_audio_only(self) -> &'static str {
        match self {
            Self::En => "Stream Audio Only",
            Self::Es => "Transmitir solo audio",
            Self::Fr => "Diffuser l’audio seul",
            Self::De => "Nur Audio übertragen",
            Self::Pt => "Transmitir somente áudio",
            Self::It => "Trasmetti solo audio",
            Self::Zh => "仅传输音频",
            Self::Ja => "音声のみを送信",
        }
    }

    /// Tray toggle / menu item label for Audio-Only mode.
    #[allow(dead_code)]
    pub const fn tray_audio_only_toggle(self) -> &'static str {
        match self {
            Self::En => "Audio-Only Mode",
            Self::Es => "Modo solo audio",
            Self::Fr => "Mode audio seul",
            Self::De => "Nur-Audio-Modus",
            Self::Pt => "Modo somente áudio",
            Self::It => "Modalità solo audio",
            Self::Zh => "仅音频模式",
            Self::Ja => "音声のみモード",
        }
    }

    /// Concise active-session status badge for Audio-Only casting.
    pub const fn mode_active_badge_audio_only(self) -> &'static str {
        match self {
            Self::En => "Audio Only",
            Self::Es => "Solo audio",
            Self::Fr => "Audio seul",
            Self::De => "Nur Audio",
            Self::Pt => "Somente áudio",
            Self::It => "Solo audio",
            Self::Zh => "仅音频",
            Self::Ja => "音声のみ",
        }
    }

    /// Top-level tray action verb for stopping an active Audio-Only stream.
    pub const fn mode_stop_verb_audio_only(self) -> &'static str {
        match self {
            Self::En => "Stop Audio Streaming",
            Self::Es => "Detener transmisión de audio",
            Self::Fr => "Arrêter la diffusion audio",
            Self::De => "Audioübertragung beenden",
            Self::Pt => "Parar transmissão de áudio",
            Self::It => "Interrompi trasmissione audio",
            Self::Zh => "停止音频传输",
            Self::Ja => "音声の送信を停止",
        }
    }

    /// Concise badge for an audio-only receiver ("Speaker").
    #[allow(dead_code)]
    pub const fn receiver_badge_speaker(self) -> &'static str {
        match self {
            Self::En => "Speaker",
            Self::Es => "Altavoz",
            Self::Fr => "Enceinte",
            Self::De => "Lautsprecher",
            Self::Pt => "Alto-falante",
            Self::It => "Altoparlante",
            Self::Zh => "扬声器",
            Self::Ja => "スピーカー",
        }
    }

    /// Descriptive receiver subtitle for an audio-only speaker ("Audio Speaker").
    #[allow(dead_code)]
    pub const fn receiver_subtitle_audio_speaker(self) -> &'static str {
        match self {
            Self::En => "Audio Speaker",
            Self::Es => "Altavoz de audio",
            Self::Fr => "Enceinte audio",
            Self::De => "Audiolautsprecher",
            Self::Pt => "Alto-falante de áudio",
            Self::It => "Altoparlante audio",
            Self::Zh => "音频扬声器",
            Self::Ja => "オーディオスピーカー",
        }
    }

    /// Receiver pill capability subtitle for audio-only targets ("Audio only").
    pub const fn pill_audio_only(self) -> &'static str {
        match self {
            Self::En => "Audio only",
            Self::Es => "Solo audio",
            Self::Fr => "Audio uniquement",
            Self::De => "Nur Audio",
            Self::Pt => "Somente áudio",
            Self::It => "Solo audio",
            Self::Zh => "仅音频",
            Self::Ja => "音声のみ",
        }
    }

    /// Receiver pill subtitle for a direct-IP audio-only speaker.
    pub const fn pill_audio_only_direct_ip(self) -> &'static str {
        match self {
            Self::En => "Audio only · Direct IP",
            Self::Es => "Solo audio · IP directa",
            Self::Fr => "Audio uniquement · IP directe",
            Self::De => "Nur Audio · Direkte IP",
            Self::Pt => "Somente áudio · IP direto",
            Self::It => "Solo audio · IP diretto",
            Self::Zh => "仅音频 · 直连 IP",
            Self::Ja => "音声のみ · ダイレクト IP",
        }
    }

    /// Live status line while streaming audio without screen sharing.
    #[allow(dead_code)]
    pub const fn status_streaming_audio(self) -> &'static str {
        match self {
            Self::En => "Streaming audio",
            Self::Es => "Transmitiendo audio",
            Self::Fr => "Diffusion audio en cours",
            Self::De => "Audio wird übertragen",
            Self::Pt => "Transmitindo áudio",
            Self::It => "Trasmissione audio in corso",
            Self::Zh => "正在传输音频",
            Self::Ja => "オーディオをストリーミング中",
        }
    }

    /// Detailed live status subtitle clarifying that no screen is being shared.
    #[allow(dead_code)]
    pub const fn status_audio_only_no_screen(self) -> &'static str {
        match self {
            Self::En => "Audio-only mode (no screen shared)",
            Self::Es => "Modo solo audio (sin compartir pantalla)",
            Self::Fr => "Mode audio seul (aucun écran partagé)",
            Self::De => "Nur-Audio-Modus (kein Bildschirm geteilt)",
            Self::Pt => "Modo somente áudio (nenhuma tela compartilhada)",
            Self::It => "Modalità solo audio (nessuno schermo condiviso)",
            Self::Zh => "仅音频模式（不共享屏幕）",
            Self::Ja => "音声のみモード（画面は共有されません）",
        }
    }

    /// Floating Audio Card secondary line while streaming audio without video encode latency.
    pub fn floating_audio_only_active(self, timing_short: &str) -> String {
        match self {
            Self::En => format!("{timing_short}  ·  Streaming audio"),
            Self::Es => format!("{timing_short}  ·  Transmitiendo audio"),
            Self::Fr => format!("{timing_short}  ·  Diffusion audio"),
            Self::De => format!("{timing_short}  ·  Audioübertragung"),
            Self::Pt => format!("{timing_short}  ·  Transmitindo áudio"),
            Self::It => format!("{timing_short}  ·  Trasmissione audio"),
            Self::Zh => format!("{timing_short}  ·  仅传输音频"),
            Self::Ja => format!("{timing_short}  ·  音声ストリーミング中"),
        }
    }

    /// Stream Diagnostics value for the pipeline row while in Audio-Only mode.
    pub const fn diag_pipeline_audio_only(self) -> &'static str {
        match self {
            Self::En => "PipeWire → Lossless Audio",
            Self::Es => "PipeWire → Audio sin pérdida",
            Self::Fr => "PipeWire → Audio sans perte",
            Self::De => "PipeWire → Verlustfreies Audio",
            Self::Pt => "PipeWire → Áudio sem perdas",
            Self::It => "PipeWire → Audio senza perdita",
            Self::Zh => "PipeWire → 无损音频",
            Self::Ja => "PipeWire → ロスレスオーディオ",
        }
    }

    /// Stream Diagnostics value for the video row while in Audio-Only mode.
    pub const fn diag_video_disabled_audio_only(self) -> &'static str {
        match self {
            Self::En => "Off (Audio-only mode)",
            Self::Es => "Desactivado (modo solo audio)",
            Self::Fr => "Désactivée (mode audio seul)",
            Self::De => "Aus (Nur-Audio-Modus)",
            Self::Pt => "Desativado (modo somente áudio)",
            Self::It => "Disattivato (modalità solo audio)",
            Self::Zh => "已关闭（仅音频模式）",
            Self::Ja => "オフ（音声のみモード）",
        }
    }

    /// Direct-IP probe error when a receiver advertises neither screen mirroring nor audio streaming.
    pub fn direct_ip_error_unsupported(self, device_name: &str) -> String {
        match self {
            Self::En => {
                format!("{device_name} does not advertise screen mirroring or audio streaming.")
            }
            Self::Es => {
                format!("{device_name} no anuncia duplicación de pantalla ni transmisión de audio.")
            }
            Self::Fr => {
                format!("{device_name} n’annonce ni la recopie d’écran ni la diffusion audio.")
            }
            Self::De => {
                format!("{device_name} meldet weder Bildschirmspiegelung noch Audioübertragung.")
            }
            Self::Pt => {
                format!("{device_name} não anuncia espelhamento de tela nem transmissão de áudio.")
            }
            Self::It => {
                format!("{device_name} non supporta né la duplicazione dello schermo né l’audio.")
            }
            Self::Zh => format!("{device_name} 未声明支持屏幕镜像或音频传输。"),
            Self::Ja => format!(
                "{device_name} は画面ミラーリングにも音声ストリーミングにも対応していません。"
            ),
        }
    }

    // ========================================================================
    // Adaptive Bitrate & Timing Protocol Diagnostics
    // ========================================================================

    /// Compact Stream Diagnostics row label for live bitrate ("Bitrate").
    pub const fn diag_bitrate(self) -> &'static str {
        match self {
            Self::En => "Bitrate",
            Self::Es => "Tasa de bits",
            Self::Fr => "Débit",
            Self::De => "Bitrate",
            Self::Pt => "Taxa de bits",
            Self::It => "Bitrate",
            Self::Zh => "码率",
            Self::Ja => "ビットレート",
        }
    }

    /// Stream Diagnostics row label for adaptive bitrate telemetry ("Adaptive Bitrate").
    #[allow(dead_code)]
    pub const fn diag_adaptive_bitrate(self) -> &'static str {
        match self {
            Self::En => "Adaptive Bitrate",
            Self::Es => "Tasa adaptativa",
            Self::Fr => "Débit adaptatif",
            Self::De => "Adaptive Bitrate",
            Self::Pt => "Taxa adaptável",
            Self::It => "Bitrate adattivo",
            Self::Zh => "自适应码率",
            Self::Ja => "適応ビットレート",
        }
    }

    /// Standby value for the bitrate row when no video stream is active.
    pub const fn diag_bitrate_standby(self) -> &'static str {
        match self {
            Self::En => "Standby",
            Self::Es => "En espera",
            Self::Fr => "En veille",
            Self::De => "Bereitschaft",
            Self::Pt => "Em espera",
            Self::It => "In attesa",
            Self::Zh => "待机",
            Self::Ja => "待機中",
        }
    }

    /// Formats live bitrate in Mbps alongside a localized adaptation/congestion state.
    #[allow(dead_code)]
    pub fn diag_bitrate_val(self, mbps: f64, state: &str) -> String {
        match self {
            Self::En => format!("{mbps:.1} Mbps ({state})"),
            Self::Es => format!("{mbps:.1} Mbps ({state})"),
            Self::Fr => format!("{mbps:.1} Mbit/s ({state})"),
            Self::De => format!("{mbps:.1} Mbit/s ({state})"),
            Self::Pt => format!("{mbps:.1} Mbps ({state})"),
            Self::It => format!("{mbps:.1} Mbps ({state})"),
            Self::Zh => format!("{mbps:.1} Mbps（{state}）"),
            Self::Ja => format!("{mbps:.1} Mbps（{state}）"),
        }
    }

    /// Localized ABR congestion/recovery pill label for Stream Diagnostics.
    pub const fn abr_congestion_label(
        self,
        level: CongestionLevel,
        recovering: bool,
    ) -> &'static str {
        match level {
            CongestionLevel::None if recovering => self.abr_state_recovering(),
            CongestionLevel::None => self.abr_state_steady(),
            CongestionLevel::Mild | CongestionLevel::Moderate => self.abr_state_adapting(),
            CongestionLevel::Severe => self.abr_state_congested(),
        }
    }

    /// Adaptive bitrate state: stable target rate with healthy transport.
    pub const fn abr_state_steady(self) -> &'static str {
        match self {
            Self::En => "Steady",
            Self::Es => "Estable",
            Self::Fr => "Stable",
            Self::De => "Stabil",
            Self::Pt => "Estável",
            Self::It => "Stabile",
            Self::Zh => "稳定",
            Self::Ja => "安定",
        }
    }

    /// Adaptive bitrate state: actively adjusting bitrate to match link conditions.
    pub const fn abr_state_adapting(self) -> &'static str {
        match self {
            Self::En => "Adapting",
            Self::Es => "Ajustando",
            Self::Fr => "Adaptation",
            Self::De => "Anpassung",
            Self::Pt => "Adaptando",
            Self::It => "Adattamento",
            Self::Zh => "调整中",
            Self::Ja => "調整中",
        }
    }

    /// Adaptive bitrate state: stepping down bitrate due to network congestion.
    pub const fn abr_state_congested(self) -> &'static str {
        match self {
            Self::En => "Congested",
            Self::Es => "Congestionado",
            Self::Fr => "Congestionné",
            Self::De => "Überlastet",
            Self::Pt => "Congestionado",
            Self::It => "Congestionato",
            Self::Zh => "拥塞",
            Self::Ja => "混雑中",
        }
    }

    /// Adaptive bitrate state: probing upward after congestion subsides.
    pub const fn abr_state_recovering(self) -> &'static str {
        match self {
            Self::En => "Recovering",
            Self::Es => "Recuperando",
            Self::Fr => "Récupération",
            Self::De => "Erholt sich",
            Self::Pt => "Recuperando",
            Self::It => "In ripresa",
            Self::Zh => "恢复中",
            Self::Ja => "回復中",
        }
    }

    /// Compact clock-sync timing protocol value for PTP ("PTP").
    pub const fn timing_protocol_ptp(self) -> &'static str {
        match self {
            Self::En
            | Self::Es
            | Self::Fr
            | Self::De
            | Self::Pt
            | Self::It
            | Self::Zh
            | Self::Ja => "PTP",
        }
    }

    /// Compact clock-sync timing protocol value for direct NTP ("NTP").
    pub const fn timing_protocol_ntp(self) -> &'static str {
        match self {
            Self::En
            | Self::Es
            | Self::Fr
            | Self::De
            | Self::Pt
            | Self::It
            | Self::Zh
            | Self::Ja => "NTP",
        }
    }

    /// Compact clock-sync timing protocol value when automatic NTP fallback is active.
    pub const fn timing_protocol_ntp_fallback(self) -> &'static str {
        match self {
            Self::En => "NTP fallback",
            Self::Es => "NTP (respaldo)",
            Self::Fr => "NTP (secours)",
            Self::De => "NTP-Fallback",
            Self::Pt => "NTP (alternativo)",
            Self::It => "NTP (fallback)",
            Self::Zh => "NTP 回退",
            Self::Ja => "NTP フォールバック",
        }
    }

    /// Short Floating Audio Card timing badge when automatic NTP fallback is active.
    pub const fn timing_short_ntp_fallback(self) -> &'static str {
        match self {
            Self::En => "NTP Fallback",
            Self::Es => "NTP (respaldo)",
            Self::Fr => "NTP (secours)",
            Self::De => "NTP-Fallback",
            Self::Pt => "NTP (alternativo)",
            Self::It => "NTP (fallback)",
            Self::Zh => "NTP 回退",
            Self::Ja => "NTP フォールバック",
        }
    }

    // ========================================================================
    // Login Autostart Controls
    // ========================================================================

    /// Primary setting / menu label for starting ThrowBeam automatically on login.
    pub const fn start_at_login(self) -> &'static str {
        match self {
            Self::En => "Start at Login",
            Self::Es => "Iniciar al arrancar",
            Self::Fr => "Lancer à la connexion",
            Self::De => "Bei Anmeldung starten",
            Self::Pt => "Iniciar com o sistema",
            Self::It => "Avvia all’accesso",
            Self::Zh => "登录时启动",
            Self::Ja => "ログイン時に起動",
        }
    }

    /// Concise subtitle explaining login autostart in the 408 px Control Sheet.
    pub const fn start_at_login_hint(self) -> &'static str {
        match self {
            Self::En => "Keep ThrowBeam ready in the top bar",
            Self::Es => "Mantén ThrowBeam en la barra superior",
            Self::Fr => "Garder ThrowBeam prêt dans la barre",
            Self::De => "ThrowBeam in der oberen Leiste halten",
            Self::Pt => "Manter o ThrowBeam na barra superior",
            Self::It => "Tieni ThrowBeam nella barra superiore",
            Self::Zh => "在顶部栏保持 ThrowBeam 就绪",
            Self::Ja => "トップバーに ThrowBeam を常駐",
        }
    }

    /// Compact enabled-state toggle label for login autostart.
    pub const fn autostart_on(self) -> &'static str {
        match self {
            Self::En => "On",
            Self::Es => "Activo",
            Self::Fr => "Activé",
            Self::De => "Ein",
            Self::Pt => "Ativo",
            Self::It => "Attivo",
            Self::Zh => "开启",
            Self::Ja => "オン",
        }
    }

    /// Compact disabled-state toggle label for login autostart.
    pub const fn autostart_off(self) -> &'static str {
        match self {
            Self::En => "Off",
            Self::Es => "Inactivo",
            Self::Fr => "Désactivé",
            Self::De => "Aus",
            Self::Pt => "Inativo",
            Self::It => "Inattivo",
            Self::Zh => "关闭",
            Self::Ja => "オフ",
        }
    }

    // ========================================================================
    // v0.3.0 Security Posture, Preferences Drawer, Forget Receiver,
    // Lock-Screen Guard, MPRIS Now Playing & Non-LAN Direct-IP Guard
    // ========================================================================

    pub const fn diag_security(self) -> &'static str {
        match self {
            Self::En => "Security",
            Self::Es => "Seguridad",
            Self::Fr => "Sécurité",
            Self::De => "Sicherheit",
            Self::Pt => "Segurança",
            Self::It => "Sicurezza",
            Self::Zh => "安全性",
            Self::Ja => "セキュリティ",
        }
    }

    pub const fn auth_badge_verified(self) -> &'static str {
        match self {
            Self::En => "Verified",
            Self::Es => "Verificado",
            Self::Fr => "Vérifié",
            Self::De => "Verifiziert",
            Self::Pt => "Verificado",
            Self::It => "Verificato",
            Self::Zh => "已验证",
            Self::Ja => "検証済み",
        }
    }

    pub const fn auth_badge_unverified(self) -> &'static str {
        match self {
            Self::En => "Unverified",
            Self::Es => "Sin verificar",
            Self::Fr => "Non vérifié",
            Self::De => "Ungeprüft",
            Self::Pt => "Não verificado",
            Self::It => "Non verificato",
            Self::Zh => "未验证",
            Self::Ja => "未検証",
        }
    }

    pub const fn diag_auth_verified_detail(self) -> &'static str {
        match self {
            Self::En => "Paired Ed25519",
            Self::Es => "Vinculado Ed25519",
            Self::Fr => "Jumelé Ed25519",
            Self::De => "Gekoppelt Ed25519",
            Self::Pt => "Pareado Ed25519",
            Self::It => "Abbinato Ed25519",
            Self::Zh => "已配对 Ed25519",
            Self::Ja => "ペア済み Ed25519",
        }
    }

    pub const fn diag_auth_transient_detail(self) -> &'static str {
        match self {
            Self::En => "Transient PIN 3939",
            Self::Es => "PIN temporal 3939",
            Self::Fr => "PIN temporaire 3939",
            Self::De => "Temporäre PIN 3939",
            Self::Pt => "PIN temporário 3939",
            Self::It => "PIN temporaneo 3939",
            Self::Zh => "临时 PIN 3939",
            Self::Ja => "一時 PIN 3939",
        }
    }

    pub const fn identity_mismatch_title(self) -> &'static str {
        match self {
            Self::En => "Receiver Identity Changed",
            Self::Es => "Identidad del receptor cambiada",
            Self::Fr => "Identité du récepteur modifiée",
            Self::De => "Empfängeridentität geändert",
            Self::Pt => "Identidade do receptor alterada",
            Self::It => "Identità ricevitore cambiata",
            Self::Zh => "接收端身份已变更",
            Self::Ja => "受信機の識別情報が変更されました",
        }
    }

    pub fn identity_mismatch_warning(self, device_name: &str) -> String {
        match self {
            Self::En => format!(
                "Stored identity for {device_name} could not be verified. Forget this receiver and re-pair only if you reset it."
            ),
            Self::Es => format!(
                "No se pudo verificar la identidad guardada de {device_name}. Olvida este receptor y vuelve a vincularlo solo si lo restableciste."
            ),
            Self::Fr => format!(
                "Impossible de vérifier l’identité enregistrée de {device_name}. Oubliez ce récepteur et jumelez-le à nouveau uniquement si vous l’avez réinitialisé."
            ),
            Self::De => format!(
                "Gespeicherte Identität von {device_name} konnte nicht geprüft werden. Nur vergessen und neu koppeln, wenn das Gerät zurückgesetzt wurde."
            ),
            Self::Pt => format!(
                "Não foi possível verificar a identidade salva de {device_name}. Esqueça este receptor e pareie novamente apenas se você o redefiniu."
            ),
            Self::It => format!(
                "Impossibile verificare l’identità salvata di {device_name}. Dimentica il ricevitore e abbinalo di nuovo solo se lo hai ripristinato."
            ),
            Self::Zh => format!(
                "无法验证 {device_name} 的已保存身份。仅当您已重置该设备时，才忘记并重新配对。"
            ),
            Self::Ja => format!(
                "{device_name} の保存済み識別情報を検証できませんでした。機器をリセットした場合のみ登録を削除して再ペアリングしてください。"
            ),
        }
    }

    pub const fn forget_receiver(self) -> &'static str {
        match self {
            Self::En => "Forget Receiver",
            Self::Es => "Olvidar receptor",
            Self::Fr => "Oublier le récepteur",
            Self::De => "Empfänger vergessen",
            Self::Pt => "Esquecer receptor",
            Self::It => "Dimentica ricevitore",
            Self::Zh => "忘记接收端",
            Self::Ja => "受信機を削除",
        }
    }

    pub const fn forget_receiver_short(self) -> &'static str {
        match self {
            Self::En => "Forget",
            Self::Es => "Olvidar",
            Self::Fr => "Oublier",
            Self::De => "Vergessen",
            Self::Pt => "Esquecer",
            Self::It => "Dimentica",
            Self::Zh => "忘记",
            Self::Ja => "削除",
        }
    }

    pub const fn paired_receivers_section(self) -> &'static str {
        match self {
            Self::En => "Paired Receivers",
            Self::Es => "Receptores vinculados",
            Self::Fr => "Récepteurs jumelés",
            Self::De => "Gekoppelte Empfänger",
            Self::Pt => "Receptores pareados",
            Self::It => "Ricevitori abbinati",
            Self::Zh => "已配对接收端",
            Self::Ja => "ペア済み受信機",
        }
    }

    pub fn status_receiver_forgotten(self, device_name: &str) -> String {
        match self {
            Self::En => format!("Forgot saved pairing for {device_name}"),
            Self::Es => format!("Se olvidó la vinculación de {device_name}"),
            Self::Fr => format!("Jumelage oublié pour {device_name}"),
            Self::De => format!("Kopplung für {device_name} entfernt"),
            Self::Pt => format!("Pareamento removido de {device_name}"),
            Self::It => format!("Abbinamento rimosso per {device_name}"),
            Self::Zh => format!("已清除 {device_name} 的配对信息"),
            Self::Ja => format!("{device_name} のペアリングを削除しました"),
        }
    }

    pub fn status_receiver_forget_failed(self, device_name: &str) -> String {
        match self {
            Self::En => format!("Could not forget {device_name} — check credential storage"),
            Self::Es => format!("No se pudo olvidar {device_name}; revisa el almacén"),
            Self::Fr => format!("Impossible d’oublier {device_name} — vérifiez le coffre"),
            Self::De => format!("Kopplung für {device_name} konnte nicht entfernt werden"),
            Self::Pt => format!("Não foi possível esquecer {device_name}"),
            Self::It => format!("Impossibile dimenticare {device_name}"),
            Self::Zh => format!("无法清除 {device_name} 的配对信息 — 请检查凭据存储"),
            Self::Ja => format!("{device_name} のペアリング削除に失敗しました"),
        }
    }

    pub const fn pref_require_verified_pairing(self) -> &'static str {
        match self {
            Self::En => "Require Verified Pairing",
            Self::Es => "Exigir vinculación verificada",
            Self::Fr => "Exiger un jumelage vérifié",
            Self::De => "Verifizierte Kopplung erzwingen",
            Self::Pt => "Exigir pareamento verificado",
            Self::It => "Richiedi abbinamento verificato",
            Self::Zh => "要求已验证配对",
            Self::Ja => "検証済みペアリングを必須にする",
        }
    }

    pub const fn pref_require_verified_pairing_hint(self) -> &'static str {
        match self {
            Self::En => "Block unverified PIN 3939 sessions",
            Self::Es => "Bloquea sesiones PIN 3939 sin verificar",
            Self::Fr => "Bloque les sessions PIN 3939 non vérifiées",
            Self::De => "Blockiert ungeprüfte PIN-3939-Sitzungen",
            Self::Pt => "Bloqueia sessões PIN 3939 sem verificação",
            Self::It => "Blocca sessioni PIN 3939 non verificate",
            Self::Zh => "阻止未验证的临时 PIN 3939 会话",
            Self::Ja => "未検証の一時 PIN 3939 セッションを禁止",
        }
    }

    pub const fn pref_stop_mirror_on_lock(self) -> &'static str {
        match self {
            Self::En => "Stop Mirror on Lock",
            Self::Es => "Detener al bloquear pantalla",
            Self::Fr => "Arrêter au verrouillage",
            Self::De => "Bei Sperrbildschirm stoppen",
            Self::Pt => "Parar ao bloquear a tela",
            Self::It => "Interrompi al blocco schermo",
            Self::Zh => "锁屏时停止镜像",
            Self::Ja => "画面ロック時にミラーリング停止",
        }
    }

    pub const fn pref_stop_mirror_on_lock_hint(self) -> &'static str {
        match self {
            Self::En => "End video casting when screen locks",
            Self::Es => "Finaliza el video al bloquear la sesión",
            Self::Fr => "Coupe la vidéo au verrouillage d’écran",
            Self::De => "Beendet Videostream bei Bildschirmsperre",
            Self::Pt => "Encerra o vídeo quando a tela bloquear",
            Self::It => "Ferma il video quando lo schermo si blocca",
            Self::Zh => "屏幕锁定时自动停止视频投屏",
            Self::Ja => "画面ロック時に映像キャストを終了",
        }
    }

    pub const fn pref_keep_awake(self) -> &'static str {
        match self {
            Self::En => "Keep Awake While Casting",
            Self::Es => "Mantener activo al transmitir",
            Self::Fr => "Empêcher la veille en diffusion",
            Self::De => "Beim Übertragen wach bleiben",
            Self::Pt => "Manter ativo ao transmitir",
            Self::It => "Mantieni attivo durante il cast",
            Self::Zh => "投屏时防止休眠",
            Self::Ja => "キャスト中はスリープを抑止",
        }
    }

    pub const fn pref_keep_awake_hint(self) -> &'static str {
        match self {
            Self::En => "Prevent idle sleep during video casting",
            Self::Es => "Evita la suspensión durante el video",
            Self::Fr => "Évite la mise en veille pendant la vidéo",
            Self::De => "Verhindert Ruhezustand beim Videostream",
            Self::Pt => "Evita suspensão durante o envio de vídeo",
            Self::It => "Impedisce la sospensione durante il video",
            Self::Zh => "视频投屏期间阻止系统空闲休眠",
            Self::Ja => "映像キャスト中のスリープを防止",
        }
    }

    pub const fn pref_share_now_playing(self) -> &'static str {
        match self {
            Self::En => "Share Now Playing",
            Self::Es => "Compartir reproducción actual",
            Self::Fr => "Partager la lecture en cours",
            Self::De => "Aktuellen Titel teilen",
            Self::Pt => "Compartilhar reprodução atual",
            Self::It => "Condividi in riproduzione",
            Self::Zh => "共享正在播放",
            Self::Ja => "再生中の曲情報を共有",
        }
    }

    pub const fn pref_share_now_playing_hint(self) -> &'static str {
        match self {
            Self::En => "Send track info & cover art in Audio mode",
            Self::Es => "Envía título y carátula en modo Audio",
            Self::Fr => "Envoie titre et pochette en mode Audio",
            Self::De => "Sendet Titel & Cover im Audiomodus",
            Self::Pt => "Envia faixa e capa no modo Áudio",
            Self::It => "Invia brano e copertina in modalità Audio",
            Self::Zh => "音频模式下发送曲目信息与封面",
            Self::Ja => "オーディオモードで曲名とアートワークを送信",
        }
    }

    pub const fn status_stopped_screen_lock(self) -> &'static str {
        match self {
            Self::En => "Video stopped because screen was locked",
            Self::Es => "Video detenido al bloquear la pantalla",
            Self::Fr => "Vidéo arrêtée suite au verrouillage",
            Self::De => "Video bei Bildschirmsperre gestoppt",
            Self::Pt => "Vídeo parado ao bloquear a tela",
            Self::It => "Video interrotto al blocco schermo",
            Self::Zh => "屏幕已锁定，视频投屏已停止",
            Self::Ja => "画面ロックのため映像キャストを停止しました",
        }
    }

    pub const fn direct_ip_allow_non_lan(self) -> &'static str {
        match self {
            Self::En => "Allow non-LAN IP",
            Self::Es => "Permitir IP fuera de la LAN",
            Self::Fr => "Autoriser une IP hors LAN",
            Self::De => "Nicht-LAN-IP erlauben",
            Self::Pt => "Permitir IP fora da LAN",
            Self::It => "Consenti IP fuori LAN",
            Self::Zh => "允许非局域网 IP",
            Self::Ja => "LAN 外の IP を許可",
        }
    }

    pub const fn direct_ip_non_lan_warning(self) -> &'static str {
        match self {
            Self::En => {
                "This address is outside your local network. Confirm to probe a non-LAN IP."
            }
            Self::Es => {
                "Esta dirección está fuera de tu red local. Confirma para conectar a una IP externa."
            }
            Self::Fr => {
                "Cette adresse est hors de votre réseau local. Confirmez pour joindre une IP externe."
            }
            Self::De => {
                "Diese Adresse liegt außerhalb des lokalen Netzes. Bestätigen für externe IP."
            }
            Self::Pt => {
                "Este endereço está fora da rede local. Confirme para consultar um IP externo."
            }
            Self::It => {
                "Questo indirizzo è fuori dalla rete locale. Conferma per contattare un IP esterno."
            }
            Self::Zh => "此地址位于本地局域网之外。请确认以允许连接非局域网 IP。",
            Self::Ja => {
                "このアドレスはローカルネットワーク外です。LAN 外の IP への接続を許可するには確認してください。"
            }
        }
    }

    pub const fn direct_ip_error_cloud_metadata(self) -> &'static str {
        match self {
            Self::En => "Blocked: cloud metadata addresses (169.254.169.254) are not allowed.",
            Self::Es => {
                "Bloqueado: no se permiten direcciones de metadatos en la nube (169.254.169.254)."
            }
            Self::Fr => {
                "Bloqué : les adresses de métadonnées cloud (169.254.169.254) sont interdites."
            }
            Self::De => {
                "Blockiert: Cloud-Metadatenadressen (169.254.169.254) sind unzulässig."
            }
            Self::Pt => {
                "Bloqueado: endereços de metadados na nuvem (169.254.169.254) não são permitidos."
            }
            Self::It => {
                "Bloccato: gli indirizzi di metadati cloud (169.254.169.254) non sono consentiti."
            }
            Self::Zh => "已拦截：不允许访问云元数据地址 (169.254.169.254)。",
            Self::Ja => {
                "ブロックされました：クラウドメタデータアドレス (169.254.169.254) は許可されていません。"
            }
        }
    }

    pub const fn direct_ip_error_invalid_scope(self) -> &'static str {
        match self {
            Self::En => "Blocked: unspecified, multicast, or broadcast addresses are not allowed.",
            Self::Es => {
                "Bloqueado: no se permiten direcciones sin especificar, multicast o broadcast."
            }
            Self::Fr => {
                "Bloqué : adresses non spécifiées, multicast ou broadcast interdites."
            }
            Self::De => {
                "Blockiert: nicht angegebene, Multicast- oder Broadcast-Adressen sind unzulässig."
            }
            Self::Pt => {
                "Bloqueado: endereços não especificados, multicast ou broadcast não são permitidos."
            }
            Self::It => {
                "Bloccato: indirizzi non specificati, multicast o broadcast non consentiti."
            }
            Self::Zh => "已拦截：不允许未指定地址、组播地址或广播地址。",
            Self::Ja => {
                "ブロックされました：未指定・マルチキャスト・ブロードキャストアドレスは許可されていません。"
            }
        }
    }

    pub const fn direct_ip_error_non_lan_confirm_required(self) -> &'static str {
        match self {
            Self::En => "Enable \"Allow non-LAN IP\" to connect outside your local network.",
            Self::Es => "Activa «Permitir IP fuera de la LAN» para conectar fuera de tu red local.",
            Self::Fr => {
                "Activez « Autoriser une IP hors LAN » pour vous connecter hors réseau local."
            }
            Self::De => {
                "Aktiviere „Nicht-LAN-IP erlauben“, um außerhalb des lokalen Netzes zu verbinden."
            }
            Self::Pt => "Ative «Permitir IP fora da LAN» para conectar fora da sua rede local.",
            Self::It => "Attiva «Consenti IP fuori LAN» per connetterti fuori dalla rete locale.",
            Self::Zh => "请先启用“允许非局域网 IP”，再连接局域网外地址。",
            Self::Ja => {
                "ローカルネットワーク外へ接続するには「LAN 外の IP を許可」を有効にしてください。"
            }
        }
    }

    pub const fn now_playing_label(self) -> &'static str {
        match self {
            Self::En => "Now Playing",
            Self::Es => "En reproducción",
            Self::Fr => "Lecture en cours",
            Self::De => "Aktueller Titel",
            Self::Pt => "Tocando agora",
            Self::It => "In riproduzione",
            Self::Zh => "正在播放",
            Self::Ja => "再生中",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_locale_codes_native_names_and_all_order() {
        let all = Locale::all();
        assert_eq!(all.len(), 8);
        assert_eq!(Locale::default(), Locale::En);

        let codes: Vec<&str> = all.iter().map(|l| l.code()).collect();
        assert_eq!(codes, vec!["en", "es", "fr", "de", "pt", "it", "zh", "ja"]);

        let names: Vec<&str> = all.iter().map(|l| l.native_name()).collect();
        assert_eq!(
            names,
            vec![
                "English",
                "Español",
                "Français",
                "Deutsch",
                "Português",
                "Italiano",
                "简体中文",
                "日本語",
            ]
        );

        for &loc in all {
            assert_eq!(Locale::from_tag(loc.code()), Some(loc));
            assert_eq!(
                Locale::from_tag(&loc.code().to_ascii_uppercase()),
                Some(loc)
            );
        }
    }

    #[test]
    fn test_from_tag_parses_regional_variants_and_rejects_invalid() {
        let valid = [
            ("en", Locale::En),
            ("en_US.UTF-8", Locale::En),
            ("EN-gb", Locale::En),
            ("es", Locale::Es),
            ("es_MX.UTF-8", Locale::Es),
            ("es-419", Locale::Es),
            ("es_ES.UTF-8@euro", Locale::Es),
            ("fr", Locale::Fr),
            ("fr_CA.UTF-8", Locale::Fr),
            ("FR-FR", Locale::Fr),
            ("de", Locale::De),
            ("de_DE.UTF-8", Locale::De),
            ("de-AT", Locale::De),
            ("pt", Locale::Pt),
            ("pt_BR", Locale::Pt),
            ("pt_PT.UTF-8", Locale::Pt),
            ("it", Locale::It),
            ("it_IT.UTF-8", Locale::It),
            ("it-CH", Locale::It),
            ("zh", Locale::Zh),
            ("zh_CN.UTF-8", Locale::Zh),
            ("zh-Hans", Locale::Zh),
            ("zh-Hans-CN", Locale::Zh),
            ("ja", Locale::Ja),
            ("ja_JP.UTF-8", Locale::Ja),
            ("  ja-JP  ", Locale::Ja),
        ];
        for (tag, expected) in valid {
            assert_eq!(
                Locale::from_tag(tag),
                Some(expected),
                "expected tag '{tag}' to parse as {expected:?}"
            );
        }

        let invalid = [
            "",
            "   ",
            "C",
            "C.UTF-8",
            "POSIX",
            "posix",
            "ko",
            "ko_KR.UTF-8",
            "ru_RU.UTF-8",
            "unknown",
            "english",
            "es_",
            "es-",
            "es--MX",
            ".UTF-8",
            "@euro",
            "en US",
        ];
        for tag in invalid {
            assert_eq!(
                Locale::from_tag(tag),
                None,
                "expected tag '{tag}' to be rejected"
            );
        }
    }

    #[test]
    fn test_detect_from_vars_env_precedence_and_language_list() {
        // 1. THROWBEAM_LANG wins over everything else
        assert_eq!(
            Locale::detect_from_vars(
                Some("es"),
                Some("de_DE.UTF-8"),
                Some("fr_FR.UTF-8"),
                Some("ja_JP.UTF-8"),
                Some("it:pt:en"),
            ),
            Locale::Es
        );

        // 2. LC_ALL wins over LC_MESSAGES, LANG, LANGUAGE
        assert_eq!(
            Locale::detect_from_vars(
                None,
                Some("de_DE.UTF-8"),
                Some("fr_FR.UTF-8"),
                Some("ja_JP.UTF-8"),
                Some("it:pt:en"),
            ),
            Locale::De
        );

        // 3. LC_MESSAGES wins over LANG, LANGUAGE
        assert_eq!(
            Locale::detect_from_vars(
                Some(""),
                Some("C"),
                Some("fr_FR.UTF-8"),
                Some("ja_JP.UTF-8"),
                Some("it:pt:en"),
            ),
            Locale::Fr
        );

        // 4. LANG wins over LANGUAGE
        assert_eq!(
            Locale::detect_from_vars(
                None,
                None,
                Some("POSIX"),
                Some("pt_BR.UTF-8"),
                Some("fr:de:en"),
            ),
            Locale::Pt
        );

        // 5. LANGUAGE colon-separated fallback list (skipping unsupported entries)
        assert_eq!(
            Locale::detect_from_vars(None, None, None, None, Some("fr:de:en")),
            Locale::Fr
        );
        assert_eq!(
            Locale::detect_from_vars(
                None,
                None,
                None,
                Some("ko_KR.UTF-8"),
                Some("ko:zh_CN:ja:en")
            ),
            Locale::Zh
        );
        assert_eq!(
            Locale::detect_from_vars(None, None, None, Some("C.UTF-8"), Some(":POSIX:ja_JP:en")),
            Locale::Ja
        );

        // 6. All unset or unsupported -> Locale::En fallback
        assert_eq!(
            Locale::detect_from_vars(None, None, None, None, None),
            Locale::En
        );
        assert_eq!(
            Locale::detect_from_vars(
                Some("C"),
                Some("POSIX"),
                Some("ko_KR.UTF-8"),
                Some(""),
                Some("ru:pl:sv"),
            ),
            Locale::En
        );
    }

    #[test]
    fn test_all_translations_non_empty_and_zero_airplay_branding() {
        for &loc in Locale::all() {
            let mut strings: Vec<(&'static str, String)> = vec![
                ("code", loc.code().to_string()),
                ("native_name", loc.native_name().to_string()),
                ("tray_status_ready", loc.tray_status_ready().to_string()),
                (
                    "tray_status_choose_display",
                    loc.tray_status_choose_display().to_string(),
                ),
                (
                    "tray_status_connecting",
                    loc.tray_status_connecting("Living Room"),
                ),
                (
                    "tray_status_code_required",
                    loc.tray_status_code_required("Living Room"),
                ),
                (
                    "status_disconnecting",
                    loc.status_disconnecting().to_string(),
                ),
                ("tray_status_error", loc.tray_status_error("timeout")),
                (
                    "searching_for_receivers",
                    loc.searching_for_receivers().to_string(),
                ),
                ("no_receivers_found", loc.no_receivers_found().to_string()),
                (
                    "tray_discovery_unavailable",
                    loc.tray_discovery_unavailable().to_string(),
                ),
                (
                    "tray_change_shared_window",
                    loc.tray_change_shared_window().to_string(),
                ),
                ("tray_disconnect", loc.tray_disconnect().to_string()),
                ("connect_by_ip", loc.connect_by_ip().to_string()),
                (
                    "tray_refresh_receivers",
                    loc.tray_refresh_receivers().to_string(),
                ),
                ("tray_controls", loc.tray_controls().to_string()),
                ("tray_language", loc.tray_language().to_string()),
                ("tray_quit", loc.tray_quit().to_string()),
                (
                    "wireless_display_noun",
                    loc.wireless_display_noun().to_string(),
                ),
                (
                    "header_searching_network",
                    loc.header_searching_network().to_string(),
                ),
                (
                    "header_discovery_unavailable",
                    loc.header_discovery_unavailable().to_string(),
                ),
                (
                    "header_receivers_refreshing_1",
                    loc.header_receivers_refreshing(1).into_owned(),
                ),
                (
                    "header_receivers_refreshing_3",
                    loc.header_receivers_refreshing(3).into_owned(),
                ),
                (
                    "header_receivers_available_1",
                    loc.header_receivers_available(1).into_owned(),
                ),
                (
                    "header_receivers_available_3",
                    loc.header_receivers_available(3).into_owned(),
                ),
                (
                    "header_choose_display",
                    loc.header_choose_display().to_string(),
                ),
                ("status_connecting", loc.status_connecting().to_string()),
                ("header_enter_pin", loc.header_enter_pin().to_string()),
                ("lossless_audio", loc.lossless_audio().to_string()),
                ("header_moving_back", loc.header_moving_back().to_string()),
                ("header_interrupted", loc.header_interrupted().to_string()),
                (
                    "move_to_this_computer",
                    loc.move_to_this_computer().to_string(),
                ),
                ("empty_scanning_body", loc.empty_scanning_body().to_string()),
                ("empty_ready_body", loc.empty_ready_body().to_string()),
                (
                    "empty_error_body_generic",
                    loc.empty_error_body_generic().to_string(),
                ),
                (
                    "empty_error_body_with_detail",
                    loc.empty_error_body_with_detail("offline"),
                ),
                ("pill_select_display", loc.pill_select_display().to_string()),
                ("pill_enter_pin", loc.pill_enter_pin().to_string()),
                ("pill_direct_ip", loc.pill_direct_ip().to_string()),
                (
                    "timing_short_ptp_locked",
                    loc.timing_short_ptp_locked().to_string(),
                ),
                (
                    "timing_short_ntp_locked",
                    loc.timing_short_ntp_locked().to_string(),
                ),
                (
                    "timing_short_syncing",
                    loc.timing_short_syncing().to_string(),
                ),
                (
                    "floating_encode_latency",
                    loc.floating_encode_latency(loc.timing_short_ptp_locked(), 4.2),
                ),
                (
                    "floating_idle_primary",
                    loc.floating_idle_primary().to_string(),
                ),
                (
                    "floating_idle_secondary_tray",
                    loc.floating_idle_secondary_tray().to_string(),
                ),
                (
                    "floating_idle_secondary_standalone",
                    loc.floating_idle_secondary_standalone().to_string(),
                ),
                ("btn_hide", loc.btn_hide().to_string()),
                ("diag_title", loc.diag_title().to_string()),
                ("diag_copy_report", loc.diag_copy_report().to_string()),
                ("diag_pipeline", loc.diag_pipeline().to_string()),
                (
                    "diag_pipeline_standby",
                    loc.diag_pipeline_standby().to_string(),
                ),
                ("diag_canvas_encode", loc.diag_canvas_encode().to_string()),
                ("diag_canvas_standby", loc.diag_canvas_standby(60)),
                ("diag_clock_sync", loc.diag_clock_sync().to_string()),
                ("diag_timing_ptp_clock", loc.diag_timing_ptp_clock(0x1234)),
                (
                    "diag_timing_ptp_port_override",
                    loc.diag_timing_ptp_port_override().to_string(),
                ),
                (
                    "diag_timing_ntp_fallback",
                    loc.diag_timing_ntp_fallback().to_string(),
                ),
                (
                    "diag_timing_ntp_direct",
                    loc.diag_timing_ntp_direct().to_string(),
                ),
                ("diag_not_negotiated", loc.diag_not_negotiated().to_string()),
                ("diag_cipher_wifi", loc.diag_cipher_wifi().to_string()),
                ("diag_standby_lower", loc.diag_standby_lower().to_string()),
                ("diag_wired_na", loc.diag_wired_na().to_string()),
                ("diag_video_sent", loc.diag_video_sent().to_string()),
                ("diag_video_frames", loc.diag_video_frames(3600, "28.50 MB")),
                (
                    "diag_keepalives_overruns",
                    loc.diag_keepalives_overruns().to_string(),
                ),
                ("diag_audio_format", loc.diag_audio_format().to_string()),
                (
                    "diag_audio_standby_0db",
                    loc.diag_audio_standby(false).to_string(),
                ),
                (
                    "diag_audio_standby_boost",
                    loc.diag_audio_standby(true).to_string(),
                ),
                ("diag_audio_packets", loc.diag_audio_packets().to_string()),
                (
                    "diag_audio_packets_val",
                    loc.diag_audio_packets_val(7500, 2, 68),
                ),
                (
                    "diag_nacks_heartbeats",
                    loc.diag_nacks_heartbeats().to_string(),
                ),
                (
                    "doctor_copy_collecting",
                    loc.doctor_copy_collecting().to_string(),
                ),
                ("doctor_copy_copied", loc.doctor_copy_copied().to_string()),
                ("btn_quit", loc.btn_quit().to_string()),
                ("window_title_pin", loc.window_title_pin("Living Room")),
                (
                    "window_title_direct_ip",
                    loc.window_title_direct_ip().to_string(),
                ),
                ("pin_modal_title", loc.pin_modal_title().to_string()),
                ("pin_modal_subtitle", loc.pin_modal_subtitle("Living Room")),
                (
                    "pin_error_four_digits",
                    loc.pin_error_four_digits().to_string(),
                ),
                ("btn_cancel", loc.btn_cancel().to_string()),
                ("btn_ok", loc.btn_ok().to_string()),
                (
                    "direct_ip_modal_title",
                    loc.direct_ip_modal_title().to_string(),
                ),
                (
                    "direct_ip_modal_subtitle",
                    loc.direct_ip_modal_subtitle().to_string(),
                ),
                ("btn_connect", loc.btn_connect().to_string()),
                (
                    "direct_ip_probe_failed",
                    loc.direct_ip_probe_failed("timed out"),
                ),
                (
                    "direct_ip_error_macos",
                    loc.direct_ip_error_macos("Studio-Laptop"),
                ),
                (
                    "direct_ip_error_no_mirror",
                    loc.direct_ip_error_no_mirror("Speaker"),
                ),
                (
                    "quality_section_label",
                    loc.quality_section_label().to_string(),
                ),
                ("quality_preset_auto", loc.quality_preset_auto().to_string()),
                (
                    "quality_preset_1080p60",
                    loc.quality_preset_1080p60().to_string(),
                ),
                (
                    "quality_preset_1080p30",
                    loc.quality_preset_1080p30().to_string(),
                ),
                (
                    "quality_preset_720p60",
                    loc.quality_preset_720p60().to_string(),
                ),
                (
                    "quality_preset_auto_desc",
                    loc.quality_preset_auto_desc().to_string(),
                ),
                (
                    "quality_preset_1080p60_desc",
                    loc.quality_preset_1080p60_desc().to_string(),
                ),
                (
                    "quality_preset_1080p30_desc",
                    loc.quality_preset_1080p30_desc().to_string(),
                ),
                (
                    "quality_preset_720p60_desc",
                    loc.quality_preset_720p60_desc().to_string(),
                ),
                ("mode_segment_audio", loc.mode_segment_audio().to_string()),
                (
                    "mode_segment_audio_only",
                    loc.mode_segment_audio_only().to_string(),
                ),
                (
                    "mode_tray_audio_only",
                    loc.mode_tray_audio_only().to_string(),
                ),
                (
                    "tray_audio_only_toggle",
                    loc.tray_audio_only_toggle().to_string(),
                ),
                (
                    "mode_active_badge_audio_only",
                    loc.mode_active_badge_audio_only().to_string(),
                ),
                (
                    "mode_stop_verb_audio_only",
                    loc.mode_stop_verb_audio_only().to_string(),
                ),
                (
                    "receiver_badge_speaker",
                    loc.receiver_badge_speaker().to_string(),
                ),
                (
                    "receiver_subtitle_audio_speaker",
                    loc.receiver_subtitle_audio_speaker().to_string(),
                ),
                ("pill_audio_only", loc.pill_audio_only().to_string()),
                (
                    "pill_audio_only_direct_ip",
                    loc.pill_audio_only_direct_ip().to_string(),
                ),
                (
                    "status_streaming_audio",
                    loc.status_streaming_audio().to_string(),
                ),
                (
                    "status_audio_only_no_screen",
                    loc.status_audio_only_no_screen().to_string(),
                ),
                (
                    "floating_audio_only_active",
                    loc.floating_audio_only_active(loc.timing_short_ntp_fallback()),
                ),
                (
                    "diag_pipeline_audio_only",
                    loc.diag_pipeline_audio_only().to_string(),
                ),
                (
                    "diag_video_disabled_audio_only",
                    loc.diag_video_disabled_audio_only().to_string(),
                ),
                (
                    "direct_ip_error_unsupported",
                    loc.direct_ip_error_unsupported("Speaker"),
                ),
                ("diag_bitrate", loc.diag_bitrate().to_string()),
                (
                    "diag_adaptive_bitrate",
                    loc.diag_adaptive_bitrate().to_string(),
                ),
                (
                    "diag_bitrate_standby",
                    loc.diag_bitrate_standby().to_string(),
                ),
                (
                    "diag_bitrate_val_steady",
                    loc.diag_bitrate_val(8.4, loc.abr_state_steady()),
                ),
                (
                    "diag_bitrate_val_adapting",
                    loc.diag_bitrate_val(6.2, loc.abr_state_adapting()),
                ),
                (
                    "diag_bitrate_val_congested",
                    loc.diag_bitrate_val(3.5, loc.abr_state_congested()),
                ),
                (
                    "diag_bitrate_val_recovering",
                    loc.diag_bitrate_val(5.8, loc.abr_state_recovering()),
                ),
                ("abr_state_steady", loc.abr_state_steady().to_string()),
                ("abr_state_adapting", loc.abr_state_adapting().to_string()),
                ("abr_state_congested", loc.abr_state_congested().to_string()),
                (
                    "abr_state_recovering",
                    loc.abr_state_recovering().to_string(),
                ),
                ("timing_protocol_ptp", loc.timing_protocol_ptp().to_string()),
                ("timing_protocol_ntp", loc.timing_protocol_ntp().to_string()),
                (
                    "timing_protocol_ntp_fallback",
                    loc.timing_protocol_ntp_fallback().to_string(),
                ),
                (
                    "timing_short_ntp_fallback",
                    loc.timing_short_ntp_fallback().to_string(),
                ),
                ("start_at_login", loc.start_at_login().to_string()),
                ("start_at_login_hint", loc.start_at_login_hint().to_string()),
                ("autostart_on", loc.autostart_on().to_string()),
                ("autostart_off", loc.autostart_off().to_string()),
                ("diag_security", loc.diag_security().to_string()),
                ("auth_badge_verified", loc.auth_badge_verified().to_string()),
                (
                    "auth_badge_unverified",
                    loc.auth_badge_unverified().to_string(),
                ),
                (
                    "diag_auth_verified_detail",
                    loc.diag_auth_verified_detail().to_string(),
                ),
                (
                    "diag_auth_transient_detail",
                    loc.diag_auth_transient_detail().to_string(),
                ),
                (
                    "identity_mismatch_title",
                    loc.identity_mismatch_title().to_string(),
                ),
                (
                    "identity_mismatch_warning",
                    loc.identity_mismatch_warning("Living Room"),
                ),
                ("forget_receiver", loc.forget_receiver().to_string()),
                (
                    "forget_receiver_short",
                    loc.forget_receiver_short().to_string(),
                ),
                (
                    "paired_receivers_section",
                    loc.paired_receivers_section().to_string(),
                ),
                (
                    "status_receiver_forgotten",
                    loc.status_receiver_forgotten("Living Room"),
                ),
                (
                    "status_receiver_forget_failed",
                    loc.status_receiver_forget_failed("Living Room"),
                ),
                (
                    "pref_require_verified_pairing",
                    loc.pref_require_verified_pairing().to_string(),
                ),
                (
                    "pref_require_verified_pairing_hint",
                    loc.pref_require_verified_pairing_hint().to_string(),
                ),
                (
                    "pref_stop_mirror_on_lock",
                    loc.pref_stop_mirror_on_lock().to_string(),
                ),
                (
                    "pref_stop_mirror_on_lock_hint",
                    loc.pref_stop_mirror_on_lock_hint().to_string(),
                ),
                ("pref_keep_awake", loc.pref_keep_awake().to_string()),
                (
                    "pref_keep_awake_hint",
                    loc.pref_keep_awake_hint().to_string(),
                ),
                (
                    "pref_share_now_playing",
                    loc.pref_share_now_playing().to_string(),
                ),
                (
                    "pref_share_now_playing_hint",
                    loc.pref_share_now_playing_hint().to_string(),
                ),
                (
                    "status_stopped_screen_lock",
                    loc.status_stopped_screen_lock().to_string(),
                ),
                (
                    "direct_ip_allow_non_lan",
                    loc.direct_ip_allow_non_lan().to_string(),
                ),
                (
                    "direct_ip_non_lan_warning",
                    loc.direct_ip_non_lan_warning().to_string(),
                ),
                (
                    "direct_ip_error_cloud_metadata",
                    loc.direct_ip_error_cloud_metadata().to_string(),
                ),
                (
                    "direct_ip_error_invalid_scope",
                    loc.direct_ip_error_invalid_scope().to_string(),
                ),
                (
                    "direct_ip_error_non_lan_confirm_required",
                    loc.direct_ip_error_non_lan_confirm_required().to_string(),
                ),
                ("now_playing_label", loc.now_playing_label().to_string()),
            ];

            for mode in CaptureModeChoice::ALL {
                strings.push(("mode_tray_label", loc.mode_tray_label(mode).to_string()));
                strings.push((
                    "mode_segment_label_false",
                    loc.mode_segment_label(mode, false).to_string(),
                ));
                strings.push((
                    "mode_segment_label_true",
                    loc.mode_segment_label(mode, true).to_string(),
                ));
                strings.push(("mode_active_badge", loc.mode_active_badge(mode).to_string()));
                strings.push(("mode_stop_verb", loc.mode_stop_verb(mode).to_string()));
            }
            for preset in StreamQualityPreset::ALL {
                strings.push((
                    "quality_preset_label",
                    loc.quality_preset_label(preset).to_string(),
                ));
            }
            for (level, recovering) in [
                (CongestionLevel::None, false),
                (CongestionLevel::None, true),
                (CongestionLevel::Mild, false),
                (CongestionLevel::Moderate, false),
                (CongestionLevel::Severe, false),
            ] {
                strings.push((
                    "abr_congestion_label",
                    loc.abr_congestion_label(level, recovering).to_string(),
                ));
            }

            for (key, value) in strings {
                assert!(
                    !value.trim().is_empty(),
                    "empty translation for {loc:?}::{key}"
                );
                let lower = value.to_ascii_lowercase();
                assert!(
                    !lower.contains("airplay"),
                    "forbidden legacy AirPlay substring in {loc:?}::{key}: {value}"
                );
                assert!(
                    !lower.contains("apple"),
                    "forbidden Apple trademark substring in {loc:?}::{key}: {value}"
                );
            }
        }
    }

    #[test]
    fn test_v02_quality_audio_only_abr_and_timing_translations() {
        for &loc in Locale::all() {
            // Compact segment labels stay concise for the 408 px Control Sheet 4-way capsules.
            for mode in CaptureModeChoice::ALL {
                for is_switching in [false, true] {
                    let seg = loc.mode_segment_label(mode, is_switching);
                    assert!(
                        seg.chars().count() <= 10,
                        "4-way mode segment {loc:?}::{mode:?} (switching={is_switching}) too wide ({} chars): {seg}",
                        seg.chars().count()
                    );
                }
            }
            for (name, label) in [
                ("quality_preset_auto", loc.quality_preset_auto()),
                ("quality_preset_1080p60", loc.quality_preset_1080p60()),
                ("quality_preset_1080p30", loc.quality_preset_1080p30()),
                ("quality_preset_720p60", loc.quality_preset_720p60()),
                ("mode_segment_audio", loc.mode_segment_audio()),
            ] {
                assert!(
                    label.chars().count() <= 10,
                    "segment label {loc:?}::{name} too wide ({} chars): {label}",
                    label.chars().count()
                );
            }

            // Quality preset descriptions include their target resolution or frame rate cue.
            assert!(loc.quality_preset_auto_desc().contains("1080p60"));
            assert!(loc.quality_preset_1080p60_desc().contains("60 fps"));
            assert!(loc.quality_preset_1080p30_desc().contains("30 fps"));
            assert!(loc.quality_preset_720p60_desc().contains("720p60"));

            // All 4 ABR congestion/adaptation states are mutually distinct within each locale.
            let abr_states = [
                loc.abr_state_steady(),
                loc.abr_state_adapting(),
                loc.abr_state_congested(),
                loc.abr_state_recovering(),
            ];
            for i in 0..abr_states.len() {
                for j in (i + 1)..abr_states.len() {
                    assert_ne!(
                        abr_states[i], abr_states[j],
                        "duplicate ABR state string in {loc:?}: {}",
                        abr_states[i]
                    );
                }
            }

            // Formatted bitrate value interpolates numeric Mbps and the localized ABR state.
            let formatted = loc.diag_bitrate_val(8.4, loc.abr_state_steady());
            assert!(formatted.contains("8.4"), "{loc:?}: {formatted}");
            assert!(
                formatted.contains(loc.abr_state_steady()),
                "{loc:?}: {formatted}"
            );

            // Compact timing protocol values preserve protocol tokens and distinguish fallback.
            assert_eq!(loc.timing_protocol_ptp(), "PTP");
            assert_eq!(loc.timing_protocol_ntp(), "NTP");
            assert!(loc.timing_protocol_ntp_fallback().contains("NTP"));
            assert_ne!(
                loc.timing_protocol_ntp_fallback(),
                loc.timing_protocol_ntp(),
                "fallback label must differ from direct NTP in {loc:?}"
            );
            assert!(loc.timing_short_ntp_fallback().contains("NTP"));
            assert!(loc.diag_pipeline_audio_only().contains("PipeWire"));
            assert!(loc
                .floating_audio_only_active(loc.timing_short_ptp_locked())
                .contains(loc.timing_short_ptp_locked()));
            assert!(loc
                .direct_ip_error_unsupported("Living Room")
                .contains("Living Room"));

            // Non-English locales provide localized translations rather than verbatim English copy.
            if loc != Locale::En {
                assert_ne!(
                    loc.quality_section_label(),
                    Locale::En.quality_section_label()
                );
                assert_ne!(
                    loc.quality_preset_auto_desc(),
                    Locale::En.quality_preset_auto_desc()
                );
                assert_ne!(
                    loc.quality_preset_1080p60_desc(),
                    Locale::En.quality_preset_1080p60_desc()
                );
                assert_ne!(
                    loc.quality_preset_1080p30_desc(),
                    Locale::En.quality_preset_1080p30_desc()
                );
                assert_ne!(
                    loc.quality_preset_720p60_desc(),
                    Locale::En.quality_preset_720p60_desc()
                );
                assert_ne!(
                    loc.mode_segment_audio_only(),
                    Locale::En.mode_segment_audio_only()
                );
                assert_ne!(
                    loc.mode_tray_audio_only(),
                    Locale::En.mode_tray_audio_only()
                );
                assert_ne!(
                    loc.tray_audio_only_toggle(),
                    Locale::En.tray_audio_only_toggle()
                );
                assert_ne!(
                    loc.mode_stop_verb_audio_only(),
                    Locale::En.mode_stop_verb_audio_only()
                );
                assert_ne!(
                    loc.receiver_badge_speaker(),
                    Locale::En.receiver_badge_speaker()
                );
                assert_ne!(
                    loc.receiver_subtitle_audio_speaker(),
                    Locale::En.receiver_subtitle_audio_speaker()
                );
                assert_ne!(loc.pill_audio_only(), Locale::En.pill_audio_only());
                assert_ne!(
                    loc.status_streaming_audio(),
                    Locale::En.status_streaming_audio()
                );
                assert_ne!(
                    loc.status_audio_only_no_screen(),
                    Locale::En.status_audio_only_no_screen()
                );
                assert_ne!(
                    loc.diag_video_disabled_audio_only(),
                    Locale::En.diag_video_disabled_audio_only()
                );
                assert_ne!(loc.abr_state_steady(), Locale::En.abr_state_steady());
                assert_ne!(loc.abr_state_adapting(), Locale::En.abr_state_adapting());
                assert_ne!(loc.abr_state_congested(), Locale::En.abr_state_congested());
                assert_ne!(
                    loc.abr_state_recovering(),
                    Locale::En.abr_state_recovering()
                );
                assert_ne!(
                    loc.timing_protocol_ntp_fallback(),
                    Locale::En.timing_protocol_ntp_fallback()
                );
                assert_ne!(
                    loc.header_receivers_available(1),
                    Locale::En.header_receivers_available(1)
                );
                assert_ne!(
                    loc.header_receivers_available(4),
                    Locale::En.header_receivers_available(4)
                );
                assert_ne!(
                    loc.header_receivers_refreshing(1),
                    Locale::En.header_receivers_refreshing(1)
                );
                assert_ne!(
                    loc.header_receivers_refreshing(4),
                    Locale::En.header_receivers_refreshing(4)
                );
                assert_ne!(
                    loc.searching_for_receivers(),
                    Locale::En.searching_for_receivers()
                );
                assert_ne!(loc.no_receivers_found(), Locale::En.no_receivers_found());
                assert_ne!(
                    loc.tray_refresh_receivers(),
                    Locale::En.tray_refresh_receivers()
                );
                assert_ne!(loc.start_at_login(), Locale::En.start_at_login());
                assert_ne!(loc.start_at_login_hint(), Locale::En.start_at_login_hint());
                assert_ne!(loc.autostart_on(), Locale::En.autostart_on());
                assert_ne!(loc.autostart_off(), Locale::En.autostart_off());
            }
        }
    }

    #[test]
    fn test_autostart_and_refresh_receivers_translations() {
        assert_eq!(Locale::En.tray_refresh_receivers(), "Refresh Receivers");
        assert_eq!(Locale::En.start_at_login(), "Start at Login");
        assert_eq!(
            Locale::En.start_at_login_hint(),
            "Keep ThrowBeam ready in the top bar"
        );
        assert_eq!(Locale::En.autostart_on(), "On");
        assert_eq!(Locale::En.autostart_off(), "Off");

        for &loc in Locale::all() {
            assert_ne!(
                loc.autostart_on(),
                loc.autostart_off(),
                "autostart on/off labels must be distinct in {loc:?}"
            );
            assert!(
                loc.autostart_on().chars().count() <= 10,
                "autostart_on too wide in {loc:?}: {}",
                loc.autostart_on()
            );
            assert!(
                loc.autostart_off().chars().count() <= 10,
                "autostart_off too wide in {loc:?}: {}",
                loc.autostart_off()
            );
            assert!(
                loc.start_at_login_hint().chars().count() <= 44,
                "start_at_login_hint too wide for 408 px Control Sheet in {loc:?}: {}",
                loc.start_at_login_hint()
            );
        }
    }

    #[test]
    fn test_v03_security_privacy_mpris_and_direct_ip_translations() {
        for &loc in Locale::all() {
            assert_ne!(
                loc.auth_badge_verified(),
                loc.auth_badge_unverified(),
                "verified/unverified badges must differ in {loc:?}"
            );
            assert!(
                loc.auth_badge_verified().chars().count() <= 16,
                "auth_badge_verified too wide in {loc:?}: {}",
                loc.auth_badge_verified()
            );
            assert!(
                loc.auth_badge_unverified().chars().count() <= 16,
                "auth_badge_unverified too wide in {loc:?}: {}",
                loc.auth_badge_unverified()
            );
            assert!(
                loc.forget_receiver_short().chars().count() <= 12,
                "forget_receiver_short too wide in {loc:?}: {}",
                loc.forget_receiver_short()
            );
            assert!(
                loc.identity_mismatch_warning("Living Room")
                    .contains("Living Room"),
                "identity_mismatch_warning must include device name in {loc:?}"
            );
            assert!(
                loc.status_receiver_forgotten("Living Room")
                    .contains("Living Room"),
                "status_receiver_forgotten must include device name in {loc:?}"
            );
            assert!(
                loc.status_receiver_forget_failed("Living Room")
                    .contains("Living Room"),
                "status_receiver_forget_failed must include device name in {loc:?}"
            );
            assert_ne!(
                loc.status_receiver_forgotten("Living Room"),
                loc.status_receiver_forget_failed("Living Room"),
                "forgotten and forget-failed notices must differ in {loc:?}"
            );
            assert!(
                loc.direct_ip_error_cloud_metadata()
                    .contains("169.254.169.254"),
                "cloud metadata rejection must mention 169.254.169.254 in {loc:?}"
            );

            if loc != Locale::En {
                assert_ne!(loc.diag_security(), Locale::En.diag_security());
                assert_ne!(loc.auth_badge_verified(), Locale::En.auth_badge_verified());
                assert_ne!(
                    loc.auth_badge_unverified(),
                    Locale::En.auth_badge_unverified()
                );
                assert_ne!(
                    loc.identity_mismatch_title(),
                    Locale::En.identity_mismatch_title()
                );
                assert_ne!(loc.forget_receiver(), Locale::En.forget_receiver());
                assert_ne!(
                    loc.paired_receivers_section(),
                    Locale::En.paired_receivers_section()
                );
                assert_ne!(
                    loc.pref_require_verified_pairing(),
                    Locale::En.pref_require_verified_pairing()
                );
                assert_ne!(
                    loc.pref_stop_mirror_on_lock(),
                    Locale::En.pref_stop_mirror_on_lock()
                );
                assert_ne!(loc.pref_keep_awake(), Locale::En.pref_keep_awake());
                assert_ne!(
                    loc.pref_share_now_playing(),
                    Locale::En.pref_share_now_playing()
                );
                assert_ne!(
                    loc.status_stopped_screen_lock(),
                    Locale::En.status_stopped_screen_lock()
                );
                assert_ne!(
                    loc.direct_ip_allow_non_lan(),
                    Locale::En.direct_ip_allow_non_lan()
                );
                assert_ne!(
                    loc.direct_ip_error_cloud_metadata(),
                    Locale::En.direct_ip_error_cloud_metadata()
                );
                assert_ne!(
                    loc.direct_ip_error_invalid_scope(),
                    Locale::En.direct_ip_error_invalid_scope()
                );
                assert_ne!(loc.now_playing_label(), Locale::En.now_playing_label());
            }
        }
    }
}
