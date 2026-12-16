// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux `avahi-daemon` D-Bus fast-path wireless display and audio receiver discovery.
//!
//! Queries the system `org.freedesktop.Avahi` daemon over D-Bus (reusing `ashpd::zbus`)
//! for `_airplay._tcp` and `_raop._tcp` IPv4 advertisements in `.local`, covering display+audio
//! TVs as well as audio-only AirPlay 2 speakers. This bypasses host firewall issues with
//! ephemeral-port mDNS replies and completes in tens of milliseconds from Avahi's live mDNS cache.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::time::Duration;

use ashpd::zbus::export::futures_core::Stream;
use ashpd::zbus::fdo::DBusProxy;
use ashpd::zbus::message::Type as DbusMessageType;
use ashpd::zbus::names::{BusName, OwnedUniqueName};
use ashpd::zbus::{AsyncDrop, Connection, MatchRule, Message, MessageStream, OwnedObjectPath};
use throwbeam_core::{
    encode_hex, AirPlayFeatures, CoreError, DiscoveredDevice, DEFAULT_AIRPLAY_PORT,
};

const AVAHI_DESTINATION: &str = "org.freedesktop.Avahi";
const AVAHI_SERVER_PATH: &str = "/";
const AVAHI_SERVER_INTERFACE: &str = "org.freedesktop.Avahi.Server";
const AVAHI_SERVICE_BROWSER_INTERFACE: &str = "org.freedesktop.Avahi.ServiceBrowser";

const AVAHI_IF_UNSPEC: i32 = -1;
const AVAHI_PROTO_INET: i32 = 0;
const AVAHI_LOOKUP_FLAGS_NONE: u32 = 0;
const AVAHI_DOMAIN_LOCAL: &str = "local";

const SERVICE_TYPE_DISPLAY: &str = "_airplay._tcp";
const SERVICE_TYPE_AUDIO: &str = "_raop._tcp";

const MAX_DISCOVERED_SERVICES: usize = 128;
const SIGNAL_QUEUE_CAPACITY: usize = 1024;
const CLEANUP_TIMEOUT: Duration = Duration::from_millis(150);

type ServiceKey = (i32, i32, String, String, String);

type AvahiItemSignal = (i32, i32, String, String, String, u32);

type AvahiResolvedTuple = (
    i32,          // interface
    i32,          // protocol
    String,       // name
    String,       // service_type
    String,       // domain
    String,       // host
    i32,          // aprotocol
    String,       // address
    u16,          // port
    Vec<Vec<u8>>, // txt
    u32,          // flags
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AvahiServiceKind {
    /// `_airplay._tcp` primary control & screen receiver advertisement.
    PrimaryControl,
    /// `_raop._tcp` audio / secondary capability advertisement.
    AudioEndpoint,
}

impl AvahiServiceKind {
    fn from_service_type(service_type: &str) -> Option<Self> {
        let normalized = service_type.trim().trim_end_matches('.');
        if normalized.eq_ignore_ascii_case(SERVICE_TYPE_DISPLAY) {
            Some(Self::PrimaryControl)
        } else if normalized.eq_ignore_ascii_case(SERVICE_TYPE_AUDIO) {
            Some(Self::AudioEndpoint)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedAvahiRecord {
    service_kind: AvahiServiceKind,
    instance_name: String,
    host_name: String,
    address: String,
    port: u16,
    txt_raw: Vec<Vec<u8>>,
}

/// Discovers wireless display and audio-only receivers on the local network using the Linux
/// `avahi-daemon` system D-Bus service (`org.freedesktop.Avahi`).
///
/// Browses both `_airplay._tcp` and `_raop._tcp` over IPv4 (`IF_UNSPEC`, `PROTO_INET`, `"local"`),
/// resolves each discovered service via `ResolveService`, merges `_airplay._tcp` and `_raop._tcp`
/// advertisements for the same receiver (retaining both display+audio TVs and audio-only speakers),
/// and filters out macOS hosts.
///
/// Completes as soon as both Avahi service browsers emit `AllForNow` and pending resolutions
/// finish, bounded cleanly by `timeout`. Returns `Err(CoreError::Network(..))` if the system
/// D-Bus or `avahi-daemon` is unavailable or fails.
pub async fn discover_avahi_receivers(
    timeout: Duration,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    if timeout.is_zero() {
        return Err(CoreError::Network(
            "Avahi discovery timed out before starting".to_string(),
        ));
    }

    let deadline = tokio::time::Instant::now() + timeout;

    let conn = with_deadline(deadline, "system D-Bus connect", Connection::system()).await?;
    let dbus_proxy = with_deadline(
        deadline,
        "D-Bus daemon proxy initialization",
        DBusProxy::new(&conn),
    )
    .await?;

    let avahi_bus_name = BusName::try_from(AVAHI_DESTINATION)
        .map_err(|e| CoreError::Network(format!("invalid Avahi bus name: {e}")))?;
    let avahi_owner = with_deadline(
        deadline,
        "Avahi daemon owner lookup",
        dbus_proxy.get_name_owner(avahi_bus_name),
    )
    .await?;

    // Subscribe to ServiceBrowser signals BEFORE calling ServiceBrowserNew so immediate
    // cached ItemNew / AllForNow signals can never race ahead of AddMatch registration.
    let match_rule = MatchRule::builder()
        .msg_type(DbusMessageType::Signal)
        .sender(avahi_owner.as_str())
        .interface(AVAHI_SERVICE_BROWSER_INTERFACE)
        .build()
        .map_err(|e| CoreError::Network(format!("failed to construct Avahi match rule: {e}")))?;

    let mut stream = with_deadline(
        deadline,
        "Avahi signal match registration",
        MessageStream::for_match_rule(match_rule, &conn, NonZeroUsize::new(SIGNAL_QUEUE_CAPACITY)),
    )
    .await?;

    let display_browser =
        match create_service_browser(&conn, avahi_owner.as_str(), SERVICE_TYPE_DISPLAY, deadline)
            .await
        {
            Ok(path) => path,
            Err(err) => {
                cleanup_avahi_resources(&conn, avahi_owner.as_str(), &[], stream).await;
                return Err(err);
            }
        };

    let audio_browser =
        match create_service_browser(&conn, avahi_owner.as_str(), SERVICE_TYPE_AUDIO, deadline)
            .await
        {
            Ok(path) => path,
            Err(err) => {
                cleanup_avahi_resources(&conn, avahi_owner.as_str(), &[display_browser], stream)
                    .await;
                return Err(err);
            }
        };

    let mut display_done = false;
    let mut audio_done = false;
    let mut display_seen_count = 0usize;
    let mut audio_seen_count = 0usize;
    let mut browser_errors: Vec<String> = Vec::new();
    let mut seen_keys: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut removed_keys: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut resolve_tasks: Vec<(
        ServiceKey,
        tokio::task::JoinHandle<Option<ResolvedAvahiRecord>>,
    )> = Vec::new();

    while !display_done || !audio_done {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }

        let next_msg = match tokio::time::timeout(remaining, next_stream_message(&mut stream)).await
        {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(e))) => {
                browser_errors.push(format!("Avahi D-Bus stream error: {e}"));
                break;
            }
            Ok(None) => {
                browser_errors.push("Avahi D-Bus signal stream closed unexpectedly".to_string());
                break;
            }
            Err(_) => break,
        };

        let header = next_msg.header();
        let Some(path) = header.path() else {
            continue;
        };

        let browser_slot = if *path == display_browser.as_ref() {
            0u8
        } else if *path == audio_browser.as_ref() {
            1u8
        } else {
            continue;
        };

        match header.member().map(|m| m.as_str()) {
            Some("ItemNew") => {
                if let Ok((iface, proto, name, svc_type, domain, _flags)) =
                    next_msg.body().deserialize::<AvahiItemSignal>()
                {
                    if let Some(kind) = AvahiServiceKind::from_service_type(&svc_type) {
                        let key: ServiceKey = (iface, proto, name, svc_type, domain);
                        removed_keys.remove(&key);
                        let slot_count = match kind {
                            AvahiServiceKind::PrimaryControl => &mut display_seen_count,
                            AvahiServiceKind::AudioEndpoint => &mut audio_seen_count,
                        };
                        if *slot_count < MAX_DISCOVERED_SERVICES && seen_keys.insert(key.clone()) {
                            *slot_count += 1;
                            let handle = spawn_resolve_service(
                                conn.clone(),
                                avahi_owner.clone(),
                                kind,
                                key.clone(),
                                deadline,
                            );
                            resolve_tasks.push((key, handle));
                        }
                    }
                }
            }
            Some("ItemRemove") => {
                if let Ok((iface, proto, name, svc_type, domain, _flags)) =
                    next_msg.body().deserialize::<AvahiItemSignal>()
                {
                    removed_keys.insert((iface, proto, name, svc_type, domain));
                }
            }
            Some("AllForNow") => {
                if browser_slot == 0 {
                    display_done = true;
                } else {
                    audio_done = true;
                }
            }
            Some("Failure") => {
                let err_detail = next_msg
                    .body()
                    .deserialize::<String>()
                    .unwrap_or_else(|_| "unknown browser failure".to_string());
                browser_errors.push(err_detail);
                if browser_slot == 0 {
                    display_done = true;
                } else {
                    audio_done = true;
                }
            }
            _ => {}
        }
    }

    cleanup_avahi_resources(
        &conn,
        avahi_owner.as_str(),
        &[display_browser, audio_browser],
        stream,
    )
    .await;

    let mut resolved_records = Vec::with_capacity(resolve_tasks.len());
    for (key, mut handle) in resolve_tasks {
        if removed_keys.contains(&key) {
            handle.abort();
            continue;
        }

        if handle.is_finished() {
            if let Ok(Some(record)) = handle.await {
                resolved_records.push(record);
            }
            continue;
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            handle.abort();
            continue;
        }

        match tokio::time::timeout(remaining, &mut handle).await {
            Ok(Ok(Some(record))) => resolved_records.push(record),
            Ok(Ok(None)) | Ok(Err(_)) => {}
            Err(_) => {
                handle.abort();
            }
        }
    }

    if resolved_records.is_empty() && !browser_errors.is_empty() {
        return Err(CoreError::Network(format!(
            "Avahi service browsing failed: {}",
            browser_errors.join("; ")
        )));
    }

    Ok(merge_and_filter_avahi_records(resolved_records))
}

async fn with_deadline<F, T, E>(
    deadline: tokio::time::Instant,
    context: &str,
    fut: F,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(CoreError::Network(format!(
            "Avahi discovery timed out during {context}"
        )));
    }

    match tokio::time::timeout(remaining, fut).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(CoreError::Network(format!("Avahi {context} failed: {e}"))),
        Err(_) => Err(CoreError::Network(format!(
            "Avahi discovery timed out during {context}"
        ))),
    }
}

async fn next_stream_message(stream: &mut MessageStream) -> Option<ashpd::zbus::Result<Message>> {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

async fn create_service_browser(
    conn: &Connection,
    avahi_owner: &str,
    service_type: &str,
    deadline: tokio::time::Instant,
) -> Result<OwnedObjectPath, CoreError> {
    let reply = with_deadline(
        deadline,
        "ServiceBrowserNew",
        conn.call_method(
            Some(avahi_owner),
            AVAHI_SERVER_PATH,
            Some(AVAHI_SERVER_INTERFACE),
            "ServiceBrowserNew",
            &(
                AVAHI_IF_UNSPEC,
                AVAHI_PROTO_INET,
                service_type,
                AVAHI_DOMAIN_LOCAL,
                AVAHI_LOOKUP_FLAGS_NONE,
            ),
        ),
    )
    .await?;

    reply.body().deserialize::<OwnedObjectPath>().map_err(|e| {
        CoreError::Network(format!(
            "failed to decode Avahi ServiceBrowserNew object path: {e}"
        ))
    })
}

fn spawn_resolve_service(
    conn: Connection,
    avahi_owner: OwnedUniqueName,
    service_kind: AvahiServiceKind,
    key: ServiceKey,
    deadline: tokio::time::Instant,
) -> tokio::task::JoinHandle<Option<ResolvedAvahiRecord>> {
    tokio::spawn(async move {
        let (iface, proto, name, svc_type, domain) = key;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }

        let args = (
            iface,
            proto,
            name.as_str(),
            svc_type.as_str(),
            domain.as_str(),
            AVAHI_PROTO_INET,
            AVAHI_LOOKUP_FLAGS_NONE,
        );
        let call = conn.call_method(
            Some(avahi_owner.as_str()),
            AVAHI_SERVER_PATH,
            Some(AVAHI_SERVER_INTERFACE),
            "ResolveService",
            &args,
        );

        let reply = match tokio::time::timeout(remaining, call).await {
            Ok(Ok(msg)) => msg,
            Ok(Err(_)) | Err(_) => return None,
        };

        let (
            _out_iface,
            _out_proto,
            resolved_name,
            _out_type,
            _out_domain,
            host_name,
            _out_aprotocol,
            address,
            port,
            txt_raw,
            _out_flags,
        ) = match reply.body().deserialize::<AvahiResolvedTuple>() {
            Ok(tuple) => tuple,
            Err(_) => return None,
        };

        Some(ResolvedAvahiRecord {
            service_kind,
            instance_name: resolved_name,
            host_name,
            address,
            port,
            txt_raw,
        })
    })
}

async fn cleanup_avahi_resources(
    conn: &Connection,
    avahi_owner: &str,
    browsers: &[OwnedObjectPath],
    stream: MessageStream,
) {
    for path in browsers {
        let _ = tokio::time::timeout(
            CLEANUP_TIMEOUT,
            conn.call_method(
                Some(avahi_owner),
                path.as_ref(),
                Some(AVAHI_SERVICE_BROWSER_INTERFACE),
                "Free",
                &(),
            ),
        )
        .await;
    }

    let _ = tokio::time::timeout(CLEANUP_TIMEOUT, stream.async_drop()).await;
}

#[inline]
fn trim_txt_atom(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\0')
}

#[inline]
fn trim_optional_ascii_quotes(s: &str) -> &str {
    let trimmed = trim_txt_atom(s);
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trim_txt_atom(&trimmed[1..trimmed.len() - 1])
    } else {
        trimmed
    }
}

/// Decodes Avahi `aay` TXT byte arrays into a lowercased key-value map following RFC 6763 §6.4
/// (first non-empty value for a repeated key wins; trailing/leading NUL bytes from embedded C
/// daemons are stripped; raw 32-byte binary `pk` values are hex-encoded; other non-UTF-8 bytes
/// are converted lossily).
fn parse_avahi_txt_bytes(txt_raw: &[Vec<u8>]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in txt_raw {
        if raw.is_empty() {
            continue;
        }
        let (key, value) = if let Some(eq_idx) = raw.iter().position(|&b| b == b'=') {
            let key_text = String::from_utf8_lossy(&raw[..eq_idx]);
            let key = trim_txt_atom(&key_text).to_ascii_lowercase();
            let val_bytes = &raw[eq_idx + 1..];
            let val = if matches!(key.as_str(), "pk" | "publickey")
                && val_bytes.len() == 32
                && !val_bytes.iter().all(u8::is_ascii_hexdigit)
            {
                // Preserve raw 32-byte binary Ed25519 public keys without UTF-8 lossy corruption.
                encode_hex(val_bytes)
            } else {
                let val_text = String::from_utf8_lossy(val_bytes);
                trim_txt_atom(&val_text).to_string()
            };
            (key, val)
        } else {
            let text = String::from_utf8_lossy(raw);
            let key = trim_txt_atom(&text).to_ascii_lowercase();
            (key, String::new())
        };

        if key.is_empty() {
            continue;
        }

        match map.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(value);
            }
            Entry::Occupied(mut slot) => {
                // RFC 6763 §6.4: keep first non-empty occurrence, but allow a later non-empty value
                // to recover from third-party TVs that emit an empty placeholder key first.
                if slot.get().is_empty() && !value.is_empty() {
                    slot.insert(value);
                }
            }
        }
    }
    map
}

fn txt_map_to_entries(txt_map: &BTreeMap<String, String>) -> Vec<String> {
    txt_map
        .iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.clone()
            } else {
                format!("{k}={v}")
            }
        })
        .collect()
}

fn is_canonical_mac_id(id: &str) -> bool {
    let trimmed = id.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if idx % 3 == 2 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    !trimmed.eq_ignore_ascii_case("00:00:00:00:00:00")
        && !trimmed.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF")
}

fn normalize_device_id(raw: &str) -> String {
    let trimmed = trim_txt_atom(raw);
    if trimmed.len() == 17 {
        let bytes = trimmed.as_bytes();
        let is_sep_mac = bytes.iter().enumerate().all(|(idx, &b)| {
            if idx % 3 == 2 {
                matches!(b, b':' | b'-' | b'_')
            } else {
                b.is_ascii_hexdigit()
            }
        });
        if is_sep_mac {
            let mut pairs = Vec::with_capacity(6);
            for i in (0..17).step_by(3) {
                pairs.push(trimmed[i..i + 2].to_ascii_uppercase());
            }
            return pairs.join(":");
        }
    }
    if trimmed.len() == 14 {
        let bytes = trimmed.as_bytes();
        let is_dot_mac = bytes.iter().enumerate().all(|(idx, &b)| {
            if idx == 4 || idx == 9 {
                b == b'.'
            } else {
                b.is_ascii_hexdigit()
            }
        });
        if is_dot_mac {
            let hex: String = trimmed
                .chars()
                .filter(|&c| c != '.')
                .map(|c| c.to_ascii_uppercase())
                .collect();
            let mut pairs = Vec::with_capacity(6);
            for i in (0..12).step_by(2) {
                pairs.push(hex[i..i + 2].to_string());
            }
            return pairs.join(":");
        }
    }
    if trimmed.len() == 12 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut pairs = Vec::with_capacity(6);
        for i in (0..12).step_by(2) {
            pairs.push(trimmed[i..i + 2].to_ascii_uppercase());
        }
        return pairs.join(":");
    }
    trimmed.to_string()
}

#[inline]
fn is_placeholder_id(id: &str) -> bool {
    let norm = normalize_device_id(id);
    norm.is_empty()
        || norm.eq_ignore_ascii_case("00:00:00:00:00:00")
        || norm.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF")
        || norm.eq_ignore_ascii_case("unknown")
        || norm.eq_ignore_ascii_case("wireless display")
}

#[inline]
fn is_unknown_model(model: &str) -> bool {
    let trimmed = trim_txt_atom(model);
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown")
}

#[inline]
fn is_placeholder_name(name: &str) -> bool {
    let trimmed = trim_txt_atom(name);
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("wireless display")
        || trimmed.eq_ignore_ascii_case("unknown")
        || is_canonical_mac_id(&normalize_device_id(trimmed))
        || trimmed.eq_ignore_ascii_case("00:00:00:00:00:00")
        || trimmed.eq_ignore_ascii_case("FF:FF:FF:FF:FF:FF")
}

#[inline]
fn is_placeholder_host_name(host: &str) -> bool {
    let trimmed = trim_txt_atom(host).trim_end_matches('.');
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("wireless-display.local")
        || trimmed.eq_ignore_ascii_case("unknown.local")
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.eq_ignore_ascii_case("localhost.local")
}

#[inline]
fn normalize_host_key(host: &str) -> String {
    trim_txt_atom(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[inline]
fn ip_quality(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                0
            } else if v4.is_loopback() {
                1
            } else if v4.is_link_local() {
                4
            } else {
                5
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                0
            } else if v6.is_loopback() {
                1
            } else if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                2
            } else {
                3
            }
        }
    }
}

fn parse_avahi_ip_addr(raw: &str) -> Option<IpAddr> {
    let trimmed = trim_txt_atom(raw);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    // Strip optional IPv6 scope zone (e.g. `fe80::1%eth0`) when present.
    let (addr_part, _) = trimmed.split_once('%')?;
    addr_part.trim().parse::<IpAddr>().ok()
}

/// Normalizes quirky third-party TV and audio-only speaker TXT keys before invoking
/// `DiscoveredDevice::from_txt`:
/// - Drops all-zero/broadcast placeholder `deviceid`/`id` so RAOP prefixes or `macaddress` win.
/// - Aliases `macaddress`/`mac`, `modelname`, `publickey`, and `sourceversion` when standard keys
///   are missing or placeholder.
/// - Strips optional ASCII quotes around numeric capability/flag fields (`features`, `ft`,
///   `flags`, `sf`, `statusflags`).
fn normalize_txt_map_for_core(txt_map: &mut BTreeMap<String, String>) {
    for key in ["features", "ft", "flags", "sf", "statusflags"] {
        if let Some(val) = txt_map.get_mut(key) {
            let cleaned = trim_optional_ascii_quotes(val).to_string();
            *val = cleaned;
        }
    }

    for id_key in ["deviceid", "id"] {
        if txt_map.get(id_key).is_some_and(|v| is_placeholder_id(v)) {
            txt_map.remove(id_key);
        }
    }

    let has_explicit_id = txt_map.contains_key("deviceid") || txt_map.contains_key("id");
    if !has_explicit_id {
        if let Some(mac) = txt_map
            .get("macaddress")
            .or_else(|| txt_map.get("mac"))
            .filter(|v| !is_placeholder_id(v))
            .cloned()
        {
            txt_map.insert("deviceid".to_string(), mac);
        }
    }

    let has_model = txt_map.get("model").is_some_and(|v| !is_unknown_model(v))
        || txt_map.get("am").is_some_and(|v| !is_unknown_model(v));
    if !has_model {
        if let Some(model_name) = txt_map
            .get("modelname")
            .filter(|v| !is_unknown_model(v))
            .cloned()
        {
            txt_map.insert("model".to_string(), model_name);
        }
    }

    if txt_map.get("pk").is_none_or(|v| v.is_empty()) {
        if let Some(pk) = txt_map.get("publickey").filter(|v| !v.is_empty()).cloned() {
            txt_map.insert("pk".to_string(), pk);
        }
    }

    let has_srcvers = txt_map.get("srcvers").is_some_and(|v| !v.is_empty())
        || txt_map.get("vs").is_some_and(|v| !v.is_empty());
    if !has_srcvers {
        if let Some(ver) = txt_map
            .get("sourceversion")
            .filter(|v| !v.is_empty())
            .cloned()
        {
            txt_map.insert("srcvers".to_string(), ver);
        }
    }
}

fn unescape_instance_name(raw: &str) -> String {
    trim_txt_atom(raw)
        .replace(r"\@", "@")
        .replace(r"\ ", " ")
        .replace(r"\\", r"\")
}

fn resolved_record_to_device(rec: &ResolvedAvahiRecord) -> Option<DiscoveredDevice> {
    let ip = parse_avahi_ip_addr(&rec.address)?;
    let mut txt_map = parse_avahi_txt_bytes(&rec.txt_raw);
    normalize_txt_map_for_core(&mut txt_map);

    let has_explicit_id = txt_map.contains_key("deviceid") || txt_map.contains_key("id");
    let parsed_features = txt_map
        .get("features")
        .filter(|s| !s.is_empty())
        .and_then(|s| AirPlayFeatures::parse(s).ok());
    let parsed_ft = txt_map
        .get("ft")
        .filter(|s| !s.is_empty())
        .and_then(|s| AirPlayFeatures::parse(s).ok());

    let txt_entries = txt_map_to_entries(&txt_map);
    let host_opt = {
        let trimmed = trim_txt_atom(&rec.host_name);
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };

    let mut dev =
        DiscoveredDevice::from_txt(&rec.instance_name, host_opt, ip, rec.port, &txt_entries);

    // Combine parsed `features` and `ft` so a malformed or zero `features` value cannot mask a
    // valid `ft` bitmask on quirky third-party TVs.
    let combined_bits = dev.features.bits()
        | parsed_features.map_or(0, AirPlayFeatures::bits)
        | parsed_ft.map_or(0, AirPlayFeatures::bits);
    if combined_bits != dev.features.bits() {
        dev.features = AirPlayFeatures(combined_bits);
    }

    // `_raop._tcp` advertisements are audio endpoints by definition. When a minimal audio-only
    // speaker omits `ft`/`cn`/`ch`/`sr`/`ss` (and does not explicitly advertise `ft=0`), ensure
    // `AirPlayFeatures::AUDIO` is set so it classifies cleanly as `ReceiverKind::AudioOnly`.
    let explicit_zero_features =
        parsed_features.is_some_and(|f| f.bits() == 0) || parsed_ft.is_some_and(|f| f.bits() == 0);
    if rec.service_kind == AvahiServiceKind::AudioEndpoint
        && dev.features.bits() == 0
        && !explicit_zero_features
    {
        dev.features = AirPlayFeatures(AirPlayFeatures::AUDIO);
    }

    // Preserve literal `@` characters in `_airplay._tcp` user-assigned names (e.g. "TV @ Den"),
    // since `DiscoveredDevice::from_txt` unconditionally splits on `@` for RAOP `<MAC>@<Name>`.
    if rec.service_kind == AvahiServiceKind::PrimaryControl {
        let clean_instance = unescape_instance_name(&rec.instance_name);
        if let Some((prefix, _)) = clean_instance.split_once('@') {
            let prefix_clean = prefix.trim_end_matches('\\');
            if !is_canonical_mac_id(&normalize_device_id(prefix_clean)) {
                dev.name = clean_instance.clone();
                if host_opt.is_none() {
                    dev.host_name = format!("{}.local", clean_instance.replace(' ', "-"));
                }
                if !has_explicit_id {
                    dev.id = clean_instance;
                }
            }
        }
    }

    dev.name = trim_txt_atom(&dev.name).to_string();
    dev.id = normalize_device_id(&dev.id);

    // Ensure `dev.name` is never empty (e.g. a malformed RAOP name like `"AABBCCDDEE01@"`).
    if dev.name.is_empty() {
        let host_trimmed = dev.host_name.trim().trim_end_matches('.');
        let host_stem = if host_trimmed.len() > ".local".len()
            && host_trimmed[host_trimmed.len() - ".local".len()..].eq_ignore_ascii_case(".local")
        {
            host_trimmed[..host_trimmed.len() - ".local".len()].trim()
        } else {
            host_trimmed
        };
        if !host_stem.is_empty() && !is_placeholder_host_name(&dev.host_name) {
            dev.name = host_stem.to_string();
        } else if !dev.id.is_empty() {
            dev.name = dev.id.clone();
        } else {
            dev.name = ip.to_string();
        }
    }

    Some(dev)
}

fn has_matching_pairing_id(a: &DiscoveredDevice, b: &DiscoveredDevice) -> bool {
    match (a.pairing_id.as_deref(), b.pairing_id.as_deref()) {
        (Some(pa), Some(pb)) => {
            let ta = trim_txt_atom(pa);
            let tb = trim_txt_atom(pb);
            !ta.is_empty() && ta.eq_ignore_ascii_case(tb)
        }
        _ => false,
    }
}

fn devices_represent_same_receiver(a: &DiscoveredDevice, b: &DiscoveredDevice) -> bool {
    let a_id = normalize_device_id(&a.id);
    let b_id = normalize_device_id(&b.id);
    let a_is_mac = is_canonical_mac_id(&a_id);
    let b_is_mac = is_canonical_mac_id(&b_id);

    let same_ip = !a.ip.is_unspecified() && a.ip == b.ip;
    let same_port = a.port != 0 && a.port == b.port;
    let same_pairing_id = has_matching_pairing_id(a, b);
    let same_name = !is_placeholder_name(&a.name)
        && !is_placeholder_name(&b.name)
        && trim_txt_atom(&a.name).eq_ignore_ascii_case(trim_txt_atom(&b.name));
    let same_host = !is_placeholder_host_name(&a.host_name)
        && !is_placeholder_host_name(&b.host_name)
        && normalize_host_key(&a.host_name) == normalize_host_key(&b.host_name);

    if a_is_mac && b_is_mac {
        if a_id == b_id {
            return true;
        }
        // Dual-MAC third-party TVs (e.g. Ethernet vs Wi-Fi MAC across `_airplay._tcp` and
        // `_raop._tcp`) still share the same IP and per-device pairing UUID (`pi`).
        return same_ip && same_pairing_id;
    }

    if !is_placeholder_id(&a_id) && a_id.eq_ignore_ascii_case(&b_id) {
        // When `from_txt` fell back to using the friendly name as `id` (missing `deviceid`), do
        // not merge two distinct devices on different hosts/IPs that merely share a default name
        // such as "Roku TV" or "Living Room".
        let a_id_is_name_fallback = a_id.eq_ignore_ascii_case(trim_txt_atom(&a.name));
        let b_id_is_name_fallback = b_id.eq_ignore_ascii_case(trim_txt_atom(&b.name));
        if !(a_id_is_name_fallback && b_id_is_name_fallback) || same_ip || same_host {
            return true;
        }
    }

    if same_ip && (same_port || same_pairing_id || same_name || same_host) {
        return true;
    }

    if same_host && (same_port || same_pairing_id) {
        return true;
    }

    false
}

fn select_preferred_id(primary: &str, secondary: &str) -> String {
    let p = normalize_device_id(primary);
    let s = normalize_device_id(secondary);
    if is_canonical_mac_id(&p) {
        p
    } else if is_canonical_mac_id(&s) {
        s
    } else if !is_placeholder_id(&p) {
        p
    } else if !is_placeholder_id(&s) {
        s
    } else if !p.is_empty() {
        p
    } else {
        s
    }
}

#[inline]
fn select_preferred_ip(primary: IpAddr, secondary: IpAddr) -> IpAddr {
    if ip_quality(primary) >= ip_quality(secondary) {
        primary
    } else {
        secondary
    }
}

#[inline]
fn select_preferred_same_kind_port(primary: u16, secondary: u16) -> u16 {
    if primary == DEFAULT_AIRPLAY_PORT {
        primary
    } else if secondary == DEFAULT_AIRPLAY_PORT {
        secondary
    } else if primary != 0 {
        primary
    } else {
        secondary
    }
}

fn select_preferred_name(primary: &str, secondary: &str) -> String {
    if !is_placeholder_name(primary) {
        primary.to_string()
    } else if !is_placeholder_name(secondary) {
        secondary.to_string()
    } else if !primary.trim().is_empty() {
        primary.to_string()
    } else {
        secondary.to_string()
    }
}

fn select_preferred_host_name(primary: &str, secondary: &str) -> String {
    if !is_placeholder_host_name(primary) {
        primary.to_string()
    } else if !is_placeholder_host_name(secondary) {
        secondary.to_string()
    } else if !primary.trim().is_empty() {
        primary.to_string()
    } else {
        secondary.to_string()
    }
}

fn merge_avahi_entry(
    existing_kind: &mut AvahiServiceKind,
    existing: &mut DiscoveredDevice,
    incoming_kind: AvahiServiceKind,
    incoming: &DiscoveredDevice,
) {
    let either_macos = existing.is_macos_receiver() || incoming.is_macos_receiver();

    match (*existing_kind, incoming_kind) {
        (AvahiServiceKind::PrimaryControl, AvahiServiceKind::AudioEndpoint) => {
            // Preserve `_airplay._tcp` primary control identity & endpoint across `merge_from`
            // so `_raop._tcp` (e.g. port 49152 / 5000 or an alternate audio name/host/IP)
            // never clobbers the authoritative control record, while still upgrading strictly
            // lower-quality IPs or placeholder names/hosts.
            let preferred_id = select_preferred_id(&existing.id, &incoming.id);
            let preferred_ip = select_preferred_ip(existing.ip, incoming.ip);
            let preferred_port = if existing.port != 0 {
                existing.port
            } else {
                incoming.port
            };
            let preferred_name = select_preferred_name(&existing.name, &incoming.name);
            let preferred_host_name =
                select_preferred_host_name(&existing.host_name, &incoming.host_name);

            existing.merge_from(incoming);

            existing.id = preferred_id;
            existing.ip = preferred_ip;
            existing.port = preferred_port;
            existing.name = preferred_name;
            existing.host_name = preferred_host_name;
        }
        (AvahiServiceKind::AudioEndpoint, AvahiServiceKind::PrimaryControl) => {
            *existing_kind = AvahiServiceKind::PrimaryControl;

            // `_airplay._tcp` carries the authoritative control port and display name/hostname.
            let preferred_id = select_preferred_id(&incoming.id, &existing.id);
            let preferred_ip = select_preferred_ip(incoming.ip, existing.ip);
            let preferred_port = if incoming.port != 0 {
                incoming.port
            } else {
                existing.port
            };
            let preferred_name = select_preferred_name(&incoming.name, &existing.name);
            let preferred_host_name =
                select_preferred_host_name(&incoming.host_name, &existing.host_name);

            existing.merge_from(incoming);

            existing.id = preferred_id;
            existing.ip = preferred_ip;
            existing.port = preferred_port;
            existing.name = preferred_name;
            existing.host_name = preferred_host_name;
        }
        _ => {
            let preferred_id = select_preferred_id(&existing.id, &incoming.id);
            let preferred_ip = select_preferred_ip(existing.ip, incoming.ip);
            let preferred_port = select_preferred_same_kind_port(existing.port, incoming.port);
            let preferred_name = select_preferred_name(&existing.name, &incoming.name);
            let preferred_host_name =
                select_preferred_host_name(&existing.host_name, &incoming.host_name);

            existing.merge_from(incoming);

            existing.id = preferred_id;
            existing.ip = preferred_ip;
            existing.port = preferred_port;
            existing.name = preferred_name;
            existing.host_name = preferred_host_name;
        }
    }

    // Never allow restoring a generic display name/host to mask a macOS label observed on the
    // merged counterpart when both records lacked an explicit model identifier.
    if either_macos && is_unknown_model(&existing.model) && !existing.is_macos_receiver() {
        existing.model = "macOS".to_string();
    }
}

fn merge_and_filter_avahi_records(records: Vec<ResolvedAvahiRecord>) -> Vec<DiscoveredDevice> {
    let mut parsed: Vec<(AvahiServiceKind, DiscoveredDevice)> = records
        .iter()
        .filter_map(|rec| resolved_record_to_device(rec).map(|dev| (rec.service_kind, dev)))
        .collect();

    // Process `_airplay._tcp` before `_raop._tcp`, and within each kind prefer higher-quality IPs,
    // canonical MAC IDs, and standard port 7000 so multi-interface merges are deterministic.
    parsed.sort_by_key(|(kind, dev)| {
        let kind_rank = match kind {
            AvahiServiceKind::PrimaryControl => 0u8,
            AvahiServiceKind::AudioEndpoint => 1u8,
        };
        let ip_rank = u8::MAX - ip_quality(dev.ip);
        let mac_rank = u8::from(!is_canonical_mac_id(&dev.id));
        let port_rank = u8::from(dev.port != DEFAULT_AIRPLAY_PORT);
        (kind_rank, ip_rank, mac_rank, port_rank)
    });

    let mut merged: Vec<(AvahiServiceKind, DiscoveredDevice)> = Vec::new();
    for (kind, dev) in parsed {
        if let Some((existing_kind, existing_dev)) = merged
            .iter_mut()
            .find(|(_, existing)| devices_represent_same_receiver(existing, &dev))
        {
            merge_avahi_entry(existing_kind, existing_dev, kind, &dev);
        } else {
            merged.push((kind, dev));
        }
    }

    let mut devices: Vec<DiscoveredDevice> = merged
        .into_iter()
        .map(|(_, dev)| dev)
        .filter(|dev| !dev.is_macos_receiver())
        .collect();

    devices.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.ip.to_string().cmp(&b.ip.to_string()))
            .then_with(|| a.port.cmp(&b.port))
    });

    devices
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use throwbeam_core::discovery::ReceiverKind;
    use throwbeam_core::DiscoverySource;

    fn txt_bytes(entries: &[&str]) -> Vec<Vec<u8>> {
        entries.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn test_parse_avahi_txt_bytes_and_device_conversion() {
        let mut raw = txt_bytes(&[
            "",
            "DeviceID = aa:bb:cc:dd:ee:01",
            "deviceid=AA:BB:CC:DD:EE:FF", // duplicate key must not override first occurrence
            "FEATURES=0x4A7FDFD5,0x3C177FDE",
            "flags=0x100644",
            "model=AppleTV11,1",
            "pk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "pi=11111111-2222-4333-8444-555555555555",
            "srcvers=1005.13.2",
            "osvers=27.2.1",
            "flagonly",
        ]);
        raw.push(vec![0x6e, 0x6f, 0x74, 0x65, 0x3d, 0xff, 0xfe]); // non-UTF-8 value

        let map = parse_avahi_txt_bytes(&raw);
        assert_eq!(
            map.get("deviceid").map(String::as_str),
            Some("aa:bb:cc:dd:ee:01")
        );
        assert_eq!(map.get("flagonly").map(String::as_str), Some(""));
        assert!(map.contains_key("note"));

        let rec = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Living Room".to_string(),
            host_name: "Living-Room.local.".to_string(),
            address: "192.0.2.50".to_string(),
            port: 7000,
            txt_raw: raw,
        };

        let dev = resolved_record_to_device(&rec).expect("parse valid Avahi record");
        assert_eq!(dev.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(dev.name, "Living Room");
        assert_eq!(dev.host_name, "Living-Room.local");
        assert_eq!(dev.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(dev.port, 7000);
        assert_eq!(dev.model, "AppleTV11,1");
        assert_eq!(dev.features.bits(), 0x3C17_7FDE_4A7F_DFD5);
        assert_eq!(dev.status_flags.bits(), 0x10_0644);
        assert!(dev.can_screen_mirror());
        assert!(dev.supports_coreutils_pairing());
        assert!(dev.is_supported_screen_receiver());
        assert!(!dev.is_macos_receiver());
        assert_eq!(
            dev.public_key_hex.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            dev.pairing_id.as_deref(),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert_eq!(dev.source_version.as_deref(), Some("1005.13.2"));
        assert_eq!(dev.discovery_source, DiscoverySource::MdnsMulticast);
    }

    #[test]
    fn test_merge_display_and_raop_records_preserves_control_port_and_combines_fields() {
        let display_rec = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.50".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=aa:bb:cc:dd:ee:01",
                "features=0x00000080,0x00000040", // screen mirroring + coreutils pairing
                "flags=0x0008",
                "pi=11111111-2222-4333-8444-555555555555",
            ]),
        };

        let raop_rec = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE01@Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.50".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&[
                "am=AppleTV11,1",
                "ft=0x00040200,0x00000200", // audio + ALAC + PTP
                "sf=0x0200",
                "vs=1005.13.2",
                "pk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ]),
        };

        // Order A: _raop._tcp first, _airplay._tcp second
        let merged_a = merge_and_filter_avahi_records(vec![raop_rec.clone(), display_rec.clone()]);
        assert_eq!(merged_a.len(), 1);
        let dev = &merged_a[0];
        assert_eq!(dev.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(dev.name, "Living Room");
        assert_eq!(dev.port, 7000);
        assert_eq!(dev.model, "AppleTV11,1");
        assert_eq!(dev.features.bits(), 0x0000_0240_0004_0280);
        assert_eq!(dev.status_flags.bits(), 0x0208);
        assert!(dev.can_screen_mirror());
        assert!(dev.requires_pairing());
        assert_eq!(dev.source_version.as_deref(), Some("1005.13.2"));
        assert!(dev.public_key_hex.is_some());
        assert!(dev.pairing_id.is_some());

        // Direct in-place merge order test: AudioEndpoint existing + PrimaryControl incoming
        let mut raop_dev = resolved_record_to_device(&raop_rec).expect("raop device");
        let display_dev = resolved_record_to_device(&display_rec).expect("display device");
        let mut kind = AvahiServiceKind::AudioEndpoint;
        merge_avahi_entry(
            &mut kind,
            &mut raop_dev,
            AvahiServiceKind::PrimaryControl,
            &display_dev,
        );
        assert_eq!(kind, AvahiServiceKind::PrimaryControl);
        assert_eq!(raop_dev.port, 7000);
        assert_eq!(raop_dev.model, "AppleTV11,1");
        assert_eq!(raop_dev.features.bits(), 0x0000_0240_0004_0280);
    }

    #[test]
    fn test_raop_high_ephemeral_port_never_clobbers_primary_control_port_or_identity() {
        let display_rec = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.50".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:01",
                "features=0x00000080,0x00000040",
                "flags=0x0008",
            ]),
        };

        let raop_49152_rec = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE01@Living Room Audio".to_string(),
            host_name: "Living-Room-Audio.local".to_string(),
            address: "192.0.2.51".to_string(),
            port: 49152,
            txt_raw: txt_bytes(&[
                "am=AppleTV11,1",
                "ft=0x00040200,0x00000200",
                "sf=0x0200",
                "vs=1005.13.2",
            ]),
        };

        // PrimaryControl first, then AudioEndpoint on port 49152
        let merged =
            merge_and_filter_avahi_records(vec![display_rec.clone(), raop_49152_rec.clone()]);
        assert_eq!(merged.len(), 1);
        let dev = &merged[0];
        assert_eq!(dev.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(dev.name, "Living Room");
        assert_eq!(dev.host_name, "Living-Room.local");
        assert_eq!(dev.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(dev.port, 7000);
        assert_eq!(dev.model, "AppleTV11,1");
        assert_eq!(dev.source_version.as_deref(), Some("1005.13.2"));
        assert_eq!(dev.features.bits(), 0x0000_0240_0004_0280);
        assert_eq!(dev.status_flags.bits(), 0x0208);

        // Direct in-place merge: PrimaryControl existing + AudioEndpoint (port 49152) incoming
        let mut display_dev = resolved_record_to_device(&display_rec).expect("display device");
        let raop_dev = resolved_record_to_device(&raop_49152_rec).expect("raop device");
        let mut kind = AvahiServiceKind::PrimaryControl;
        merge_avahi_entry(
            &mut kind,
            &mut display_dev,
            AvahiServiceKind::AudioEndpoint,
            &raop_dev,
        );
        assert_eq!(kind, AvahiServiceKind::PrimaryControl);
        assert_eq!(display_dev.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(display_dev.name, "Living Room");
        assert_eq!(display_dev.host_name, "Living-Room.local");
        assert_eq!(display_dev.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(display_dev.port, 7000);
        assert_eq!(display_dev.model, "AppleTV11,1");
        assert_eq!(display_dev.source_version.as_deref(), Some("1005.13.2"));
    }

    #[test]
    fn test_merge_missing_deviceid_on_primary_with_raop_mac_and_distinct_devices() {
        let primary_no_id = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Studio TV".to_string(),
            host_name: "Studio-TV.local".to_string(),
            address: "192.0.2.55".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&["features=0x4A7FDFD5,0x3C177FDE", "model=AppleTV14,1"]),
        };
        let raop_with_mac = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCC112233@Studio TV".to_string(),
            host_name: "Studio-TV.local".to_string(),
            address: "192.0.2.55".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&["vs=1005.13.2"]),
        };
        let second_tv = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Bedroom TV".to_string(),
            host_name: "Bedroom-TV.local".to_string(),
            address: "192.0.2.56".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=11:22:33:44:55:66",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=LG webOS TV",
            ]),
        };
        let invalid_ip = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Broken".to_string(),
            host_name: "Broken.local".to_string(),
            address: "not-an-ip".to_string(),
            port: 7000,
            txt_raw: Vec::new(),
        };

        let merged = merge_and_filter_avahi_records(vec![
            primary_no_id,
            raop_with_mac,
            second_tv,
            invalid_ip,
        ]);
        assert_eq!(merged.len(), 2);
        // Sorted alphabetically by name: Bedroom TV, Studio TV
        assert_eq!(merged[0].name, "Bedroom TV");
        assert_eq!(merged[0].id, "11:22:33:44:55:66");

        assert_eq!(merged[1].name, "Studio TV");
        assert_eq!(merged[1].id, "AA:BB:CC:11:22:33");
        assert_eq!(merged[1].port, 7000);
        assert_eq!(merged[1].model, "AppleTV14,1");
        assert_eq!(merged[1].source_version.as_deref(), Some("1005.13.2"));
    }

    #[test]
    fn test_macos_receivers_filtered_after_merging_raop_and_display_records() {
        // MacBook whose `_airplay._tcp` omits `model`, while `_raop._tcp` supplies `am=Mac14,2`.
        let mac_display = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Workstation".to_string(),
            host_name: "Workstation.local".to_string(),
            address: "192.0.2.62".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:02",
                "features=0x4A7FDFD5,0x38176FDE",
            ]),
        };
        let mac_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE02@Workstation".to_string(),
            host_name: "Workstation.local".to_string(),
            address: "192.0.2.62".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&["am=Mac14,2"]),
        };
        let intel_mac = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Office Laptop".to_string(),
            host_name: "Office-Laptop.local".to_string(),
            address: "192.0.2.63".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=CC:DD:EE:11:22:33",
                "model=MacBookPro16,1",
                "features=0x4A7FDFD5,0x38176FDE",
            ]),
        };
        let apple_tv = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.50".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:01",
                "model=AppleTV11,1",
                "features=0x4A7FDFD5,0x3C177FDE",
            ]),
        };
        let speaker = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "445566778899@Kitchen Speaker".to_string(),
            host_name: "Kitchen-Speaker.local".to_string(),
            address: "192.0.2.58".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&["am=AudioAccessory5,1", "ft=0x00040200"]),
        };

        let devices = merge_and_filter_avahi_records(vec![
            mac_display,
            mac_raop,
            intel_mac,
            apple_tv,
            speaker,
        ]);

        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].name, "Kitchen Speaker");
        assert!(!devices[0].is_macos_receiver());
        assert_eq!(devices[0].receiver_kind(), ReceiverKind::AudioOnly);
        assert_eq!(devices[1].name, "Living Room");
        assert_eq!(devices[1].model, "AppleTV11,1");
        assert!(devices[1].is_supported_screen_receiver());
        assert_eq!(devices[1].receiver_kind(), ReceiverKind::DisplayAndAudio);
    }

    #[test]
    fn test_homepod_and_sonos_audio_only_speaker_discovery_and_merge_dedup() {
        // HomePod mini advertising BOTH `_airplay._tcp` (port 7000) and `_raop._tcp` (port 5000)
        // with AUDIO/ALAC/Buffered/PTP/CoreUtils/Transient bits set and SCREEN_MIRRORING clear.
        let homepod_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Kitchen HomePod".to_string(),
            host_name: "Kitchen-HomePod.local.".to_string(),
            address: "192.0.2.70".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=aa-bb-cc-dd-ee-11",
                "features=0x445F8A00,0x1C340",
                "flags=0x4",
                "model=AudioAccessory5,1",
                "srcvers=366.0",
            ]),
        };
        let homepod_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE11@Kitchen HomePod".to_string(),
            host_name: "Kitchen-HomePod.local.".to_string(),
            address: "192.0.2.70".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&[
                "am=AudioAccessory5,1",
                "cn=0,1,2,3",
                "ch=2",
                "sr=44100",
                "ss=16",
                "ft=0x445F8A00,0x1C340",
                "sf=0x4",
                "vs=366.0",
            ]),
        };

        // Sonos speaker discovered via `_raop._tcp` ONLY with RAOP codec TXT (`cn=0,1,2,3`, no `ft`).
        let sonos_raop_only = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE22@Office Sonos".to_string(),
            host_name: "Office-Sonos.local".to_string(),
            address: "192.0.2.71".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&[
                "am=Sonos One",
                "cn=0,1,2,3",
                "ch=2",
                "sr=44100",
                "ss=16",
                "vs=366.0",
            ]),
        };

        // Minimal `_raop._tcp`-only AirPlay 2 AVR omitting `ft`, `cn`, and `ch`/`sr`/`ss`.
        let minimal_avr_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE33@Denon AVR".to_string(),
            host_name: "Denon-AVR.local".to_string(),
            address: "192.0.2.72".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&["am=Denon AVR-X2700H", "tp=UDP", "vn=65537", "vs=366.0"]),
        };

        // Apple TV (`DisplayAndAudio`) alongside the audio-only speakers.
        let apple_tv = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Living Room TV".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.73".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:44",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV11,1",
            ]),
        };
        let apple_tv_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE44@Living Room TV".to_string(),
            host_name: "Living-Room.local".to_string(),
            address: "192.0.2.73".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&["am=AppleTV11,1", "cn=0,1", "vs=1005.13.2"]),
        };

        // Feed `_raop._tcp` BEFORE `_airplay._tcp` to confirm merge order never downgrades port 7000.
        let devices = merge_and_filter_avahi_records(vec![
            homepod_raop,
            homepod_airplay,
            sonos_raop_only,
            minimal_avr_raop,
            apple_tv_raop,
            apple_tv,
        ]);

        assert_eq!(devices.len(), 4);

        // Alphabetical order: Denon AVR, Kitchen HomePod, Living Room TV, Office Sonos
        let avr = &devices[0];
        assert_eq!(avr.name, "Denon AVR");
        assert_eq!(avr.id, "AA:BB:CC:DD:EE:33");
        assert_eq!(avr.port, 5000);
        assert_eq!(avr.receiver_kind(), ReceiverKind::AudioOnly);
        assert!(avr.is_audio_only());
        assert!(avr.supports_audio_streaming());
        assert!(!avr.supports_video_mirroring());
        assert!(avr.is_supported_receiver());

        let homepod = &devices[1];
        assert_eq!(homepod.name, "Kitchen HomePod");
        assert_eq!(homepod.id, "AA:BB:CC:DD:EE:11");
        assert_eq!(
            homepod.port, 7000,
            "HomePod AirPlay 2 port 7000 must not be downgraded to RAOP port 5000"
        );
        assert_eq!(homepod.model, "AudioAccessory5,1");
        assert_eq!(homepod.receiver_kind(), ReceiverKind::AudioOnly);
        assert!(homepod.is_audio_only());
        assert!(!homepod.can_screen_mirror());
        assert!(!homepod.is_supported_screen_receiver());
        assert!(homepod.is_supported_audio_receiver());
        assert!(homepod.is_supported_receiver());
        assert!(homepod.features.supports_audio());
        assert!(homepod.features.supports_alac());
        assert!(homepod.features.supports_buffered_audio());
        assert!(homepod.features.supports_ptp());
        assert!(homepod.features.supports_transient_pairing());

        let tv = &devices[2];
        assert_eq!(tv.name, "Living Room TV");
        assert_eq!(tv.id, "AA:BB:CC:DD:EE:44");
        assert_eq!(tv.port, 7000);
        assert_eq!(tv.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(tv.is_supported_screen_receiver());
        assert_eq!(tv.source_version.as_deref(), Some("1005.13.2"));

        let sonos = &devices[3];
        assert_eq!(sonos.name, "Office Sonos");
        assert_eq!(sonos.id, "AA:BB:CC:DD:EE:22");
        assert_eq!(sonos.port, 5000);
        assert_eq!(sonos.model, "Sonos One");
        assert_eq!(sonos.receiver_kind(), ReceiverKind::AudioOnly);
        assert!(sonos.is_audio_only());
        assert!(sonos.features.supports_audio());
        assert!(sonos.features.supports_alac());
        assert!(sonos.features.supports_aac_eld());
        assert!(sonos.is_supported_receiver());
    }

    #[test]
    fn test_third_party_tv_txt_quirks_samsung_lg_roku_sony() {
        // 1. Samsung Tizen TV: trailing NUL bytes, empty duplicate `model=` before real `model`,
        //    placeholder `deviceid=00:00:00:00:00:00`, raw 32-byte binary `pk`, plus `_raop._tcp`
        //    on ephemeral port 49152 with slightly different name but same IP & hostname.
        let raw_pk_bytes = [0xABu8; 32];
        let mut samsung_txt: Vec<Vec<u8>> = vec![
            b"deviceid=00:00:00:00:00:00\0".to_vec(),
            b"features=0x7F8AD0,0xBC356F0\0".to_vec(),
            b"flags=0x244\0".to_vec(),
            b"model=".to_vec(),
            b"model=QN65Q80TAFXZA\0".to_vec(),
            b"manufacturer=Samsung\0".to_vec(),
        ];
        let mut pk_entry = b"pk=".to_vec();
        pk_entry.extend_from_slice(&raw_pk_bytes);
        samsung_txt.push(pk_entry);

        let samsung_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "[TV] Samsung Q80".to_string(),
            host_name: "Samsung-Q80.local.".to_string(),
            address: "192.0.2.81\0".to_string(),
            port: 7000,
            txt_raw: samsung_txt,
        };
        let samsung_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE81@Samsung Q80".to_string(),
            host_name: "samsung-q80.local".to_string(),
            address: "192.0.2.81".to_string(),
            port: 49152,
            txt_raw: txt_bytes(&["am=QN65Q80TAFXZA", "vs=377.25.06", "cn=0,1,2,3"]),
        };

        // 2. Roku TV: quoted trailing-comma `features`, `macAddress` + `modelName` + `sourceVersion`
        //    aliases, no PTP bit.
        let roku_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Roku Ultra".to_string(),
            host_name: "Roku-Ultra.local".to_string(),
            address: "192.0.2.82".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "macAddress=aa-bb-cc-dd-ee-82",
                "features=\"0x5A7FFFF7,\"",
                "flags=\"0x244\"",
                "modelName=Roku Ultra 4800X",
                "sourceVersion=366.0",
            ]),
        };

        // 3. LG webOS TV: zero-padded split `features`, wide 64-bit `flags`, literal `@` in name.
        let lg_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "LG OLED @ Den".to_string(),
            host_name: "LGwebOSTV.local".to_string(),
            address: "192.0.2.83".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:83",
                "features=0x000000004A7FDFD5, 0x000000000001C140",
                "flags=0x100000244",
                "model=OLED65C3PUA",
                "srcvers=377.40.00",
            ]),
        };

        // 4. Sony Bravia: dual-MAC across `_airplay._tcp` and `_raop._tcp` on the same IP sharing
        //    a `pi` pairing UUID, plus malformed `features` recovered via `ft`.
        let sony_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Sony Bravia".to_string(),
            host_name: "BRAVIA-4K.local".to_string(),
            address: "192.0.2.84".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:84",
                "pi=99999999-8888-4777-8666-555555555555",
                "features=not-hex",
                "ft=0x5A7FFFF7,0x1E",
                "flags=0x44",
                "model=XR-65A80J",
            ]),
        };
        let sony_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE85@Sony Bravia".to_string(),
            host_name: "BRAVIA-4K.local".to_string(),
            address: "192.0.2.84".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&[
                "pi=99999999-8888-4777-8666-555555555555",
                "am=XR-65A80J",
                "vs=377.40.00",
            ]),
        };

        let devices = merge_and_filter_avahi_records(vec![
            samsung_raop,
            samsung_airplay,
            roku_airplay,
            lg_airplay,
            sony_raop,
            sony_airplay,
        ]);

        assert_eq!(devices.len(), 4);

        // Alphabetical: [TV] Samsung Q80, LG OLED @ Den, Roku Ultra, Sony Bravia
        let samsung = &devices[0];
        assert_eq!(samsung.name, "[TV] Samsung Q80");
        assert_eq!(samsung.id, "AA:BB:CC:DD:EE:81");
        assert_eq!(samsung.port, 7000);
        assert_eq!(samsung.model, "QN65Q80TAFXZA");
        assert_eq!(samsung.source_version.as_deref(), Some("377.25.06"));
        assert_eq!(
            samsung.public_key_hex.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(samsung.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(samsung.requires_pairing());

        let lg = &devices[1];
        assert_eq!(
            lg.name, "LG OLED @ Den",
            "literal `@` in `_airplay._tcp` instance name must not be truncated as RAOP prefix"
        );
        assert_eq!(lg.id, "AA:BB:CC:DD:EE:83");
        assert_eq!(lg.model, "OLED65C3PUA");
        assert_eq!(lg.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(!lg.features.supports_ptp());
        assert!(lg.requires_pairing());

        let roku = &devices[2];
        assert_eq!(roku.name, "Roku Ultra");
        assert_eq!(roku.id, "AA:BB:CC:DD:EE:82");
        assert_eq!(roku.model, "Roku Ultra 4800X");
        assert_eq!(roku.source_version.as_deref(), Some("366.0"));
        assert_eq!(roku.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(!roku.features.supports_ptp());
        assert!(roku.requires_pairing());

        let sony = &devices[3];
        assert_eq!(sony.name, "Sony Bravia");
        assert_eq!(sony.id, "AA:BB:CC:DD:EE:84");
        assert_eq!(sony.port, 7000);
        assert_eq!(sony.model, "XR-65A80J");
        assert_eq!(sony.source_version.as_deref(), Some("377.40.00"));
        assert_eq!(sony.receiver_kind(), ReceiverKind::DisplayAndAudio);
    }

    #[test]
    fn test_distinct_placeholder_id_tvs_not_merged_and_multi_interface_ip_upgraded() {
        // Two distinct Roku TVs omitting `deviceid` (and using placeholder all-zero MAC) with the
        // same generic friendly name on different IPs/hosts MUST NOT be collapsed into one device.
        let roku_one = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Roku TV".to_string(),
            host_name: "Roku-TV-1.local".to_string(),
            address: "192.0.2.91".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=00:00:00:00:00:00",
                "features=0x5A7FFFF7,0x1E",
                "model=Roku TV",
            ]),
        };
        let roku_two = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Roku TV".to_string(),
            host_name: "Roku-TV-2.local".to_string(),
            address: "192.0.2.92".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=00:00:00:00:00:00",
                "features=0x5A7FFFF7,0x1E",
                "model=Roku TV",
            ]),
        };

        // Two distinct virtual speakers on the SAME IP with DIFFERENT canonical MACs stay separate.
        let virt_a = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEEA1@Desk Left".to_string(),
            host_name: "AudioBridge.local".to_string(),
            address: "192.0.2.95".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&["am=AirPlaySpeaker", "ft=0x445F8A00,0x1C340"]),
        };
        let virt_b = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEEA2@Desk Right".to_string(),
            host_name: "AudioBridge.local".to_string(),
            address: "192.0.2.95".to_string(),
            port: 7001,
            txt_raw: txt_bytes(&["am=AirPlaySpeaker", "ft=0x445F8A00,0x1C340"]),
        };

        // Same receiver seen on link-local IPv4 (169.254.1.2) on `_airplay._tcp` and routable
        // IPv4 (192.0.2.96) on `_raop._tcp` (plus duplicate `_airplay._tcp` on port 7000).
        let multi_if_link_local = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Patio Speaker".to_string(),
            host_name: "Patio-Speaker.local".to_string(),
            address: "169.254.1.2".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:96",
                "features=0x445F8A00,0x1C340",
                "model=AudioAccessory6,1",
            ]),
        };
        let multi_if_lan_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE96@Patio Speaker".to_string(),
            host_name: "Patio-Speaker.local".to_string(),
            address: "192.0.2.96".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&["am=AudioAccessory6,1", "cn=0,1,2,3"]),
        };

        let devices = merge_and_filter_avahi_records(vec![
            roku_one,
            roku_two,
            virt_a,
            virt_b,
            multi_if_link_local,
            multi_if_lan_raop,
        ]);

        assert_eq!(devices.len(), 5);
        assert_eq!(devices.iter().filter(|d| d.name == "Roku TV").count(), 2);

        let patio = devices
            .iter()
            .find(|d| d.id == "AA:BB:CC:DD:EE:96")
            .expect("Patio Speaker present");
        assert_eq!(
            patio.ip,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 96)),
            "routable LAN IPv4 must upgrade link-local 169.254.x.x"
        );
        assert_eq!(
            patio.port, 7000,
            "control port 7000 must be preserved when upgrading IP from RAOP"
        );
        assert_eq!(patio.receiver_kind(), ReceiverKind::AudioOnly);

        // Malformed RAOP instance with empty friendly name after `@` falls back to host stem,
        // and IPv6 link-local zone suffix `%eth0` parses cleanly without dropping the record.
        let empty_raop_name = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEE97@".to_string(),
            host_name: "Bath-Speaker.LOCAL.".to_string(),
            address: "fe80::1%eth0".to_string(),
            port: 5000,
            txt_raw: txt_bytes(&["am=Sonos Roam"]),
        };
        let parsed_fallback =
            resolved_record_to_device(&empty_raop_name).expect("parse fallback speaker");
        assert_eq!(parsed_fallback.id, "AA:BB:CC:DD:EE:97");
        assert_eq!(parsed_fallback.name, "Bath-Speaker");
        assert_eq!(parsed_fallback.receiver_kind(), ReceiverKind::AudioOnly);
    }

    #[test]
    fn test_macos_exclusion_covers_apple_silicon_osvers_nul_and_raop_label_only() {
        let apple_silicon = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Studio Mac".to_string(),
            host_name: "Studio-Mac.local".to_string(),
            address: "192.0.2.101".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:B1",
                "model=Mac15,12",
                "features=0x4A7FDFD5,0x38176FDE",
            ]),
        };
        let nul_mac_model = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Host".to_string(),
            host_name: "Host.local".to_string(),
            address: "192.0.2.102".to_string(),
            port: 7000,
            txt_raw: vec![
                b"deviceid=AA:BB:CC:DD:EE:B2\0".to_vec(),
                b"model=Mac\0".to_vec(),
                b"features=0x4A7FDFD5,0x38176FDE\0".to_vec(),
            ],
        };
        let osvers_mac = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Desk".to_string(),
            host_name: "Desk.local".to_string(),
            address: "192.0.2.103".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:B3",
                "osvers=macOS 15.2",
                "features=0x4A7FDFD5,0x38176FDE",
            ]),
        };
        // Generic `_airplay._tcp` without `model` merged with `_raop._tcp` carrying only a
        // MacBook label in its instance/host name (still without `am`).
        let label_only_airplay = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Desk Display".to_string(),
            host_name: "Desk-Display.local".to_string(),
            address: "192.0.2.104".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:B4",
                "features=0x4A7FDFD5,0x38176FDE",
            ]),
        };
        let label_only_raop = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::AudioEndpoint,
            instance_name: "AABBCCDDEEB4@MacBook Pro".to_string(),
            host_name: "MacBook-Pro.local".to_string(),
            address: "192.0.2.104".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&["cn=0,1"]),
        };
        // Non-Mac Apple TV whose friendly name mentions "MacBook" must NOT be falsely excluded
        // because its explicit `model=AppleTV11,1` is not macOS.
        let apple_tv_named_macbook_room = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "MacBook Room".to_string(),
            host_name: "MacBook-Room.local".to_string(),
            address: "192.0.2.105".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:B5",
                "model=AppleTV11,1",
                "features=0x4A7FDFD5,0x3C177FDE",
            ]),
        };
        let studio_homepod = ResolvedAvahiRecord {
            service_kind: AvahiServiceKind::PrimaryControl,
            instance_name: "Studio HomePod".to_string(),
            host_name: "Studio-HomePod.local".to_string(),
            address: "192.0.2.106".to_string(),
            port: 7000,
            txt_raw: txt_bytes(&[
                "deviceid=AA:BB:CC:DD:EE:B6",
                "model=AudioAccessory5,1",
                "features=0x445F8A00,0x1C340",
            ]),
        };

        let devices = merge_and_filter_avahi_records(vec![
            apple_silicon,
            nul_mac_model,
            osvers_mac,
            label_only_airplay,
            label_only_raop,
            apple_tv_named_macbook_room,
            studio_homepod,
        ]);

        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].name, "MacBook Room");
        assert_eq!(devices[0].receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert_eq!(devices[1].name, "Studio HomePod");
        assert_eq!(devices[1].receiver_kind(), ReceiverKind::AudioOnly);
    }

    #[tokio::test]
    async fn test_discover_avahi_receivers_zero_timeout_returns_err_cleanly() {
        let res = discover_avahi_receivers(Duration::ZERO).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_live_avahi_dbus_smoke() {
        let start = std::time::Instant::now();
        match discover_avahi_receivers(Duration::from_secs(2)).await {
            Ok(devices) => {
                let elapsed = start.elapsed();
                eprintln!(
                    "[avahi smoke] discovered {} receiver(s) in {} ms",
                    devices.len(),
                    elapsed.as_millis()
                );
                for dev in &devices {
                    assert!(!dev.id.is_empty());
                    assert!(!dev.name.is_empty());
                    assert!(dev.port > 0);
                    assert!(!dev.is_macos_receiver());
                    eprintln!(
                        "  - {} ({}, id={}, {}:{}, kind={}, screen={})",
                        dev.name,
                        dev.model,
                        dev.id,
                        dev.ip,
                        dev.port,
                        dev.receiver_kind().label(),
                        dev.is_supported_screen_receiver()
                    );
                }
            }
            Err(err) => {
                // Gracefully skip in sandboxes or CI hosts where system D-Bus / avahi-daemon is absent.
                eprintln!("[avahi smoke] skipped (Avahi D-Bus unavailable): {err}");
            }
        }
    }
}
