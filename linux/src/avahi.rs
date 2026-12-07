// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux `avahi-daemon` D-Bus fast-path wireless display discovery.
//!
//! Queries the system `org.freedesktop.Avahi` daemon over D-Bus (reusing `ashpd::zbus`)
//! for `_airplay._tcp` and `_raop._tcp` IPv4 advertisements in `.local`. This bypasses
//! host firewall issues with ephemeral-port mDNS replies and completes in tens of
//! milliseconds from Avahi's live mDNS cache.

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
use throwbeam_core::{CoreError, DiscoveredDevice};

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

/// Discovers wireless display receivers on the local network using the Linux `avahi-daemon`
/// system D-Bus service (`org.freedesktop.Avahi`).
///
/// Browses both `_airplay._tcp` and `_raop._tcp` over IPv4 (`IF_UNSPEC`, `PROTO_INET`, `"local"`),
/// resolves each discovered service via `ResolveService`, merges `_airplay._tcp` and `_raop._tcp`
/// advertisements for the same receiver, and filters out macOS hosts.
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
                        if seen_keys.len() < MAX_DISCOVERED_SERVICES
                            && seen_keys.insert(key.clone())
                        {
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

/// Decodes Avahi `aay` TXT byte arrays into a lowercased key-value map following RFC 6763 §6.4
/// (first value for a repeated key wins; non-UTF-8 bytes are converted lossily).
fn parse_avahi_txt_bytes(txt_raw: &[Vec<u8>]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in txt_raw {
        if raw.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(raw);
        if let Some((k, v)) = text.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if !key.is_empty() {
                map.entry(key).or_insert_with(|| v.trim().to_string());
            }
        } else {
            let key = text.trim().to_ascii_lowercase();
            if !key.is_empty() {
                map.entry(key).or_insert_with(String::new);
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
    let bytes = id.as_bytes();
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
    true
}

fn normalize_device_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if (sep == b':' || sep == b'-')
            && trimmed
                .split(sep as char)
                .filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
                .count()
                == 6
        {
            return trimmed
                .split(sep as char)
                .map(str::to_ascii_uppercase)
                .collect::<Vec<_>>()
                .join(":");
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

fn resolved_record_to_device(rec: &ResolvedAvahiRecord) -> Option<DiscoveredDevice> {
    let ip = rec.address.trim().parse::<IpAddr>().ok()?;
    let txt_map = parse_avahi_txt_bytes(&rec.txt_raw);
    let txt_entries = txt_map_to_entries(&txt_map);
    let host_opt = {
        let trimmed = rec.host_name.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };

    let mut dev =
        DiscoveredDevice::from_txt(&rec.instance_name, host_opt, ip, rec.port, &txt_entries);
    dev.id = normalize_device_id(&dev.id);
    Some(dev)
}

fn devices_represent_same_receiver(a: &DiscoveredDevice, b: &DiscoveredDevice) -> bool {
    let a_id = normalize_device_id(&a.id);
    let b_id = normalize_device_id(&b.id);
    let a_is_mac = is_canonical_mac_id(&a_id);
    let b_is_mac = is_canonical_mac_id(&b_id);

    if a_is_mac && b_is_mac {
        return a_id == b_id;
    }
    if !a_id.is_empty() && a_id.eq_ignore_ascii_case(&b_id) {
        return true;
    }
    if a.ip == b.ip && a.port == b.port {
        return true;
    }
    if a.ip == b.ip
        && !a.name.trim().is_empty()
        && a.name.trim().eq_ignore_ascii_case(b.name.trim())
    {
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
    } else if !p.is_empty() {
        p
    } else {
        s
    }
}

fn merge_avahi_entry(
    existing_kind: &mut AvahiServiceKind,
    existing: &mut DiscoveredDevice,
    incoming_kind: AvahiServiceKind,
    incoming: &DiscoveredDevice,
) {
    match (*existing_kind, incoming_kind) {
        (AvahiServiceKind::PrimaryControl, AvahiServiceKind::AudioEndpoint) => {
            // Preserve `_airplay._tcp` primary control identity & endpoint across `merge_from`
            // so `_raop._tcp` (e.g. port 49152 / 5000 or an alternate audio name/host/IP)
            // never clobbers the authoritative control record.
            let preferred_id = select_preferred_id(&existing.id, &incoming.id);
            let preferred_ip = if !existing.ip.is_unspecified() {
                existing.ip
            } else {
                incoming.ip
            };
            let preferred_port = if existing.port != 0 {
                existing.port
            } else {
                incoming.port
            };
            let preferred_name = if !existing.name.trim().is_empty() {
                existing.name.clone()
            } else {
                incoming.name.clone()
            };
            let preferred_host_name = if !existing.host_name.trim().is_empty() {
                existing.host_name.clone()
            } else {
                incoming.host_name.clone()
            };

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
            let preferred_ip = if !incoming.ip.is_unspecified() {
                incoming.ip
            } else {
                existing.ip
            };
            let preferred_port = if incoming.port != 0 {
                incoming.port
            } else {
                existing.port
            };
            let preferred_name = if !incoming.name.trim().is_empty() {
                incoming.name.clone()
            } else {
                existing.name.clone()
            };
            let preferred_host_name = if !incoming.host_name.trim().is_empty() {
                incoming.host_name.clone()
            } else {
                existing.host_name.clone()
            };

            existing.merge_from(incoming);

            existing.id = preferred_id;
            existing.ip = preferred_ip;
            existing.port = preferred_port;
            existing.name = preferred_name;
            existing.host_name = preferred_host_name;
        }
        _ => {
            let preferred_id = select_preferred_id(&existing.id, &incoming.id);
            existing.merge_from(incoming);
            existing.id = preferred_id;
        }
    }
}

fn merge_and_filter_avahi_records(records: Vec<ResolvedAvahiRecord>) -> Vec<DiscoveredDevice> {
    let mut parsed: Vec<(AvahiServiceKind, DiscoveredDevice)> = records
        .iter()
        .filter_map(|rec| resolved_record_to_device(rec).map(|dev| (rec.service_kind, dev)))
        .collect();

    // Process `_airplay._tcp` before `_raop._tcp` so primary control attributes establish the base.
    parsed.sort_by_key(|(kind, _)| match kind {
        AvahiServiceKind::PrimaryControl => 0u8,
        AvahiServiceKind::AudioEndpoint => 1u8,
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
        assert_eq!(devices[1].name, "Living Room");
        assert_eq!(devices[1].model, "AppleTV11,1");
        assert!(devices[1].is_supported_screen_receiver());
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
                        "  - {} ({}, id={}, {}:{}, screen={})",
                        dev.name,
                        dev.model,
                        dev.id,
                        dev.ip,
                        dev.port,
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
