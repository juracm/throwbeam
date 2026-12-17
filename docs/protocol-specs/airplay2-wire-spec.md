# AirPlay 2 (`tvOS 27.2`) Clean-Room Wire Protocol Specification

**Status:** Hardware-Verified against Apple TV 4K (`AppleTV11,1` / `tvOS 27.2`) and AirPlay 2 Smart TVs  
**Clean-Room Reference Source:** Clean-room protocol specification verified against hardware AirPlay 2 receivers  
**Scope:** Discovery (`_airplay._tcp`, `_raop._tcp`, Linux Avahi D-Bus fast path, Direct-IP `GET /info`), HomeKit HAP SRP-6a Pair-Setup & X25519 Pair-Verify, HAP Encrypted Framing, Multi-Phase RTSP Control/Audio/Video Signaling, Outbound-Only Port-Override PTP Primary & Automatic Unprivileged NTP Fallback Clock Synchronization, `streamType = 110` 128-Byte Video Framing, `streamType = 96` ALAC/LPCM/RED/ChaCha20-Poly1305 Audio Framing, WMM Socket QoS, and Linux `/proc/net/wireless` Initial Resolution Selection.

---

## 1. Service Discovery & Capability Negotiation

### 1.1 Multicast DNS (`_airplay._tcp.local.` & `_raop._tcp.local.`) & Linux Avahi D-Bus Fast Path
AirPlay 2 receivers advertise two DNS-SD services over UDP multicast `224.0.0.251:5353` (IPv4):
- Primary Screen & Control service: `_airplay._tcp.local.` (default TCP port `7000`)
- Legacy / Audio companion service: `_raop._tcp.local.` (instance name format: `<12-hex-MAC>@<Friendly Name>`)

ThrowBeam discovers IPv4 receivers via two UFW-resilient concurrent paths (IPv6 mDNS is not implemented):
1. **Shared `0.0.0.0:5353` Multi-Interface `QM` IPv4 mDNS (`core/src/discovery.rs`):** Binds `0.0.0.0:5353` with `SO_REUSEADDR = 1` (never `SO_REUSEPORT`, which fails cross-UID against `avahi-daemon`), falling back to ephemeral `0.0.0.0:0` only on bind error; enumerates active IPv4 multicast interfaces, joins `224.0.0.251`, and sends standard `QM` queries.
2. **Linux `org.freedesktop.Avahi` D-Bus Fast Path (`linux/src/avahi.rs`):** Browses `_airplay._tcp` and `_raop._tcp` over IPv4 (`IF_UNSPEC`, `PROTO_INET`, `"local"`) via the system `avahi-daemon` D-Bus interface, resolving cached receivers in tens of milliseconds without triggering host UFW blocks on ephemeral UDP ports.

When both services are discovered for the same hardware MAC (`deviceid`), attributes are merged by canonical device ID (`XX:XX:XX:XX:XX:XX`). macOS AirPlay Receiver hosts are automatically excluded from selectable targets (`DiscoveredDevice::is_macos_receiver()`). Audio-only AirPlay 2 speakers (where `FeatureAudio` is set and `FeatureScreen` bit `7` is clear) are classified and retained alongside display receivers; see [v0.2-adaptive-audio-timing.md](v0.2-adaptive-audio-timing.md) §1.1.

#### TXT Record Attributes (`_airplay._tcp`)
| Key | Alias (`_raop._tcp`) | Format | Description |
| :--- | :--- | :--- | :--- |
| `deviceid` | Prefix before `@` in instance | `XX:XX:XX:XX:XX:XX` | Hardware MAC address uniquely identifying the receiver |
| `features` | `ft` | `0xLOW,0xHIGH`, `0xHEX64`, or decimal | 64-bit capability bitmask |
| `flags` | `sf` | `0xHEX32` or decimal | 32-bit receiver status flags |
| `model` | `am` | String (e.g., `AppleTV11,1`) | Hardware model identifier |
| `pk` | `pk` | 64 hex chars (32 bytes) | Receiver long-term Ed25519 public key |
| `pi` | `pi` | UUID string | Pairing identifier |
| `srcvers` | `vs` | String (e.g., `320.20`, `1005.13.2`) | AirPlay server protocol version |

### 1.2 64-Bit `features` Bitmask Encoding & Critical Bits
AirPlay 2 receivers commonly serialize the 64-bit `features` bitmask in TXT records as two comma-separated 32-bit hexadecimal words:
```text
features=0x4A7FDFD5,0x3C177FDE
```
- The **first** word (`0x4A7FDFD5`) is the **low 32 bits** (`bits 0..31`).
- The **second** word (`0x3C177FDE`) is the **high 32 bits** (`bits 32..63`).
- Combined 64-bit integer:
  $$\text{features}_{64} = (\text{high}_{32} \ll 32) \mid (\text{low}_{32} \mathbin{\&} \text{0xFFFFFFFF}) = \text{0x3C177FDE4A7FDFD5}$$
- Parsers MUST also accept single 64-bit hex strings (`0x3c177fde4a7fdfd5`) and 64-bit decimal strings (`4330070159449382869`), as returned in `GET /info` binary plists.

| Bit | Mask | Constant | Protocol Requirement |
| :--- | :--- | :--- | :--- |
| `0` | `1 << 0` | `FeatureVideo` | Video playback supported |
| `1` | `1 << 1` | `FeaturePhoto` | Photo caching/display supported |
| `2` | `1 << 2` | `FeatureVideoProtected` | FairPlay DRM video flag |
| `7` | `1 << 7` | `FeatureScreen` | **Mandatory for H.264/HEVC Screen Mirroring (`streamType = 110`)** |
| `9` | `1 << 9` | `FeatureAudio` | Audio streaming supported (`streamType = 96`) |
| `11` | `1 << 11` | `FeatureAudioRedundant` | RFC 2198 Redundant Audio (`PT = 97` / `0x61`) supported |
| `18` | `1 << 18` | `FeatureAudioALAC` | Apple Lossless (ALAC) 16-bit stereo 352-sample frames (`48 kHz` / `44.1 kHz`) |
| `19` | `1 << 19` | `FeatureAudioAAC_ELD` | AAC-ELD low-delay audio format |
| `38` | `1 << 38` | `FeatureSupportsCoreUtils` | **Mandatory HomeKit HAP CoreUtils SRP-6a + X25519 Pairing** |
| `41` | `1 << 41` | `FeatureSupportsPTP` | IEEE 1588 / AirPlay 2 PTP nanosecond timeline synchronization |
| `42` | `1 << 42` | `FeatureSupportsScreenMulti` | Multi-screen / HEVC screen stream extensions |

### 1.3 32-Bit `statusFlags` (`flags` / `sf`)
| Bit | Mask | Constant | Meaning |
| :--- | :--- | :--- | :--- |
| `2` | `1 << 2` | `FlagAudioCableAttached` | Receiver audio output attached |
| `3` | `1 << 3` | `FlagPINRequired` | Mandatory on-screen 4-digit PIN required |
| `9` | `1 << 9` | `FlagOneTimePairingRequired` | Mandatory first-time sender SRP-6a PIN pairing required |
| `10` | `1 << 10` | `FlagDeviceWasSetupForHK` | HomeKit setup active |
| `17` | `1 << 17` | `FlagReceiverSessionActive` | Active casting/mirroring session currently in progress |

### 1.4 Direct-IP Travel Mode (`GET /info` Unicast Fallback)
When hotel, dormitory, or enterprise Wi-Fi networks isolate multicast mDNS (`224.0.0.251:5353`), the sender probes the receiver directly over TCP port `7000`:
```http
GET /info RTSP/1.0\r\n
CSeq: 1\r\n
User-Agent: AirPlay/320.20\r\n
Content-Length: 0\r\n
\r\n
```
The receiver responds with `RTSP/1.0 200 OK` (or `HTTP/1.1 200 OK`) and `Content-Type: application/x-apple-binary-plist` (`bplist00` magic header). Key dictionary entries:
- `deviceID` (String): e.g. `"AA:BB:CC:DD:EE:FF"`
- `name` (String): e.g. `"Living Room"`
- `model` (String): e.g. `"AppleTV11,1"`
- `features` (UInt64 / Int64): 64-bit capability mask (e.g. `0x3c177fde4a7fdfd5`)
- `statusFlags` (UInt32 / Int64): 32-bit status flags (e.g. `0x100644`)
- `pk` (Data 32B or Hex String 64B): Receiver Ed25519 public key
- `sourceVersion` (String): e.g. `"1005.13.2"`
- `displays` (Array of Dicts): `[{"width": 1920, "height": 1080, "refreshRate": 60}]`

---

## 2. HomeKit HAP Pairing (`Pair-Setup` M1–M6 & `Pair-Verify` V1–V4)

All pairing endpoints use `Content-Type: application/pairing+tlv8`, `User-Agent: AirPlay/320.20`, and `X-Apple-HKP: 3` over a **single persistent TCP connection** (`Connection: keep-alive`).

### 2.1 TLV8 Wire Format & Tags
Values exceeding `255` bytes (such as the 384-byte SRP public key) are fragmented into contiguous 255-byte chunks sharing the same tag byte and coalesced upon decoding.

| Tag | Name | Description |
| :--- | :--- | :--- |
| `0x00` | `TLVMethod` | `0x00` = PairSetup, `0x01` = PairSetupWithAuth, `0x02` = PairVerify |
| `0x01` | `TLVIdentifier` | Client UUID or Accessory ID UTF-8 bytes |
| `0x02` | `TLVSalt` | 16-byte SRP salt $s$ |
| `0x03` | `TLVPublicKey` | 384-byte SRP key ($A$ or $B$) or 32-byte X25519/Ed25519 public key |
| `0x04` | `TLVProof` | 64-byte SRP proof ($M_1$ or $M_2$) |
| `0x05` | `TLVEncryptedData` | ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 authentication tag |
| `0x06` | `TLVState` | Handshake state (`1..6` for Pair-Setup, `1..4` for Pair-Verify) |
| `0x07` | `TLVError` | `0x01`=Unknown, `0x02`=Auth, `0x03`=Backoff, `0x04`=MaxPeers, `0x05`=MaxTries |
| `0x0A` | `TLVSignature` | 64-byte Ed25519 signature |
| `0x12` | `TLVAcl` | **Mandatory 26-byte OPACK ScreenCapture ACL Token** |

### 2.2 Interactive PIN Trigger & SRP-6a (`POST /pair-pin-start` & `POST /pair-setup`)
1. **Trigger On-Screen PIN:** Open persistent TCP connection to `<ip>:7000` and send `POST /pair-pin-start HTTP/1.1` (`Content-Length: 0`). The Apple TV displays a 4-digit PIN on the TV screen. Keep this exact TCP socket open while the user enters the PIN.
2. **M1 -> M2:** Send `POST /pair-setup` with `TLVState = 1, TLVMethod = 0`. Receiver replies with `TLVState = 2`, 16-byte `TLVSalt` ($s$), and 384-byte `TLVPublicKey` ($B$).
3. **RFC 5054 3072-Bit SRP-6a Math (Identity = `"Pair-Setup"`, Password = 4-digit PIN):**
   - Prime modulus $N$: RFC 5054 3072-bit prime (384 bytes big-endian), generator $g = 5$.
   - Multiplier $k = \text{SHA512}(\text{pad384}(N) \parallel \text{pad384}(g))$.
   - Scrambler $u = \text{SHA512}(\text{pad384}(A) \parallel \text{pad384}(B))$.
   - Private key $x = \text{SHA512}(s \parallel \text{SHA512}(\text{"Pair-Setup:"} \parallel \text{PIN}))$.
   - Verifier $v = g^x \bmod N$.
   - Premaster secret $S = ((B - k \cdot v) \bmod N)^{(a + u \cdot x)} \bmod N$.
   - Shared SRP session key $K = \text{SHA512}(\text{pad384}(S))$ (64 bytes).
   - **Apple HomeKit `M1` Proof Quirk:** When computing $H(N) \oplus H(g)$, $N$ is hashed as 384 padded bytes, whereas $g$ is hashed as a **single unpadded byte (`0x05`)**:
     $$M_1 = \text{SHA512}\big((\text{SHA512}(\text{pad384}(N)) \oplus \text{SHA512}(\text{0x05})) \parallel \text{SHA512}(\text{"Pair-Setup"}) \parallel s \parallel \text{pad384}(A) \parallel \text{pad384}(B) \parallel K\big)$$
   - Server proof $M_2 = \text{SHA512}(\text{pad384}(A) \parallel M_1 \parallel K)$.
4. **M3 -> M4:** Send `TLVState = 3, TLVPublicKey = pad384(A), TLVProof = M1`. Verify `M4` `TLVProof == M2`.
5. **M5 -> M6 (Long-Term Ed25519 Identity & Mandatory ScreenCapture OPACK ACL):**
   - Derive 32-byte keys from 64-byte SRP key $K$ via HKDF-SHA512:
     - `sessionKey`: Salt = `"Pair-Setup-Encrypt-Salt"`, Info = `"Pair-Setup-Encrypt-Info"`
     - `controllerSignKey`: Salt = `"Pair-Setup-Controller-Sign-Salt"`, Info = `"Pair-Setup-Controller-Sign-Info"`
     - `accessorySignKey`: Salt = `"Pair-Setup-Accessory-Sign-Salt"`, Info = `"Pair-Setup-Accessory-Sign-Info"`
   - Sign `controllerSignKey || clientUUID || clientEd25519Pub` with `clientEd25519Priv`.
   - Encode `M5` sub-TLV (`TLVIdentifier`, `TLVPublicKey`, `TLVSignature`). For HomeKit ACL-enforced receivers, include the 26-byte OPACK token for `{"com.apple.ScreenCapture": true}` under Tag `0x12` (`TLVAcl`):
     ```text
     \xe1\x57com.apple.ScreenCapture\x01
     ```
     *(Byte 0: `0xe1` 1-entry dict; Byte 1: `0x57` 23-byte string; Bytes 2..24: `"com.apple.ScreenCapture"`; Byte 25: `0x01` boolean `true`. Hardware note: on `tvOS 27.2` interactive `POST /pair-pin-start` sessions, omit `Tag 0x12` in `M5` or the Apple TV responds with `TLVError 0x07`.)*
   - Encrypt `M5` sub-TLV using ChaCha20-Poly1305 (`sessionKey`, 12-byte nonce `"\x00\x00\x00\x00PS-Msg05"`, empty AAD).
   - Decrypt `M6` `TLVEncryptedData` with nonce `"\x00\x00\x00\x00PS-Msg06"` and verify the receiver's Ed25519 signature over `accessorySignKey || accessoryID || accessoryEd25519Pub`.

### 2.3 Per-Session `Pair-Verify` (`POST /pair-verify` V1–V4) & HAP Control Framing
1. **V1 -> V2:** Generate ephemeral X25519 keypair (`clientPub`, `clientPriv`). Send `TLVState = 1, TLVPublicKey = clientPub`.
2. **V2 Verification:** Receive 32-byte `serverPub` and `TLVEncryptedData`. Compute 32-byte X25519 `sharedSecret`. Derive `verifyKey` via HKDF-SHA512 (`sharedSecret`, Salt = `"Pair-Verify-Encrypt-Salt"`, Info = `"Pair-Verify-Encrypt-Info"`). Decrypt sub-TLV with nonce `"\x00\x00\x00\x00PV-Msg02"` and verify receiver's Ed25519 signature over `serverPub || atvID || clientPub`.
3. **V3 -> V4:** Sign `clientPub || clientUUID || serverPub` with stored `clientLTSK`. Encrypt sub-TLV (`TLVIdentifier`, `TLVSignature`) with nonce `"\x00\x00\x00\x00PV-Msg03"` and send `TLVState = 3, TLVEncryptedData`.
4. **HAP Control Channel Upgrade:** Immediately after `V4` returns `TLVState = 4`, upgrade the **same TCP socket** to HAP ChaCha20-Poly1305 encrypted framing:
   - Outbound `writeKey` = HKDF-SHA512(`sharedSecret`, Salt = `"Control-Salt"`, Info = `"Control-Write-Encryption-Key"`)
   - Inbound `readKey` = HKDF-SHA512(`sharedSecret`, Salt = `"Control-Salt"`, Info = `"Control-Read-Encryption-Key"`)
   - **Frame layout (max 1024 plaintext bytes per frame):**
     ```text
     [2-byte LE Plaintext Length L] + [ChaCha20 Ciphertext (L bytes)] + [16-byte Poly1305 Tag]
     ```
     - **Nonce (12 bytes):** `4 null bytes (0x00000000) || 8-byte Little-Endian frame counter (0, 1, 2, ...)`
     - **AAD (2 bytes):** The 2-byte Little-Endian length header `[L_low, L_high]`.

---

## 3. Multi-Phase RTSP Signaling & Clock Synchronization (`"PTP"` Primary + `"NTP"` Fallback)

All RTSP requests after `Pair-Verify` travel over the HAP-encrypted TCP control channel with `CSeq`, `User-Agent: AirPlay/320.20`, `Client-Instance: <deviceID>`, and `DACP-ID: <deviceID>`.

### 3.1 `OPTIONS *`
Verifies HAP channel encryption and readiness (`RTSP/1.0 200 OK`). In default `"PTP"` mode (`TimingProtocolPreference::PtpWithNtpFallback` on PTP-capable receivers), when the response includes `X-Apple-RequestReceivedTimestamp` and `X-Apple-ProcessingTime`, `RtspSignalingMachine` and `RtspSessionManager` immediately anchor `TimingClock` using the exact request transmit timestamp (`half_rtt_ns` + `0.5 ms` integer-millisecond midpoint compensation + `min_rtt_ns`). In `"NTP"` mode (`sender_master = true`, whether via automatic fallback on non-PTP/PTP-rejecting receivers or explicit `THROWBEAM_TIMING_PROTOCOL=ntp`/`ntp-only`), initial `OPTIONS *` headers are cached for instant replay if Phase 1 falls back to `"PTP"`, while keeping sender `TimingClock` unslewed so `0xD3`/`0xD4` (RFC 5905 `1900`-epoch Q32.32: `((2_208_988_800 + 1_000) << 32) + compact(elapsed_ns)`) and `streamType = 110` video `networkTime` (boot-relative Q32.32: `(1_000 << 32) + compact(elapsed_ns)`, `bit 63 == 0`) represent the exact same `1,000 s + elapsed` `CLOCK_MONOTONIC` master timeline once the receiver subtracts `2_208_988_800` from `0xD3`/`0xD4`.

### 3.2 Phase 1: Control & Timing `SETUP`
- **URI:** `rtsp://<targetHost>/<audioConnID>` (`Content-Type: application/x-apple-binary-plist`)
- **Default Outbound-Only Port-Override `"timingProtocol": "PTP"` Mode (`TimingProtocolPreference::PtpWithNtpFallback`, `"auto"`):**
  On default-deny Linux desktop firewalls (UFW / firewalld), `tvOS 27.2.1` (`AirTunes/1005.13.2`) omits `"timingPort"` in Phase 1 `"NTP"` `200 OK` (preventing `nf_conntrack` hole-punching) and probes the sender's ephemeral `TimingUdp` port directly; when UFW drops those inbound `0xD2` packets, `tvOS` stalls its AirPlay handler for ~29–33 s. ThrowBeam therefore defaults to outbound-only port-override `"PTP"` (`TimingProtocolPreference::PtpWithNtpFallback`) on receivers advertising `FeatureSupportsPTP`:
  1. Negotiates `"timingProtocol": "PTP"` with `timingPeerInfo` and `timingPeerList` (`SupportsClockPortMatchingOverride: true`) without requiring privileged UDP `:319`/`:320` binds or inbound firewall pinholes — connecting in `< 0.5 s` with zero UFW blocks.
  2. Continuously transmits unidirectional `28`-byte `0xD7` PTP `TimeAnnounce` packets every `1000 ms` on `AudioControlUdp` and disciplines `TimingClock` via `X-Apple-RequestReceivedTimestamp` (with staggered `4.0 s` in-session `OPTIONS *` probes whenever `POST /feedback` omits the header).
  3. **Automatic `"NTP"` Fallback (`ReceiverLacksPtp` / `ReceiverRejectedPtpSetup` / Timeout):** If the receiver lacks `FeatureSupportsPTP` (bit `41`), ThrowBeam skips `"PTP"` immediately and negotiates unprivileged `"NTP"`. If a PTP-advertising receiver rejects Phase 1 `"PTP"` with any non-`200` status code or downgrades the `200 OK` response to `"NTP"`, `RtspSignalingMachine` binds ephemeral `TimingUdp` and switches automatically to `"timingProtocol": "NTP"` on the **exact same RTSP session URI** (and frontends also fall back to `NtpOnly` if a `"PTP"` handshake times out).
  ```json
  {
    "deviceID": "AA:BB:CC:DD:EE:FF",
    "macAddress": "AA:BB:CC:DD:EE:FF",
    "sessionUUID": "<UUID-v4>",
    "sourceVersion": "320.20",
    "timingProtocol": "PTP",
    "name": "ThrowBeam",
    "model": "Linux",
    "osBuildVersion": "13F69",
    "isScreenMirroringSession": true,
    "updateSessionRequest": false,
    "combinedGetInfoWithControlSetup": true,
    "timingPeerInfo": {
      "Addresses": ["<local-ipv4>"],
      "ID": "AA:BB:CC:DD:EE:FF",
      "SupportsClockPortMatchingOverride": true
    },
    "timingPeerList": [
      {
        "Addresses": ["<local-ipv4>"],
        "ID": "AA:BB:CC:DD:EE:FF",
        "SupportsClockPortMatchingOverride": true
      }
    ]
  }
  ```
- **Unprivileged `"timingProtocol": "NTP"` Mode (Automatic Fallback & Explicit `THROWBEAM_TIMING_PROTOCOL=ntp` / `ntp-only`):**
  1. Pre-bind a dedicated unprivileged UDP socket (`ChannelId::TimingUdp`, WMM `AC_VO` `IP_TOS = 0xB8`) before sending Phase 1 `SETUP`.
  2. Pass `"timingPort": <localTimingPort>` and `"timingProtocol": "NTP"`, **omitting** `timingPeerInfo` and `timingPeerList` entirely (zero `:319`/`:320` traffic).
  3. Answer incoming `32`-byte `0xD2` (or `0x52`) NTP timing probes on `TimingUdp` (and `AudioControlUdp`) immediately with `32`-byte `0xD3` back to the receiver's UDP `src_port` — **including during Phase 1 `SETUP` before Phase 1 `200 OK` returns**.
  4. **Default-Deny Firewall (`nf_conntrack`) Hole-Punch:** Upon receiving Phase 1 `"NTP"` `SETUP` `200 OK`, parse any non-zero receiver `"timingPort"` (`u16`) and immediately transmit an outbound `32`-byte `0xD2` NTP timing request (`[0x80, 0xD2, 0x00, 0x07, 0..0, tx_ntp_be]`) from the bound `ChannelId::TimingUdp` socket to `(target_ip, remote_timing_port)` to open a Linux `nf_conntrack` `ESTABLISHED` pinhole for inbound receiver `0xD2` probes under default-deny firewalls (such as UFW). Any inbound `0xD3`/`0x53` reply to this hole-punch probe is safely ignored without incrementing `ntp_timing_responses_sent`.
  ```json
  {
    "deviceID": "AA:BB:CC:DD:EE:FF",
    "macAddress": "AA:BB:CC:DD:EE:FF",
    "sessionUUID": "<UUID-v4>",
    "sourceVersion": "320.20",
    "timingProtocol": "NTP",
    "timingPort": "<localTimingPort>",
    "name": "ThrowBeam",
    "model": "Linux",
    "osBuildVersion": "13F69",
    "isScreenMirroringSession": true,
    "updateSessionRequest": false,
    "combinedGetInfoWithControlSetup": true
  }
  ```
- **Explicit `"NTP"` $\rightarrow$ `"PTP"` Fallback & Universal Handshake Timeouts:**
  - **Synchronous Phase 1 Rejection Fallback:** When explicitly configured via `THROWBEAM_TIMING_PROTOCOL=ntp` (`TimingProtocolPreference::NtpWithPtpFallback`), if a receiver rejects Phase 1 `"NTP"` with any non-`200` status code, ThrowBeam closes `TimingUdp` and retries Phase 1 `SETUP` on the **exact same RTSP session URI** with `"timingProtocol": "PTP"`, `timingPeerInfo`, and `timingPeerList` (`SupportsClockPortMatchingOverride: true`).
  - **Firewalled / Stalled NTP Handshake Fallback (`3.5 s`) & Universal Timeouts:** Under explicit `THROWBEAM_TIMING_PROTOCOL=ntp` behind a default-deny firewall (such as UFW), if inbound `0xD2` packets are dropped (`ntp_timing_responses_sent == 0`) and RTSP setup stalls past `3.5 s` (or hits a timeout error) on a receiver with `device.features.supports_ptp()`, `throwbeam-gui` and `throwbeam-cli cast` cleanly tear down the stalled connection and reconnect once using **100% outbound-only `"PTP"`** (`TimingProtocolPreference::PtpOnly`, reusing freshly paired credentials so interactive PIN entry is never repeated); `throwbeam-gui` also caches per-`device.id` NTP-to-PTP fallback in `SharedEngineState` so subsequent retries start directly in `PtpOnly` without re-triggering a ~30 s `tvOS` NTP lockup. Users who explicitly want pure NTP behind strict UFW can allow inbound receiver UDP via `sudo ufw allow in from <receiver-ip> proto udp`. Across all modes, `TokioAirPlay2Client` enforces a `5 s` TCP connect timeout, `AirPlay2Session` enforces a `10.0 s` floor on per-step `Pair-Verify` (`rtsp_step_timeout_ns.max(10 s)`), `RtspSignalingMachine` enforces a `6.0 s` per-step pre-`Streaming` RTSP timeout, and frontends enforce a `15 s` outer network handshake budget (excluding interactive PIN wait time).
- **Clock Anchoring & Defense-in-Depth `OPTIONS *` Probes (`"PTP"` Mode):** In `"PTP"` mode, `TimingClock` disciplines its 2nd-order PI servo (`freq_ppb` + bounded `p_term`) against `X-Apple-RequestReceivedTimestamp` (ms) + `X-Apple-ProcessingTime` (ms) with exact $C^0$ phase continuity and windowed Min-RTT outlier filtering. Because `tvOS 27.2.1` omits `X-Apple-RequestReceivedTimestamp` on `POST /feedback` (`309 B` replies), whenever `"PTP"` is active and `POST /feedback` omits `X-Apple-RequestReceivedTimestamp`, ThrowBeam emits staggered `4.0 s` in-session `OPTIONS * RTSP/1.0` probes to keep `freq_ppb` locked within `< 60 s`. If any receiver returns non-`200` to an in-session `OPTIONS *` probe, further `OPTIONS *` probes are disabled gracefully without interrupting the stream.
- **Response & Event Channel (`eventPort` & `timingPort`):** Extract `eventPort`, `skipRecord`, (in `"NTP"` mode) any receiver `"timingPort"` for immediate outbound `0xD2` `TimingUdp` hole-punching, and (in `"PTP"` mode) `timingPeerInfo.ClockID` / `timingPeerList[i].ClockID`. Dial TCP `<targetHost>:<eventPort>`, wrap with HAP ChaCha20-Poly1305 using HKDF-SHA512 `Events-Salt` (`readKey` = `"Events-Write-Encryption-Key"`, `writeKey` = `"Events-Read-Encryption-Key"`), parse any incoming `updateTimingPeerInfo` binary plists to update `ClockID`, and reply `RTSP/1.0 200 OK`.

### 3.3 Phase 2: Realtime Audio `SETUP` (`type = 96`)
- Generates a random 32-byte audio session key (`shk`) and binds an ephemeral local UDP control port (`localCtrlPort`).
- **Lossless Format Priority & Seamless `48 kHz -> 44.1 kHz` Fallback:**
  1. `ALAC_48KHz_16Bit_Stereo` (`audioFormat = 0x100000` = `1048576`, `ct = 2`, `sr = 48000`, `spf = 352`, `latencyMax = 40800`) when genuinely advertised for realtime/screen streaming in `GET /info` (`audioFormats` `type = 96/100/102`, `supportedFormats.{screenStream, audioStream, lowLatencyAudioStream}`, or `supportedAudioFormatsExtended.{screenStream, audioStream, lowLatencyAudioStream}` — never mixing `supportedFormats.bufferStream` / `type = 103` buffered music such as `AppleTV11,1` `tvOS 27.2.1`'s `0x200000` 24-bit buffered ALAC).
  2. `PCM_48KHz_16Bit_Stereo` (`audioFormat = 0x8000` = `32768`, `ct = 1`, `sr = 48000`, `spf = 352`, RFC 3551 `L16` signed 16-bit Big-Endian `1408B`).
  3. `ALAC_44KHz_16Bit_Stereo` (`audioFormat = 0x40000` = `262144`, `ct = 2`, `sr = 44100`, `spf = 352`, `latencyMax = 37485`).
   Note that `"asc"` (ISO/IEC 14496-3 MPEG-4 `AudioSpecificConfig`, used only for `ct = 4/8` AAC) is omitted for both ALAC (`ct = 2`) and LPCM (`ct = 1`). If any Phase 2 `SETUP` returns non-`200`, `RtspSignalingMachine` and `RtspSessionManager` generate a fresh `streamConnectionID` in `streams[0]` (while preserving the RTSP session URI `rtsp://<host>/<rtsp_session_id>`) and retry across `(preferred, Feature 59) -> (preferred, legacy) -> (ALAC 44.1 kHz, Feature 59) -> (ALAC 44.1 kHz, legacy)`.
- **Modern AirPlay 2 Feature 59 Request Schema:**
  ```json
  {
    "streams": [
      {
        "type": 96,
        "streamConnectionID": "<64-bit audioConnID>",
        "ct": 2,
        "spf": 352,
        "sr": 48000,
        "audioFormat": 1048576,
        "audioMode": "default",
        "usingScreen": true,
        "isMedia": false,
        "supportsDynamicStreamID": true,
        "latencyMin": 0,
        "latencyMax": 40800,
        "redundantAudio": 2,
        "shk": "<32-byte random audioKey>",
        "streamConnections": {
          "streamConnectionTypeRTP": {
            "streamConnectionKeyUseStreamEncryptionKey": true
          },
          "streamConnectionTypeRTCP": {
            "streamConnectionKeyPort": "<localCtrlPort>"
          }
        }
      }
    ]
  }
  ```
- **Response:** Extracts `dataPort` (or `streamConnections.streamConnectionTypeRTP.streamConnectionKeyPort`) and `controlPort` (or `streamConnections.streamConnectionTypeRTCP.streamConnectionKeyPort`).

### 3.4 Phase 3: Screen Mirroring Video `SETUP` (`type = 110`)
- Uses a distinct 64-bit `videoConnID`, `latencyMs = 16` (paired), 32-byte `shk` (set to the 32-byte `Pair-Verify` `sharedSecret`), and 16-byte random `shiv`:
  ```json
  {
    "streams": [
      {
        "type": 110,
        "streamConnectionID": "<64-bit videoConnID>",
        "latencyMs": 16,
        "shk": "<32-byte videoKey>",
        "shiv": "<16-byte videoIV>",
        "timestampInfo": [
          {"name": "SubSu"},
          {"name": "BePxT"},
          {"name": "AfPxT"},
          {"name": "BefEn"},
          {"name": "EmEnc"}
        ]
      }
    ]
  }
  ```
- **Response:** Extracts receiver TCP `dataPort` for the H.264 video stream.
- **Audio-Only Sessions (`SessionStreamMode::AudioOnly`):** Audio-only sessions (e.g., HomePod / AirPlay 2 speakers or explicit `--audio-only` casting) set `"isScreenMirroringSession": false` in Phase 1, `"usingScreen": false` in Phase 2, **skip Phase 3 (`type = 110`) completely**, and list only `type = 96` in the first `TEARDOWN`; see [v0.2-adaptive-audio-timing.md](v0.2-adaptive-audio-timing.md) §1.2.

### 3.5 Playout Start, Keepalive & Dual `TEARDOWN`
1. **`RECORD`:** Sent if `skipRecord == false` with headers `Range: npt=0-` and `RTP-Info: seq=1;rtptime=<negotiated_sample_rate>` (`48000` at `48 kHz`, `44100` at `44.1 kHz`).
2. **Volume Calibration:** Send two `SET_PARAMETER` requests (`Content-Type: text/parameters`, body `volume: 0.000000\r\n`).
3. **Heartbeat Loop:** Every 2.0 seconds, transmit `POST /feedback RTSP/1.0` over the HAP-encrypted control channel to maintain session liveness.
4. **Dual `TEARDOWN`:** On session stop, transmit:
   - First `TEARDOWN` with `{"streams": [{"streamConnectionID": audioConnID, "type": 96}, {"streamConnectionID": videoConnID, "type": 110}]}`.
   - Second session-level `TEARDOWN` with an empty binary plist dictionary `{}` so `tvOS` immediately dismisses the mirroring display and returns to the Apple TV home screen.

---

## 4. Video Stream Transport (`streamType = 110`)

### 4.1 128-Byte `APScreenProtocolHeader` (`PackAppleTV` Wire Layout)
Every packet transmitted over the TCP `videoDataPort` begins with a 128-byte Little-Endian header:

| Offset | Type | Field | Description |
| :--- | :--- | :--- | :--- |
| `0..4` | `u32 LE` | `payloadSize` | Length in bytes of payload immediately following this 128-byte header |
| `4` | `u8` | `payloadType` | `0x00` = Video VCL Frame, `0x01` = CodecData (`avcC`), `0x02` = Heartbeat |
| `5` | `u8` | `frameFlags` | For `0x00`: `0x10` = IDR Keyframe, `0x00` = Non-IDR; for `0x01`/`0x02`: `0x00` |
| `6..8` | `u8[2]` | `payloadOptions` | For `0x00`: `00 00`; for `0x01` (`CodecData`): `16 01`; for `0x02` (`Heartbeat`): `1e 00` |
| `8..16` | `u64 LE` | `networkTime` | 64-bit Q32.32 boot-relative (`(1_000 << 32) + compact(elapsed_ns)` in `"NTP"` mode) or receiver-uptime-anchored (`"PTP"` mode) timestamp **without** `2_208_988_800` (`bit 63 == 0`) |
| `16..24` | `f32 LE x2` | `width, height` | Set to `[sourceWidth, sourceHeight]` on `0x01` (`CodecData`), `0` on `0x00`/`0x02` |
| `24..40` | `u8[16]` | `reserved` | Zero-filled (`0x00`) |
| `40..48` | `u64 LE` / `f32x2` | `timelineID` / `canvas` | On `0x00`/`0x02`: `0` in `"NTP"` mode (or unconfirmed `"PTP"`), 64-bit receiver `ClockID` in confirmed `"PTP"` mode; on `0x01`: `[sourceWidth, sourceHeight]` |
| `48..56` | `u8[8]` | `reserved` | Zero-filled (`0x00`) |
| `56..64` | `f32 LE x2` | `sourceWidth, Height` | Set to `[sourceWidth, sourceHeight]` on `0x01` (`CodecData`), `0` on `0x00`/`0x02` |
| `64..128` | `u8[64]` | `reserved` | Zero-filled (`0x00`) |

**Hardware Invariant (`tvOS 27.2.1` `FigVideoQueue` Q32.32 Epoch):** Unlike `0xD3` and `0xD4` UDP timing packets (from which `tvOS` subtracts the RFC 5905 `1900`-epoch offset `2_208_988_800` to obtain sender boot-relative time), `tvOS` does **not** subtract `2_208_988_800` from `streamType = 110` `ApScreenProtocolHeader.networkTime` (`bytes 8..16`). Adding `2_208_988_800 << 32` (`bit 63 = 1`) to `ApScreenProtocolHeader.networkTime` causes `FigVideoQueue` to treat every post-preroll live video frame as scheduled `+2,208,988,800 s` (`+70.00 years`) in the future, throttling `VideoTcp` `rwnd` and freezing the initial preroll frame on screen. Every `streamType = 110` packet (`0x00`, `0x01`, `0x02`) MUST therefore carry boot-relative or receiver-uptime Q32.32 `networkTime` with `bit 63 == 0`.

### 4.2 ISO/IEC 14496-15 `avcC` CodecData (`0x01`) & AVCC Access Units (`0x00`)
- **`CodecData` (`0x01`, Unencrypted):** Sent immediately before **every** IDR keyframe (per-IDR in-band SPS/PPS repeat parity) as well as on resolution changes. Payload is the ISO/IEC 14496-15 `avcC` record constructed from active SPS/PPS NALUs (including the 4-byte `[0xFD, 0xF8, 0xF8, 0x00]` §5.3.3.1.2 chroma/bit-depth extension when `profile_idc == 100` High Profile) followed by a **mandatory 4-byte trailer `02 00 00 00`**. Each `CodecData` (`0x01`) packet and its immediately following paired `IDR` (`0x00`, `frameFlags = 0x10`) frame MUST carry the **exact identical `networkTime`**.
- **Video Frames (`0x00`, Encrypted):** Annex-B start codes (`00 00 01` / `00 00 00 01`) and non-VCL SEI/AUD/EoSeq/EoStream/Filler NALUs (`nal_unit_type` `6, 9, 10, 11, 12`) are stripped, and each VCL slice NALU (`1..=5`) is prefixed with a 4-byte Big-Endian byte length (AVCC format). The initial video frame MUST be an IDR keyframe (`nal_unit_type == 5`, `frameFlags = 0x10`), with Constrained Baseline (`profile_idc = 66`, `constraint_flags = 0xE0`) preferred for guaranteed `0`-frame `VideoToolbox` reorder buffering.

### 4.3 Video Stream Key Derivation & Cipher Modes
- **AES-128-CTR (`AirPlayStreamKey`):**
  Let `connIDStr` be the decimal ASCII string of the 64-bit `videoConnID` and `secret` be the 32-byte `Pair-Verify` `sharedSecret` (or 16-byte prefix):
  $$\text{aesKey}_{16} = \text{SHA512}(\text{"AirPlayStreamKey"} \parallel \text{connIDStr} \parallel \text{secret})[0..16]$$
  $$\text{aesIV}_{16} = \text{SHA512}(\text{"AirPlayStreamIV"} \parallel \text{connIDStr} \parallel \text{secret})[0..16]$$
  The AES-128-CTR keystream is continuous across all `0x00` video payloads in the session (the 128-byte header is never encrypted).
- **HAP DataStream ChaCha20-Poly1305 (`DataStream-Salt`):**
  $$\text{chachaKey}_{32} = \text{HKDF-SHA512}(\text{sharedSecret}, \text{Salt}=\text{"DataStream-Salt"}\parallel\text{connIDStr}, \text{Info}=\text{"DataStream-Output-Encryption-Key"})$$
  Encrypts AVCC payload with 128-byte header as AAD, 12-byte nonce `4 null bytes || 8B LE frameNonce`, and sets `header.payloadSize = len(avcc) + 16`.

### 4.4 WMM Video Socket QoS
The TCP `videoDataPort` socket MUST configure:
- `TCP_NODELAY = 1` and `TCP_QUICKACK = 1`
- `SO_KEEPALIVE = 1` (`TCP_KEEPIDLE = 15`, `TCP_KEEPINTVL = 5`, `TCP_KEEPCNT = 3` on Linux; also enabled on `ControlTcp` and `EventTcp`)
- `SO_SNDBUF = 262144` (256 KB)
- **`IP_TOS = 0x88` (DSCP AF41 = 34):** Maps video TCP packets directly to the Wi-Fi WMM `AC_VI` (Video) hardware queue.

---

## 5. Audio Stream (`streamType = 96`) & Unprivileged PTP `TimeAnnounce`

### 5.1 Lossless Frame Encoding (`48,000 Hz` / `44,100 Hz`, 16-Bit Stereo, 352 Samples, `0 dB` Bit-Exact Default)
ThrowBeam runs in **bit-exact `0 dB` unity passthrough mode** by default (`apply_tv_loudness_gain = false`, with optional `--tv-boost` CLI `+4.5 dB` makeup gain):
- **ALAC Verbatim (`ct = 2`, `0x100000` @ `48 kHz` or `0x40000` @ `44.1 kHz`, `1416` bytes):** Raw 16-bit LE stereo PCM (`1408` bytes) is packed into a standard Apple ALAC 23-bit uncompressed escape bitstream frame:
  - `3 bits`: `ID_CPE = 1` (stereo channel pair)
  - `4 bits`: `element_instance_tag = 0`
  - `12 bits`: `unused = 0`
  - `1 bit`: `hasSize = 1` (explicit 32-bit sample count follows)
  - `2 bits`: `extraByteShift = 0`
  - `1 bit`: `isNotCompressed = 1` (verbatim escape mode)
  - `32 bits`: `352` (`0x00000160`)
  - `352 x 32 bits`: Interleaved Left (16-bit MSB-first) and Right (16-bit MSB-first) audio samples
  - `3 bits`: `ID_END = 7` (flushed to byte boundary)
- **RFC 3551 `L16` LPCM (`ct = 1`, `0x8000` @ `48 kHz`, `1408` bytes):** Signed 16-bit Big-Endian interleaved stereo PCM (`1445`-byte encrypted UDP datagram, `<= 1472` Ethernet MTU).

### 5.2 RFC 2198 Redundant Audio (`PT = 97` / `0x61`) & ChaCha20-Poly1305 Framing
- **12-Byte RTP Header:** `Version = 2`, `PayloadType = 97` (`0x61` RED) or `96` (`0x60` single), `SequenceNumber` (initial `1`), `Timestamp` (initial `<negotiated_sample_rate>`, i.e., `48000` at `48 kHz` or `44100` at `44.1 kHz`; increments by `+352` per frame), `SSRC = 0`.
- **RFC 2198 Clear Prefix:** 4-byte redundant block headers `[0x80 | 96, offset >> 6, ((offset & 0x3f) << 2) | (len >> 8), len & 0xff]` for up to 2 prior frames (`t - 704`, `t - 352`), followed by `1-byte` primary block header `[96]`.
- **Encrypted Payload & 8-Byte Nonce Trailer:**
  - `protectedPayload = prevFrame[-2] || prevFrame[-1] || currentFrame`
  - **AAD (8 bytes):** `rawRtpHeader[4..12]` (Big-Endian 4-byte RTP Timestamp + 4-byte SSRC).
  - **Nonce (12 bytes):** `4 null bytes || 8-byte Little-Endian packetNonce`.
  - **Wire Datagram:**
    ```text
    [12B RTP Header] + [RFC 2198 Clear Prefix] + [ChaCha20 Ciphertext + 16B Poly1305 Tag] + [8B LE packetNonce Trailer]
    ```

### 5.3 Unprivileged 28-Byte PTP `TimeAnnounce` (`PT = 0xD7` / 215)
Transmitted over the UDP `audioControlPort` immediately when the first audio frame is encoded (`0x90`) and every `1000 ms` thereafter (`0x80`):

| Offset | Type | Value / Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `u8` | `0x90` (first) or `0x80` (periodic) | RTP v2 header with extension bit on initial sync |
| `1` | `u8` | `0xD7` (`215`) | AirPlay 2 PTP TimeAnnounce payload type |
| `2..4` | `u16 BE` | `0x0007` (when `0x90`) or `0x0004` (when `0x80`) | Sequence/length word (`PTP_SYNC_FIRST_SEQ_WORD = 0x0007`, `PTP_SYNC_SEQ_WORD = 0x0004`) |
| `4..8` | `u32 BE` | `playheadRTP` | `nextRTP - lead_samples` (`4800` @ `48 kHz` / `4410` @ `44.1 kHz` = `100.0 ms` lead currently playing at DAC) |
| `8..16` | `u64 BE` | `ptpNanoseconds` | Anchored presentation clock in nanoseconds |
| `16..20` | `u32 BE` | `nextRTP` | Upcoming packet RTP timestamp (`playheadRTP + lead_samples`, so `nextRTP - playheadRTP == lead_samples`) |
| `20..28` | `u64 BE` | `timelineID` | `0` in `SupportsClockPortMatchingOverride` mode when `ClockID == 0` (`tvOS 27.2+`), or 64-bit receiver `ClockID` from Phase 1 `SETUP` / `eventPort` |

**Hardware Invariant (`tvOS 27.2.1` Port-Override Mode):** Whenever Phase 1 Control `SETUP` succeeded (`200 OK`) with `"timingProtocol": "PTP"`, the sender MUST keep transmitting `28`-byte `0x80 0xD7` PTP `TimeAnnounce` datagrams every `1000 ms` throughout the entire session — even when `ClockID == 0` and `eventPort` delivers `0` bytes (`0xD7` is strictly unidirectional sender $\rightarrow$ receiver). Switching a `"PTP"`-configured `tvOS` session to `20`-byte `0xD4` NTP packets causes `tvOS` to ignore all subsequent timing announcements and exhaust its `100 ms` playout buffer as sender and receiver crystals drift apart (`~26 min` at `52 ppm`).

### 5.3.1 Unprivileged NTP Timing Exchange (`0xD2 -> 0xD3`, 32 Bytes) & `TimeAnnounce` (`PT = 0xD4` / 212, 20 Bytes)
On sessions that negotiated `"timingProtocol": "NTP"` in Phase 1 Control `SETUP` (via automatic fallback on non-PTP / PTP-rejecting receivers or explicit `THROWBEAM_TIMING_PROTOCOL=ntp`), the sender acts as the Q32.32 clock master with a `+1,000 s` positive boot offset (`SENDER_BOOT_OFFSET_SECS = 1_000` so initial timestamps start well above `0` and never risk `u64` underflow against `100 ms` playout lead):
1. **32-Byte NTP Timing Probe / Reply (`0x80 0xD2` $\rightarrow$ `0x80 0xD3` on `TimingUdp` `"timingPort"`):**
   - If Phase 1 `SETUP` `200 OK` returns a non-zero receiver `"timingPort"`, sender immediately transmits a 32-byte outbound `0xD2` hole-punch request (`[0x80, 0xD2, 0x00, 0x07, 0x00000000, ref=0, orig=0, recv=0, tx_ntp: u64 BE]`) from `TimingUdp` to `(target_ip, remote_timing_port)` to open Linux `nf_conntrack` for inbound receiver probes; any inbound `0xD3`/`0x53` reply to that probe is ignored safely.
   - Receiver sends a 32-byte probe (`[0x80, 0xD2, seq_hi, seq_lo, 0x00000000, ref=0, orig=0, recv=0, T1_receiver: u64 BE]`) from its UDP timing `src_port` to sender `"timingPort"` (starting **during Phase 1 `SETUP`** and continuing periodically every ~3 s).
   - Sender immediately replies **back to the receiver's UDP `src_port`** with `[0x80, 0xD3, seq_hi, seq_lo, 0x00000000, T1_receiver: u64 BE, T2_sender_rx: u64 BE, T3_sender_tx: u64 BE]`, where `T2` and `T3` (`T3 >= T2 + 1`, strictly monotonic `rx_ntp < tx_ntp`) are `CLOCK_MONOTONIC`-backed RFC 5905 `1900`-epoch Q32.32 timestamps (`((2_208_988_800 + 1_000) << 32) + compact(elapsed_ns)`, `bit 63 == 1`).
2. **20-Byte NTP `TimeAnnounce` (`PT = 0xD4` / 212 on `audioControlPort` every `1000 ms`):**

| Offset | Type | Value / Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `u8` | `0x90` (first) or `0x80` (periodic) | RTP v2 header with extension bit on initial sync |
| `1` | `u8` | `0xD4` (`212`) | AirPlay 2 NTP TimeAnnounce payload type |
| `2..4` | `u16 BE` | `0x0007` (when `0x90`) or `0x0004` (when `0x80`) | Sequence/length word (`PTP_SYNC_FIRST_SEQ_WORD = 0x0007`, `PTP_SYNC_SEQ_WORD = 0x0004`) |
| `4..8` | `u32 BE` | `playheadRTP` | `nextRTP - lead_samples` (`4800` @ `48 kHz` / `4410` @ `44.1 kHz` = `100.0 ms` playout lead currently at DAC) |
| `8..16` | `u64 BE` | `ntpCompact` | RFC 5905 `1900`-epoch Q32.32 master timestamp (`((2_208_988_800 + 1_000) << 32) + compact(elapsed_ns)`) |
| `16..20` | `u32 BE` | `nextRTP` | Upcoming packet RTP timestamp (`playheadRTP + lead_samples`, so `nextRTP - playheadRTP == lead_samples`) |

3. **Separate Wire Epochs with Exact `0.000 s` Post-Subtraction Alignment:** Because the receiver disciplines its local playout clock to the sender via `0xD2 -> 0xD3`, sender `TimingClock` MUST NOT slew against receiver RTSP headers (`sender_master = true`, `timelineID == 0`, preventing dual-servo oscillation). On the wire, `0xD3` and `0xD4` carry RFC 5905 `1900`-epoch Q32.32 (`((2_208_988_800 + 1_000) << 32) + compact(elapsed_ns)`), from which `tvOS` subtracts `2_208_988_800` to obtain sender boot-relative time `(1_000 << 32) + compact(elapsed_ns)`. Meanwhile, `streamType = 110` `ApScreenProtocolHeader.networkTime` (`bytes 8..16`, `u64 LE`) carries boot-relative Q32.32 `(1_000 << 32) + compact(elapsed_ns)` (`bit 63 == 0`) directly without `2_208_988_800`, so audio (`0xD3`/`0xD4`) and video (`streamType = 110`) align to `0.000 s` on the receiver!

### 5.4 NACK Retransmission Ring Buffer (`PT = 0xD5` / `0xCD` -> `PT = 0xD6`)
- Stores the last `512` single-frame encrypted RTP packets indexed by `seq % 512`.
- Parses incoming receiver NACK requests on `audioControlPort` (AirPlay `PT = 0xD5` `[seqStart: u16 BE, count: u16 BE]` and RFC 4585 Generic NACK `PT = 0xCD` `[PID: u16 BE, BLP: u16 BE]`) and immediately retransmits matching packets prefixed with `[0x80, 0xD6, seq_be_hi, seq_be_lo]`.
- **WMM Voice Socket QoS:** `audioDataPort`, `audioControlPort`, and `TimingUdp` (`"timingPort"`) UDP sockets all set **`IP_TOS = 0xB8` (DSCP EF = 46)** to map audio, NACK, and `0xD2/0xD3/0xD4/0xD7` timing packets to the Wi-Fi WMM `AC_VO` (Voice) hardware queue.

---

## 6. Wireless Link Quality & Initial Resolution Selection (`/proc/net/wireless`)

On Linux, `/proc/net/wireless` provides unprivileged real-time Wi-Fi telemetry (`linux/src/lib.rs`, `WifiLinkMetrics`):
- `LinkQuality`: `0..70` on Linux `cfg80211` drivers.
- `SignalDBM`: RSSI in dBm (normalized by subtracting `256` if driver reports unsigned `level > 0`).
- **Initial Resolution Selection (`WifiLinkMetrics::recommended_initial_resolution()`):**
  - Wired Ethernet / loopback (no Wi-Fi interface) or strong Wi-Fi (`SignalDBM >= -63 dBm` and `LinkQuality >= 46/70`) -> start at `1080p60` (`1920x1080`).
  - Moderate/weak Wi-Fi -> start at `720p60` (`1280x720`) for lower bitrate headroom and zero-drop latency.
- *(Note: ThrowBeam selects the even-aligned canvas resolution at session startup via `/proc/net/wireless` or the chosen quality preset and reports live RSSI in `EngineTelemetry`; dynamic mid-stream resolution switching is intentionally avoided to prevent `tvOS` decoder resets, while closed-loop AIMD bitrate adaptation adjusts video bitrate dynamically within the active preset's bounds. See [v0.2-adaptive-audio-timing.md](v0.2-adaptive-audio-timing.md) §2–§3 for the third-party TV timing/compatibility matrix and closed-loop ABR invariants.)*
