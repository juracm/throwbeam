// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Incremental, allocation-bounded HTTP/1.1 and RTSP/1.0 message decoder.

use std::collections::BTreeMap;

use crate::error::CoreError;

/// Maximum allowed HTTP/RTSP header block size (64 KB).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum allowed HTTP/RTSP `Content-Length` body size (4 MB).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total buffered bytes retained inside [`HttpByteDecoder`] before rejecting input
/// (covers a maximal [`MAX_HTTP_HEADER_BYTES`] header block, `\r\n\r\n`, and [`MAX_HTTP_BODY_BYTES`] body).
pub const MAX_HTTP_DECODER_BUFFER_BYTES: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES + 4;

/// Parsed HTTP/1.1 or RTSP/1.0 request or response message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpMessage {
    pub start_line: String,
    pub status_code: Option<u16>,
    pub method: Option<String>,
    pub uri: Option<String>,
    /// Header map with lowercased ASCII keys.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpMessage {
    /// Looks up a header value case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Incremental `sans-I/O` HTTP/1.1 & RTSP/1.0 byte-stream decoder.
///
/// Consumes the exact `header_end + Content-Length` boundary so any trailing bytes
/// (such as HAP ChaCha20-Poly1305 frames immediately following `Pair-Verify V4` or
/// transient `Pair-Setup M4`) remain intact in the internal buffer.
#[derive(Debug, Clone, Default)]
pub struct HttpByteDecoder {
    buf: Vec<u8>,
    overflowed: bool,
}

impl HttpByteDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            overflowed: false,
        }
    }

    /// Appends inbound bytes from the transport into the decoder buffer, returning an error if
    /// doing so would exceed [`MAX_HTTP_DECODER_BUFFER_BYTES`].
    ///
    /// Once exceeded, the buffered bytes are dropped so unpolled callers cannot accumulate
    /// unbounded memory, and all subsequent [`Self::try_feed`] and [`Self::next_message`] calls
    /// return [`CoreError::ProtocolParse`].
    pub fn try_feed(&mut self, data: &[u8]) -> Result<(), CoreError> {
        if self.overflowed {
            return Err(CoreError::ProtocolParse(format!(
                "HTTP/RTSP decoder buffer exceeded {MAX_HTTP_DECODER_BUFFER_BYTES} byte limit"
            )));
        }
        let next_len = self.buf.len().checked_add(data.len());
        if next_len.is_none_or(|total| total > MAX_HTTP_DECODER_BUFFER_BYTES) {
            self.overflowed = true;
            self.buf = Vec::new();
            return Err(CoreError::ProtocolParse(format!(
                "HTTP/RTSP decoder buffer exceeded {MAX_HTTP_DECODER_BUFFER_BYTES} byte limit"
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Appends inbound bytes from the transport into the decoder buffer.
    ///
    /// Enforces [`MAX_HTTP_DECODER_BUFFER_BYTES`]: if appending `data` would exceed the cap, the
    /// buffer is dropped rather than grown further and the next [`Self::next_message`] call
    /// returns [`CoreError::ProtocolParse`]. Callers wanting an immediate `Result` can call
    /// [`Self::try_feed`].
    pub fn feed(&mut self, data: &[u8]) {
        let _ = self.try_feed(data);
    }

    /// Returns any unconsumed bytes currently buffered (e.g. post-HTTP HAP ciphertext).
    pub fn remaining(&self) -> &[u8] {
        &self.buf
    }

    /// Drains and returns all unconsumed trailing bytes (used when upgrading HTTP -> HAP).
    pub fn take_remaining(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    /// Attempts to decode the next complete HTTP/RTSP message from the buffer.
    ///
    /// Returns `Ok(None)` if more bytes are needed. Consumes only the exact message bytes.
    pub fn next_message(&mut self) -> Result<Option<HttpMessage>, CoreError> {
        if self.overflowed {
            return Err(CoreError::ProtocolParse(format!(
                "HTTP/RTSP decoder buffer exceeded {MAX_HTTP_DECODER_BUFFER_BYTES} byte limit"
            )));
        }
        let Some(header_end) = find_crlf_crlf(&self.buf) else {
            if self.buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err(CoreError::ProtocolParse(format!(
                    "HTTP/RTSP headers exceeded {MAX_HTTP_HEADER_BYTES} byte limit"
                )));
            }
            return Ok(None);
        };

        if header_end > MAX_HTTP_HEADER_BYTES {
            return Err(CoreError::ProtocolParse(format!(
                "HTTP/RTSP headers ({header_end} bytes) exceeded {MAX_HTTP_HEADER_BYTES} byte limit"
            )));
        }

        let header_str = String::from_utf8_lossy(&self.buf[..header_end]);
        let mut lines = header_str.split("\r\n");
        let start_line = lines.next().unwrap_or("").to_string();
        if start_line.is_empty()
            || start_line.contains('\r')
            || start_line.contains('\n')
            || start_line.starts_with(' ')
            || start_line.contains('\t')
        {
            return Err(CoreError::ProtocolParse(
                "malformed HTTP/RTSP start line".to_string(),
            ));
        }

        let mut parts = start_line.split(' ');
        let first_tok = parts.next().unwrap_or("");
        let second_tok = parts.next();
        let third_tok = parts.next();

        let (status_code, method, uri) =
            if first_tok.starts_with("HTTP/") || first_tok.starts_with("RTSP/") {
                // RFC 9112 §4 / RFC 2326 §7.1.1: allow an empty reason phrase (e.g. "RTSP/1.0 200 "
                // or "RTSP/1.0 200") emitted by some third-party smart-TV HTTP/RTSP stacks.
                let code_str = second_tok.ok_or_else(|| {
                    CoreError::ProtocolParse(format!("malformed status line '{start_line}'"))
                })?;
                if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CoreError::ProtocolParse(format!(
                        "invalid 3-digit status code '{code_str}'"
                    )));
                }
                let code = code_str.parse::<u16>().map_err(|e| {
                    CoreError::ProtocolParse(format!("invalid status code '{code_str}': {e}"))
                })?;
                (Some(code), None, None)
            } else {
                let has_valid_req_proto = third_tok.is_some_and(|proto| {
                    proto
                        .strip_prefix("HTTP/")
                        .or_else(|| proto.strip_prefix("RTSP/"))
                        .is_some_and(|ver| !ver.is_empty())
                });
                if start_line.ends_with(' ')
                    || first_tok.is_empty()
                    || second_tok.unwrap_or("").is_empty()
                    || !has_valid_req_proto
                    || !first_tok.bytes().all(is_tchar)
                    || parts.next().is_some()
                {
                    return Err(CoreError::ProtocolParse(format!(
                        "malformed request line '{start_line}'"
                    )));
                }
                let req_uri = second_tok.ok_or_else(|| {
                    CoreError::ProtocolParse(format!("malformed request line '{start_line}'"))
                })?;
                (None, Some(first_tok.to_string()), Some(req_uri.to_string()))
            };

        let (headers, content_length) = parse_http_headers_and_content_length(lines)?;

        let body_start = header_end + 4;
        let total_len = body_start.checked_add(content_length).ok_or_else(|| {
            CoreError::ProtocolParse("HTTP/RTSP message length overflow".to_string())
        })?;

        if self.buf.len() < total_len {
            return Ok(None);
        }

        let body = self.buf[body_start..total_len].to_vec();
        if total_len == self.buf.len() {
            self.buf.clear();
        } else {
            self.buf.drain(..total_len);
        }

        Ok(Some(HttpMessage {
            start_line,
            status_code,
            method,
            uri,
            headers,
            body,
        }))
    }
}

/// Parses HTTP/1.1 or RTSP/1.0 header lines into a lowercased map and validated `Content-Length`.
///
/// Enforces RFC 9112 §6.3 (rejects `Transfer-Encoding` and any duplicate `Content-Length` headers)
/// and RFC 9110 §8.6 (`1*DIGIT` ASCII digits only for `Content-Length`, capped at [`MAX_HTTP_BODY_BYTES`]).
pub(crate) fn parse_http_headers_and_content_length<'a, I>(
    lines: I,
) -> Result<(BTreeMap<String, String>, usize), CoreError>
where
    I: Iterator<Item = &'a str>,
{
    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(CoreError::ProtocolParse(
                "bare CR or LF inside HTTP/RTSP header line".to_string(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(CoreError::ProtocolParse(format!(
                "malformed HTTP/RTSP header line '{line}'"
            )));
        };
        if k.is_empty() || !k.bytes().all(is_tchar) {
            return Err(CoreError::ProtocolParse(format!(
                "invalid HTTP/RTSP header field-name '{k}'"
            )));
        }
        let key = k.to_ascii_lowercase();
        if key == "transfer-encoding" {
            return Err(CoreError::ProtocolParse(
                "unsupported Transfer-Encoding header in HTTP/RTSP message".to_string(),
            ));
        }
        if key == "content-length" {
            if content_length.is_some() {
                return Err(CoreError::ProtocolParse(
                    "duplicate Content-Length header in HTTP/RTSP message".to_string(),
                ));
            }
            let ows_trimmed = v.trim_matches(|c| c == ' ' || c == '\t');
            let parsed = parse_strict_content_length(ows_trimmed)?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err(CoreError::ProtocolParse(format!(
                    "HTTP/RTSP Content-Length {parsed} exceeds {MAX_HTTP_BODY_BYTES} byte limit"
                )));
            }
            content_length = Some(parsed);
            headers.insert(key, ows_trimmed.to_string());
        } else {
            headers.insert(key, v.trim().to_string());
        }
    }

    Ok((headers, content_length.unwrap_or(0)))
}

fn parse_strict_content_length(val: &str) -> Result<usize, CoreError> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::ProtocolParse(format!(
            "invalid Content-Length '{val}': expected 1*DIGIT"
        )));
    }
    val.parse::<usize>()
        .map_err(|e| CoreError::ProtocolParse(format!("invalid Content-Length '{val}': {e}")))
}

/// RFC 9110 §5.6.2 token character (`tchar`).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
pub(crate) fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let len = buf.len();
    while i + 3 < len {
        match buf[i + 3] {
            b'\n' => {
                if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' {
                    return Some(i);
                }
                i += 2;
            }
            b'\r' => {
                i += 1;
            }
            _ => {
                i += 4;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_decoder_chunked_single_byte_and_boundary_preservation() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: 3\r\n\r\n\x06\x01\x04";
        let trailing_hap = b"\x10\x00CIPHERTEXT_AFTER_UPGRADE";
        let mut combined = Vec::new();
        combined.extend_from_slice(raw);
        combined.extend_from_slice(trailing_hap);

        let mut dec = HttpByteDecoder::new();
        for &b in &combined[..combined.len() - trailing_hap.len() - 1] {
            dec.feed(&[b]);
            assert!(dec.next_message().expect("no error").is_none());
        }

        // Feed last body byte + trailing HAP bytes together
        dec.feed(&combined[combined.len() - trailing_hap.len() - 1..]);
        let msg = dec
            .next_message()
            .expect("decode complete")
            .expect("some message");

        assert_eq!(msg.status_code, Some(200));
        assert_eq!(msg.method, None);
        assert_eq!(msg.header("content-type"), Some("application/pairing+tlv8"));
        assert_eq!(msg.body, vec![0x06, 0x01, 0x04]);

        // Exact trailing bytes preserved for immediate HAP upgrade
        assert_eq!(dec.remaining(), trailing_hap);
        assert_eq!(dec.take_remaining(), trailing_hap);
        assert!(dec.remaining().is_empty());
    }

    #[test]
    fn test_http_decoder_pipelined_requests_and_responses() {
        let mut dec = HttpByteDecoder::new();
        let req1 = b"POST /event RTSP/1.0\r\nCSeq: 7\r\nContent-Length: 2\r\n\r\nab";
        let resp2 = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n";
        dec.feed(req1);
        dec.feed(resp2);

        let m1 = dec.next_message().expect("ok").expect("req1");
        assert_eq!(m1.method.as_deref(), Some("POST"));
        assert_eq!(m1.uri.as_deref(), Some("/event"));
        assert_eq!(m1.status_code, None);
        assert_eq!(m1.header("cseq"), Some("7"));
        assert_eq!(m1.body, b"ab");

        let m2 = dec.next_message().expect("ok").expect("resp2");
        assert_eq!(m2.status_code, Some(200));
        assert!(m2.body.is_empty());
        assert!(dec.next_message().expect("ok").is_none());
    }

    #[test]
    fn test_http_decoder_rejects_oversized_headers_and_body() {
        let mut dec_hdr = HttpByteDecoder::new();
        dec_hdr.feed(&vec![b'A'; MAX_HTTP_HEADER_BYTES + 1]);
        assert!(matches!(
            dec_hdr.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut dec_body = HttpByteDecoder::new();
        let bad_cl = format!(
            "RTSP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 1
        );
        dec_body.feed(bad_cl.as_bytes());
        assert!(matches!(
            dec_body.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_http_decoder_rejects_transfer_encoding_and_malformed_header_lines() {
        let mut dec_te = HttpByteDecoder::new();
        dec_te.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(matches!(
            dec_te.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut dec_hdr = HttpByteDecoder::new();
        dec_hdr.feed(b"RTSP/1.0 200 OK\r\nMalformedHeaderWithoutColon\r\n\r\n");
        assert!(matches!(
            dec_hdr.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_http_decoder_rejects_conflicting_duplicate_content_length() {
        let mut dec = HttpByteDecoder::new();
        dec.feed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPWN!",
        );
        assert!(matches!(
            dec.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_http_decoder_rejects_invalid_masked_by_valid_duplicate_content_length() {
        let mut dec_first_invalid = HttpByteDecoder::new();
        dec_first_invalid
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: notanumber\r\nContent-Length: 0\r\n\r\n");
        assert!(matches!(
            dec_first_invalid.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut dec_second_invalid = HttpByteDecoder::new();
        dec_second_invalid
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: notanumber\r\n\r\n");
        assert!(matches!(
            dec_second_invalid.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_http_decoder_rejects_identical_duplicate_content_length() {
        let mut dec_exact = HttpByteDecoder::new();
        dec_exact.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello");
        assert!(matches!(
            dec_exact.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut dec_case = HttpByteDecoder::new();
        dec_case.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nhello");
        assert!(matches!(
            dec_case.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_http_decoder_enforces_strict_digit_content_length() {
        for bad_cl in ["+3", "-3", "1 2", "1\t2", "5, 5", "", "notanumber", "\x0b3"] {
            let mut dec = HttpByteDecoder::new();
            let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {bad_cl}\r\n\r\nabc");
            dec.feed(raw.as_bytes());
            assert!(
                matches!(dec.next_message(), Err(CoreError::ProtocolParse(_))),
                "expected Content-Length '{bad_cl}' to be rejected"
            );
        }

        // Optional HTTP OWS (SP / HTAB) around 1*DIGIT remains valid per RFC 9110 §8.6.
        let mut dec_ok = HttpByteDecoder::new();
        dec_ok.feed(b"HTTP/1.1 200 OK\r\nContent-Length:  \t3\t \r\n\r\nabc");
        let msg = dec_ok
            .next_message()
            .expect("valid OWS")
            .expect("complete message");
        assert_eq!(msg.header("content-length"), Some("3"));
        assert_eq!(msg.body, b"abc");
    }

    #[test]
    fn test_http_decoder_enforces_internal_max_buffer_cap_without_unbounded_growth() {
        // 1. Single oversized try_feed fails immediately without retaining bytes.
        let mut dec_single = HttpByteDecoder::new();
        let oversized = vec![b'X'; MAX_HTTP_DECODER_BUFFER_BYTES + 1];
        assert!(matches!(
            dec_single.try_feed(&oversized),
            Err(CoreError::ProtocolParse(msg)) if msg.contains("decoder buffer exceeded")
        ));
        assert!(dec_single.remaining().is_empty());
        assert!(matches!(
            dec_single.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        // 2. Chunked try_feed allows up to exact MAX_HTTP_DECODER_BUFFER_BYTES and rejects +1 byte.
        let mut dec_exact = HttpByteDecoder::new();
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..4 {
            dec_exact
                .try_feed(&chunk)
                .expect("within 4 MiB + 64 KiB cap");
        }
        let rem_to_cap = MAX_HTTP_DECODER_BUFFER_BYTES - dec_exact.remaining().len();
        dec_exact
            .try_feed(&vec![b'B'; rem_to_cap])
            .expect("exact cap accepted");
        assert_eq!(dec_exact.remaining().len(), MAX_HTTP_DECODER_BUFFER_BYTES);
        assert!(matches!(
            dec_exact.try_feed(b"Z"),
            Err(CoreError::ProtocolParse(_))
        ));
        assert!(
            dec_exact.remaining().is_empty(),
            "overflow must drop buffered bytes instead of retaining memory"
        );
        assert!(matches!(
            dec_exact.try_feed(b"more"),
            Err(CoreError::ProtocolParse(_))
        ));
        assert!(matches!(
            dec_exact.next_message(),
            Err(CoreError::ProtocolParse(_))
        ));

        // 3. Unpolled feed() loop cannot accumulate unbounded memory and latches error for next_message().
        let mut dec_unpolled = HttpByteDecoder::new();
        for _ in 0..16 {
            dec_unpolled.feed(&chunk);
            assert!(dec_unpolled.remaining().len() <= MAX_HTTP_DECODER_BUFFER_BYTES);
        }
        assert!(dec_unpolled.remaining().is_empty());
        assert!(matches!(
            dec_unpolled.next_message(),
            Err(CoreError::ProtocolParse(msg)) if msg.contains("decoder buffer exceeded")
        ));

        // 4. Drained multi-message stream exceeding MAX_HTTP_DECODER_BUFFER_BYTES cumulatively works fine.
        let mut dec_stream = HttpByteDecoder::new();
        let payload = vec![b'P'; 1024 * 1024];
        let hdr = format!(
            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        );
        for _ in 0..6 {
            dec_stream.try_feed(hdr.as_bytes()).expect("feed header");
            dec_stream.try_feed(&payload).expect("feed body");
            let msg = dec_stream
                .next_message()
                .expect("decode ok")
                .expect("complete msg");
            assert_eq!(msg.status_code, Some(200));
            assert_eq!(msg.body.len(), payload.len());
            assert!(dec_stream.remaining().is_empty());
        }
    }
}
