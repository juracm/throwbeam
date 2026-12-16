// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room Apple Binary Property List (`bplist00`) encoder and hardened decoder.

use std::collections::BTreeMap;

use crate::error::CoreError;

/// Clean-room representation of an Apple Binary Property List (`bplist00`) value.
#[derive(Debug, Clone, PartialEq)]
pub enum BplistValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Real(f64),
    Data(Vec<u8>),
    String(String),
    Array(Vec<BplistValue>),
    Dict(BTreeMap<String, BplistValue>),
}

impl BplistValue {
    pub fn as_dict(&self) -> Option<&BTreeMap<String, BplistValue>> {
        match self {
            BplistValue::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            BplistValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            BplistValue::UInt(v) => Some(*v),
            BplistValue::Int(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            BplistValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            BplistValue::Data(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[BplistValue]> {
        match self {
            BplistValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

/// Maximum decoded-node budget for a single `bplist00` tree (prevents exponential DAG OOM DoS).
const MAX_BPLIST_NODES: usize = 65_536;
/// Minimum decoded-memory budget for small valid `bplist00` payloads (64 KiB).
const MIN_BPLIST_DECODED_BYTES: usize = 64 * 1024;
/// Maximum decoded-memory budget for a single `bplist00` tree (16 MiB).
const MAX_BPLIST_DECODED_BYTES: usize = 16 * 1024 * 1024;

#[inline]
fn charge_bplist_bytes(remaining_bytes: &mut usize, needed: usize) -> Result<(), CoreError> {
    match remaining_bytes.checked_sub(needed) {
        Some(left) => {
            *remaining_bytes = left;
            Ok(())
        }
        None => Err(CoreError::BinaryPlist(
            "maximum bplist decoded memory budget exceeded".to_string(),
        )),
    }
}

/// Parses an Apple Binary Property List (`bplist00`) byte buffer into a [`BplistValue`].
///
/// Includes recursion depth, object-section boundary, decoded-node budget, decoded-memory budget,
/// string-only dictionary key enforcement, and overflow guards to prevent malformed network inputs
/// from causing stack overflow, out-of-bounds reads, or shared-object DAG allocation DoS.
///
/// # Examples
///
/// ```rust
/// # fn main() -> Result<(), throwbeam_core::CoreError> {
/// use std::collections::BTreeMap;
/// use throwbeam_core::{encode_bplist, parse_bplist, BplistValue};
///
/// let mut dict = BTreeMap::new();
/// dict.insert("name".to_string(), BplistValue::String("Studio Display".to_string()));
/// dict.insert("port".to_string(), BplistValue::UInt(7000));
/// dict.insert("active".to_string(), BplistValue::Bool(true));
///
/// let encoded = encode_bplist(&BplistValue::Dict(dict));
/// assert!(encoded.starts_with(b"bplist00"));
///
/// let decoded = parse_bplist(&encoded)?;
/// let map = decoded.as_dict();
/// assert_eq!(map.and_then(|m| m.get("name")).and_then(BplistValue::as_str), Some("Studio Display"));
/// assert_eq!(map.and_then(|m| m.get("port")).and_then(BplistValue::as_u64), Some(7000));
/// assert_eq!(map.and_then(|m| m.get("active")).and_then(BplistValue::as_bool), Some(true));
/// # Ok(())
/// # }
/// ```
pub fn parse_bplist(data: &[u8]) -> Result<BplistValue, CoreError> {
    if data.len() < 40 {
        return Err(CoreError::BinaryPlist(format!(
            "bplist00 buffer too short: {} bytes (minimum 40)",
            data.len()
        )));
    }
    if &data[0..8] != b"bplist00" {
        return Err(CoreError::BinaryPlist(
            "missing bplist00 magic header".to_string(),
        ));
    }

    let trailer = &data[data.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    let num_objects = usize::try_from(u64::from_be_bytes([
        trailer[8],
        trailer[9],
        trailer[10],
        trailer[11],
        trailer[12],
        trailer[13],
        trailer[14],
        trailer[15],
    ]))
    .map_err(|_| CoreError::BinaryPlist("num_objects exceeds platform usize".to_string()))?;
    let top_object = usize::try_from(u64::from_be_bytes([
        trailer[16],
        trailer[17],
        trailer[18],
        trailer[19],
        trailer[20],
        trailer[21],
        trailer[22],
        trailer[23],
    ]))
    .map_err(|_| CoreError::BinaryPlist("top_object exceeds platform usize".to_string()))?;
    let offset_table_offset = usize::try_from(u64::from_be_bytes([
        trailer[24],
        trailer[25],
        trailer[26],
        trailer[27],
        trailer[28],
        trailer[29],
        trailer[30],
        trailer[31],
    ]))
    .map_err(|_| {
        CoreError::BinaryPlist("offset_table_offset exceeds platform usize".to_string())
    })?;

    if !(1..=8).contains(&offset_int_size) || !(1..=8).contains(&object_ref_size) {
        return Err(CoreError::BinaryPlist(format!(
            "invalid trailer integer sizes (offset_int_size={offset_int_size}, object_ref_size={object_ref_size})"
        )));
    }
    if num_objects == 0 || top_object >= num_objects {
        return Err(CoreError::BinaryPlist(format!(
            "invalid top_object={top_object} for num_objects={num_objects}"
        )));
    }

    let offset_table_bytes = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| CoreError::BinaryPlist("offset table size overflow".to_string()))?;
    let offset_table_end = offset_table_offset
        .checked_add(offset_table_bytes)
        .ok_or_else(|| CoreError::BinaryPlist("offset table end overflow".to_string()))?;

    if offset_table_offset < 8 || offset_table_end > data.len() - 32 {
        return Err(CoreError::BinaryPlist(
            "offset table overlaps header or trailer".to_string(),
        ));
    }

    let mut remaining_bytes = data
        .len()
        .saturating_mul(8)
        .clamp(MIN_BPLIST_DECODED_BYTES, MAX_BPLIST_DECODED_BYTES);
    let offsets_mem = num_objects
        .checked_mul(std::mem::size_of::<usize>())
        .ok_or_else(|| CoreError::BinaryPlist("offset table memory overflow".to_string()))?;
    charge_bplist_bytes(&mut remaining_bytes, offsets_mem)?;

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let start = offset_table_offset + i * offset_int_size;
        let off = usize::try_from(read_be_uint(&data[start..start + offset_int_size]))
            .map_err(|_| CoreError::BinaryPlist("object offset exceeds usize".to_string()))?;
        if off < 8 || off >= offset_table_offset {
            return Err(CoreError::BinaryPlist(format!(
                "object {i} offset {off} out of object section bounds"
            )));
        }
        offsets.push(off);
    }

    // Restrict object decoding to `..offset_table_offset` so no object marker, extended length,
    // scalar payload, or reference array can ever read into the offset table or 32-byte trailer.
    let object_section = &data[..offset_table_offset];
    let mut remaining_nodes = data.len().saturating_mul(4).clamp(1024, MAX_BPLIST_NODES);
    decode_object(
        object_section,
        &offsets,
        object_ref_size,
        top_object,
        0,
        &mut remaining_nodes,
        &mut remaining_bytes,
    )
}

fn decode_object(
    data: &[u8],
    offsets: &[usize],
    object_ref_size: usize,
    obj_idx: usize,
    depth: usize,
    remaining_nodes: &mut usize,
    remaining_bytes: &mut usize,
) -> Result<BplistValue, CoreError> {
    if depth > 32 {
        return Err(CoreError::BinaryPlist(
            "maximum bplist nesting depth (32) exceeded".to_string(),
        ));
    }
    if *remaining_nodes == 0 {
        return Err(CoreError::BinaryPlist(
            "maximum bplist decoded node budget exceeded".to_string(),
        ));
    }
    *remaining_nodes -= 1;

    let &pos = offsets.get(obj_idx).ok_or_else(|| {
        CoreError::BinaryPlist(format!("object reference {obj_idx} out of bounds"))
    })?;
    if pos < 8 || pos >= data.len() {
        return Err(CoreError::BinaryPlist(format!(
            "object {obj_idx} offset {pos} out of object section bounds"
        )));
    }
    let marker = data[pos];
    let hi = marker >> 4;
    let lo = marker & 0x0f;

    match hi {
        0x0 => match lo {
            0x0 => Ok(BplistValue::Null),
            0x8 => Ok(BplistValue::Bool(false)),
            0x9 => Ok(BplistValue::Bool(true)),
            _ => Err(CoreError::BinaryPlist(format!(
                "unsupported singleton marker 0x{marker:02x}"
            ))),
        },
        0x1 => {
            // Integer: 2^lo bytes big-endian
            if lo > 4 {
                return Err(CoreError::BinaryPlist(format!(
                    "unsupported integer size exponent {lo}"
                )));
            }
            let nbytes = 1usize << lo;
            let end = pos
                .checked_add(1)
                .and_then(|v| v.checked_add(nbytes))
                .ok_or_else(|| CoreError::BinaryPlist("integer end overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist(
                    "truncated integer object".to_string(),
                ));
            }
            let raw = &data[pos + 1..end];
            if nbytes == 16 {
                let val = read_be_uint(&raw[8..16]);
                Ok(BplistValue::UInt(val))
            } else if nbytes == 8 {
                let arr: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| CoreError::BinaryPlist("invalid 8-byte integer".to_string()))?;
                let val = u64::from_be_bytes(arr);
                Ok(BplistValue::UInt(val))
            } else {
                let val = read_be_uint(raw) as i64;
                Ok(BplistValue::Int(val))
            }
        }
        0x2 => {
            // Real: 4 or 8 bytes IEEE 754 float
            if lo > 3 {
                return Err(CoreError::BinaryPlist(format!(
                    "unsupported float size exponent {lo}"
                )));
            }
            let nbytes = 1usize << lo;
            let end = pos
                .checked_add(1)
                .and_then(|v| v.checked_add(nbytes))
                .ok_or_else(|| CoreError::BinaryPlist("real end overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist("truncated real object".to_string()));
            }
            let raw = &data[pos + 1..end];
            match nbytes {
                4 => {
                    let arr: [u8; 4] = raw
                        .try_into()
                        .map_err(|_| CoreError::BinaryPlist("invalid 4-byte float".to_string()))?;
                    Ok(BplistValue::Real(f32::from_be_bytes(arr) as f64))
                }
                8 => {
                    let arr: [u8; 8] = raw
                        .try_into()
                        .map_err(|_| CoreError::BinaryPlist("invalid 8-byte float".to_string()))?;
                    Ok(BplistValue::Real(f64::from_be_bytes(arr)))
                }
                _ => Err(CoreError::BinaryPlist(format!(
                    "unsupported float byte length {nbytes}"
                ))),
            }
        }
        0x4 => {
            // Data
            let (len, payload_start) = read_object_length(data, pos + 1, lo)?;
            let end = payload_start
                .checked_add(len)
                .ok_or_else(|| CoreError::BinaryPlist("data length overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist("truncated data object".to_string()));
            }
            charge_bplist_bytes(remaining_bytes, len)?;
            Ok(BplistValue::Data(data[payload_start..end].to_vec()))
        }
        0x5 => {
            // ASCII / UTF-8 String
            let (len, payload_start) = read_object_length(data, pos + 1, lo)?;
            let end = payload_start
                .checked_add(len)
                .ok_or_else(|| CoreError::BinaryPlist("string length overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist(
                    "truncated string object".to_string(),
                ));
            }
            let raw = &data[payload_start..end];
            let s = match std::str::from_utf8(raw) {
                Ok(valid) => {
                    charge_bplist_bytes(remaining_bytes, valid.len())?;
                    valid.to_owned()
                }
                Err(_) => {
                    let max_utf8 = len.checked_mul(3).ok_or_else(|| {
                        CoreError::BinaryPlist("string length overflow".to_string())
                    })?;
                    charge_bplist_bytes(remaining_bytes, max_utf8)?;
                    String::from_utf8_lossy(raw).into_owned()
                }
            };
            Ok(BplistValue::String(s))
        }
        0x6 => {
            // UTF-16 BE String
            let (char_count, payload_start) = read_object_length(data, pos + 1, lo)?;
            let byte_len = char_count
                .checked_mul(2)
                .ok_or_else(|| CoreError::BinaryPlist("utf16 length overflow".to_string()))?;
            let end = payload_start
                .checked_add(byte_len)
                .ok_or_else(|| CoreError::BinaryPlist("utf16 end overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist(
                    "truncated utf16 string object".to_string(),
                ));
            }
            let max_utf8 = char_count.checked_mul(3).ok_or_else(|| {
                CoreError::BinaryPlist("utf16 decoded length overflow".to_string())
            })?;
            charge_bplist_bytes(remaining_bytes, max_utf8)?;
            let mut s = String::with_capacity(char_count);
            for decoded in char::decode_utf16(
                data[payload_start..end]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|chunk| u16::from_be_bytes(*chunk)),
            ) {
                s.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            Ok(BplistValue::String(s))
        }
        0xA => {
            // Array
            let (count, refs_start) = read_object_length(data, pos + 1, lo)?;
            let total_ref_bytes = count
                .checked_mul(object_ref_size)
                .ok_or_else(|| CoreError::BinaryPlist("array refs overflow".to_string()))?;
            let end = refs_start
                .checked_add(total_ref_bytes)
                .ok_or_else(|| CoreError::BinaryPlist("array end overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist("truncated array object".to_string()));
            }
            if count > *remaining_nodes {
                return Err(CoreError::BinaryPlist(
                    "maximum bplist decoded node budget exceeded".to_string(),
                ));
            }
            let array_mem = count
                .checked_mul(std::mem::size_of::<BplistValue>())
                .ok_or_else(|| CoreError::BinaryPlist("array allocation overflow".to_string()))?;
            charge_bplist_bytes(remaining_bytes, array_mem)?;
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                let r_pos = refs_start + i * object_ref_size;
                let ref_idx = usize::try_from(read_be_uint(&data[r_pos..r_pos + object_ref_size]))
                    .map_err(|_| {
                        CoreError::BinaryPlist("array object reference exceeds usize".to_string())
                    })?;
                items.push(decode_object(
                    data,
                    offsets,
                    object_ref_size,
                    ref_idx,
                    depth + 1,
                    remaining_nodes,
                    remaining_bytes,
                )?);
            }
            Ok(BplistValue::Array(items))
        }
        0xD => {
            // Dictionary
            let (count, refs_start) = read_object_length(data, pos + 1, lo)?;
            let pair_ref_bytes = count
                .checked_mul(object_ref_size)
                .and_then(|v| v.checked_mul(2))
                .ok_or_else(|| CoreError::BinaryPlist("dict refs overflow".to_string()))?;
            let end = refs_start
                .checked_add(pair_ref_bytes)
                .ok_or_else(|| CoreError::BinaryPlist("dict end overflow".to_string()))?;
            if end > data.len() {
                return Err(CoreError::BinaryPlist("truncated dict object".to_string()));
            }
            if count.saturating_mul(2) > *remaining_nodes {
                return Err(CoreError::BinaryPlist(
                    "maximum bplist decoded node budget exceeded".to_string(),
                ));
            }
            let dict_entry_mem = std::mem::size_of::<String>() + std::mem::size_of::<BplistValue>();
            let dict_mem = count
                .checked_mul(dict_entry_mem)
                .ok_or_else(|| CoreError::BinaryPlist("dict allocation overflow".to_string()))?;
            charge_bplist_bytes(remaining_bytes, dict_mem)?;
            let val_refs_start = refs_start + count * object_ref_size;
            let mut map = BTreeMap::new();
            for i in 0..count {
                let k_pos = refs_start + i * object_ref_size;
                let v_pos = val_refs_start + i * object_ref_size;
                let k_idx = usize::try_from(read_be_uint(&data[k_pos..k_pos + object_ref_size]))
                    .map_err(|_| {
                        CoreError::BinaryPlist("dict key reference exceeds usize".to_string())
                    })?;
                let v_idx = usize::try_from(read_be_uint(&data[v_pos..v_pos + object_ref_size]))
                    .map_err(|_| {
                        CoreError::BinaryPlist("dict value reference exceeds usize".to_string())
                    })?;

                let &k_off = offsets.get(k_idx).ok_or_else(|| {
                    CoreError::BinaryPlist(format!("object reference {k_idx} out of bounds"))
                })?;
                if k_off < 8 || k_off >= data.len() {
                    return Err(CoreError::BinaryPlist(format!(
                        "object {k_idx} offset {k_off} out of object section bounds"
                    )));
                }
                let k_hi = data[k_off] >> 4;
                if k_hi != 0x5 && k_hi != 0x6 {
                    return Err(CoreError::BinaryPlist(format!(
                        "bplist dictionary key must be a string, got marker 0x{:02x}",
                        data[k_off]
                    )));
                }

                let key_val = decode_object(
                    data,
                    offsets,
                    object_ref_size,
                    k_idx,
                    depth + 1,
                    remaining_nodes,
                    remaining_bytes,
                )?;
                let BplistValue::String(key_str) = key_val else {
                    return Err(CoreError::BinaryPlist(
                        "bplist dictionary key must be a string".to_string(),
                    ));
                };
                let val = decode_object(
                    data,
                    offsets,
                    object_ref_size,
                    v_idx,
                    depth + 1,
                    remaining_nodes,
                    remaining_bytes,
                )?;
                map.insert(key_str, val);
            }
            Ok(BplistValue::Dict(map))
        }
        _ => Err(CoreError::BinaryPlist(format!(
            "unsupported bplist object marker 0x{marker:02x}"
        ))),
    }
}

fn read_object_length(
    data: &[u8],
    after_marker_pos: usize,
    lo_nibble: u8,
) -> Result<(usize, usize), CoreError> {
    if lo_nibble != 0x0f {
        return Ok((lo_nibble as usize, after_marker_pos));
    }
    if after_marker_pos >= data.len() {
        return Err(CoreError::BinaryPlist(
            "truncated extended length marker".to_string(),
        ));
    }
    let int_marker = data[after_marker_pos];
    if (int_marker >> 4) != 0x1 {
        return Err(CoreError::BinaryPlist(format!(
            "expected integer marker after 0x_F length, got 0x{int_marker:02x}"
        )));
    }
    let exp = int_marker & 0x0f;
    if exp > 3 {
        return Err(CoreError::BinaryPlist(format!(
            "extended length integer size exponent {exp} too large"
        )));
    }
    let nbytes = 1usize << exp;
    let end = after_marker_pos
        .checked_add(1)
        .and_then(|v| v.checked_add(nbytes))
        .ok_or_else(|| CoreError::BinaryPlist("extended length end overflow".to_string()))?;
    if end > data.len() {
        return Err(CoreError::BinaryPlist(
            "truncated extended length integer".to_string(),
        ));
    }
    let len = usize::try_from(read_be_uint(&data[after_marker_pos + 1..end])).map_err(|_| {
        CoreError::BinaryPlist("extended length exceeds platform usize".to_string())
    })?;
    Ok((len, end))
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | (b as u64);
    }
    acc
}

/// Encodes a [`BplistValue`] tree into a valid `bplist00` binary property list byte vector.
pub fn encode_bplist(root: &BplistValue) -> Vec<u8> {
    let num_objects = count_objects(root);
    let object_ref_size: u8 = if num_objects <= 0xFF { 1 } else { 2 };

    let mut indexed_nodes: Vec<EncodedNode<'_>> = Vec::with_capacity(num_objects);
    build_indexed_nodes(root, &mut indexed_nodes);

    let mut encoded_buf = Vec::with_capacity(40 + num_objects * 12);
    encoded_buf.extend_from_slice(b"bplist00");
    let mut offsets = Vec::with_capacity(num_objects);

    for node in &indexed_nodes {
        offsets.push(encoded_buf.len());
        match node {
            EncodedNode::Null => encoded_buf.push(0x00),
            EncodedNode::Bool(false) => encoded_buf.push(0x08),
            EncodedNode::Bool(true) => encoded_buf.push(0x09),
            EncodedNode::UInt(v) => {
                if *v <= i64::MAX as u64 {
                    encoded_buf.push(0x13); // 8-byte int
                    encoded_buf.extend_from_slice(&v.to_be_bytes());
                } else {
                    // Apple bplist00 encodes u64 >= 2^63 as a 16-byte big-endian integer (0x14)
                    encoded_buf.push(0x14);
                    encoded_buf.extend_from_slice(&[0u8; 8]);
                    encoded_buf.extend_from_slice(&v.to_be_bytes());
                }
            }
            EncodedNode::Int(v) => {
                encoded_buf.push(0x13); // 8-byte signed int
                encoded_buf.extend_from_slice(&(*v as u64).to_be_bytes());
            }
            EncodedNode::Real(f) => {
                encoded_buf.push(0x23); // 8-byte float
                encoded_buf.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            EncodedNode::Data(bytes) => {
                write_type_and_len(&mut encoded_buf, 0x40, bytes.len());
                encoded_buf.extend_from_slice(bytes);
            }
            EncodedNode::String(s) => {
                let bytes = s.as_bytes();
                write_type_and_len(&mut encoded_buf, 0x50, bytes.len());
                encoded_buf.extend_from_slice(bytes);
            }
            EncodedNode::Array(children) => {
                write_type_and_len(&mut encoded_buf, 0xA0, children.len());
                for &child_idx in children {
                    write_ref(&mut encoded_buf, child_idx, object_ref_size);
                }
            }
            EncodedNode::Dict(pairs) => {
                write_type_and_len(&mut encoded_buf, 0xD0, pairs.len());
                for &(k_idx, _) in pairs {
                    write_ref(&mut encoded_buf, k_idx, object_ref_size);
                }
                for &(_, v_idx) in pairs {
                    write_ref(&mut encoded_buf, v_idx, object_ref_size);
                }
            }
        }
    }

    let offset_table_offset = encoded_buf.len();
    let offset_int_size: u8 = if offset_table_offset <= 0xFF {
        1
    } else if offset_table_offset <= 0xFFFF {
        2
    } else {
        4
    };

    for off in offsets {
        match offset_int_size {
            1 => encoded_buf.push(off as u8),
            2 => encoded_buf.extend_from_slice(&(off as u16).to_be_bytes()),
            _ => encoded_buf.extend_from_slice(&(off as u32).to_be_bytes()),
        }
    }

    // 32-byte trailer
    let mut trailer = [0u8; 32];
    trailer[6] = offset_int_size;
    trailer[7] = object_ref_size;
    trailer[8..16].copy_from_slice(&(indexed_nodes.len() as u64).to_be_bytes());
    trailer[16..24].copy_from_slice(&0u64.to_be_bytes()); // top_object = 0
    trailer[24..32].copy_from_slice(&(offset_table_offset as u64).to_be_bytes());
    encoded_buf.extend_from_slice(&trailer);

    encoded_buf
}

enum EncodedNode<'a> {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Real(f64),
    Data(&'a [u8]),
    String(&'a str),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

fn count_objects(val: &BplistValue) -> usize {
    match val {
        BplistValue::Array(items) => 1 + items.iter().map(count_objects).sum::<usize>(),
        BplistValue::Dict(map) => 1 + map.values().map(|v| 1 + count_objects(v)).sum::<usize>(),
        _ => 1,
    }
}

fn build_indexed_nodes<'a>(val: &'a BplistValue, nodes: &mut Vec<EncodedNode<'a>>) -> usize {
    let idx = nodes.len();
    nodes.push(EncodedNode::Null); // placeholder
    let resolved = match val {
        BplistValue::Null => EncodedNode::Null,
        BplistValue::Bool(b) => EncodedNode::Bool(*b),
        BplistValue::Int(i) => EncodedNode::Int(*i),
        BplistValue::UInt(u) => EncodedNode::UInt(*u),
        BplistValue::Real(f) => EncodedNode::Real(*f),
        BplistValue::Data(d) => EncodedNode::Data(d.as_slice()),
        BplistValue::String(s) => EncodedNode::String(s.as_str()),
        BplistValue::Array(items) => {
            let mut child_indices = Vec::with_capacity(items.len());
            for item in items {
                child_indices.push(build_indexed_nodes(item, nodes));
            }
            EncodedNode::Array(child_indices)
        }
        BplistValue::Dict(map) => {
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map {
                let k_idx = nodes.len();
                nodes.push(EncodedNode::String(k.as_str()));
                let v_idx = build_indexed_nodes(v, nodes);
                pairs.push((k_idx, v_idx));
            }
            EncodedNode::Dict(pairs)
        }
    };
    nodes[idx] = resolved;
    idx
}

fn write_type_and_len(buf: &mut Vec<u8>, high_nibble: u8, len: usize) {
    if len < 0x0F {
        buf.push(high_nibble | (len as u8));
    } else {
        buf.push(high_nibble | 0x0F);
        if len <= 0xFF {
            buf.push(0x10);
            buf.push(len as u8);
        } else if len <= 0xFFFF {
            buf.push(0x11);
            buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            buf.push(0x12);
            buf.extend_from_slice(&(len as u32).to_be_bytes());
        }
    }
}

fn write_ref(buf: &mut Vec<u8>, idx: usize, ref_size: u8) {
    if ref_size == 1 {
        buf.push(idx as u8);
    } else {
        buf.extend_from_slice(&(idx as u16).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_raw_bplist(object_section_bytes: &[u8], offsets: &[u8], top_object: u64) -> Vec<u8> {
        let mut buf = Vec::from(&b"bplist00"[..]);
        buf.extend_from_slice(object_section_bytes);
        let offset_table_offset = buf.len() as u64;
        buf.extend_from_slice(offsets);

        let mut trailer = [0u8; 32];
        trailer[6] = 1; // offset_int_size
        trailer[7] = 1; // object_ref_size
        trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&top_object.to_be_bytes());
        trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
        buf.extend_from_slice(&trailer);
        buf
    }

    #[test]
    fn test_bplist_rejects_truncated_objects_at_offset_table_boundary() {
        // 3-byte object section claiming an 8-byte integer (0x13 = 2^3 = 8 bytes)
        let trunc_int = build_raw_bplist(&[0x13, 0x01, 0x02], &[0x08], 0);
        assert!(matches!(
            parse_bplist(&trunc_int),
            Err(CoreError::BinaryPlist(_))
        ));

        // 3-byte object section claiming a 10-byte Data payload (0x4A = 10 bytes)
        let trunc_data = build_raw_bplist(&[0x4A, 0xAA, 0xBB], &[0x08], 0);
        assert!(matches!(
            parse_bplist(&trunc_data),
            Err(CoreError::BinaryPlist(_))
        ));

        // 1-byte object section with 0x4F extended-length marker missing length int
        let trunc_ext = build_raw_bplist(&[0x4F], &[0x08], 0);
        assert!(matches!(
            parse_bplist(&trunc_ext),
            Err(CoreError::BinaryPlist(_))
        ));
    }

    #[test]
    fn test_bplist_rejects_exponential_dag_depth_15_and_31_without_oom() {
        for depth in [15usize, 31usize] {
            let mut objects = Vec::new();
            let mut offsets = Vec::new();
            for i in 0..depth {
                offsets.push((8 + objects.len()) as u8);
                let child = (i + 1) as u8;
                objects.extend_from_slice(&[0xA2, child, child]);
            }
            // Leaf Bool(true)
            offsets.push((8 + objects.len()) as u8);
            objects.push(0x09);

            let dag = build_raw_bplist(&objects, &offsets, 0);
            assert!(
                matches!(parse_bplist(&dag), Err(CoreError::BinaryPlist(_))),
                "expected node budget error for depth={depth} exponential DAG"
            );
        }
    }

    #[test]
    fn test_bplist_as_u64_and_roundtrip() {
        assert_eq!(BplistValue::Int(-1).as_u64(), None);
        assert_eq!(BplistValue::Int(42).as_u64(), Some(42));
        assert_eq!(BplistValue::UInt(u64::MAX).as_u64(), Some(u64::MAX));

        let mut dict = BTreeMap::new();
        dict.insert("flag".to_string(), BplistValue::Bool(true));
        dict.insert("count".to_string(), BplistValue::UInt(123456));
        dict.insert("big".to_string(), BplistValue::UInt(u64::MAX));
        dict.insert(
            "name".to_string(),
            BplistValue::String("ThrowBeam".to_string()),
        );
        dict.insert("blob".to_string(), BplistValue::Data(vec![1, 2, 3, 4]));
        dict.insert(
            "arr".to_string(),
            BplistValue::Array(vec![BplistValue::Null, BplistValue::Bool(false)]),
        );
        let root = BplistValue::Dict(dict);

        let encoded = encode_bplist(&root);
        let decoded = parse_bplist(&encoded).expect("roundtrip parse");
        assert_eq!(decoded, root);
    }

    fn build_raw_bplist_u32_offsets(
        object_section_bytes: &[u8],
        offsets: &[u32],
        object_ref_size: u8,
        top_object: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + object_section_bytes.len() + offsets.len() * 4 + 32);
        buf.extend_from_slice(b"bplist00");
        buf.extend_from_slice(object_section_bytes);
        let offset_table_offset = buf.len() as u64;
        for &off in offsets {
            buf.extend_from_slice(&off.to_be_bytes());
        }

        let mut trailer = [0u8; 32];
        trailer[6] = 4; // offset_int_size = 4 bytes
        trailer[7] = object_ref_size;
        trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&top_object.to_be_bytes());
        trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
        buf.extend_from_slice(&trailer);
        buf
    }

    #[test]
    fn test_bplist_rejects_shared_object_dag_memory_bomb() {
        use std::time::{Duration, Instant};

        // 1. Array of 10,000 refs all pointing to a single 64 KiB Data blob (~640 MiB naive expansion).
        let mut objects = Vec::new();
        let arr_off = 8u32;
        write_type_and_len(&mut objects, 0xA0, 10_000);
        objects.extend(std::iter::repeat_n(1u8, 10_000));

        let blob_off = (8 + objects.len()) as u32;
        let blob_len = 64 * 1024;
        write_type_and_len(&mut objects, 0x40, blob_len);
        objects.extend(std::iter::repeat_n(0xABu8, blob_len));

        let data_bomb = build_raw_bplist_u32_offsets(&objects, &[arr_off, blob_off], 1, 0);
        let started = Instant::now();
        let err = parse_bplist(&data_bomb).expect_err("shared Data DAG bomb must be rejected");
        let elapsed = started.elapsed();
        assert!(
            matches!(&err, CoreError::BinaryPlist(msg) if msg.contains("memory budget")),
            "expected decoded memory budget error, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "shared Data DAG bomb rejection took too long: {elapsed:?}"
        );

        // 2. Array of 10,000 refs pointing to a single 32 KiB UTF-8 String blob (~320 MiB naive).
        let mut str_objects = Vec::new();
        let str_arr_off = 8u32;
        write_type_and_len(&mut str_objects, 0xA0, 10_000);
        str_objects.extend(std::iter::repeat_n(1u8, 10_000));
        let str_off = (8 + str_objects.len()) as u32;
        write_type_and_len(&mut str_objects, 0x50, 32 * 1024);
        str_objects.extend(std::iter::repeat_n(b'A', 32 * 1024));
        let str_bomb = build_raw_bplist_u32_offsets(&str_objects, &[str_arr_off, str_off], 1, 0);
        assert!(
            matches!(
                parse_bplist(&str_bomb),
                Err(CoreError::BinaryPlist(msg)) if msg.contains("memory budget")
            ),
            "shared UTF-8 String DAG bomb must hit memory budget"
        );

        // 3. Array of 10,000 refs pointing to a single 16,384-char UTF-16 BE String blob.
        let mut u16_objects = Vec::new();
        let u16_arr_off = 8u32;
        write_type_and_len(&mut u16_objects, 0xA0, 10_000);
        u16_objects.extend(std::iter::repeat_n(1u8, 10_000));
        let u16_off = (8 + u16_objects.len()) as u32;
        write_type_and_len(&mut u16_objects, 0x60, 16 * 1024);
        for _ in 0..(16 * 1024) {
            u16_objects.extend_from_slice(&0x0041u16.to_be_bytes());
        }
        let u16_bomb = build_raw_bplist_u32_offsets(&u16_objects, &[u16_arr_off, u16_off], 1, 0);
        assert!(
            matches!(
                parse_bplist(&u16_bomb),
                Err(CoreError::BinaryPlist(msg)) if msg.contains("memory budget")
            ),
            "shared UTF-16 String DAG bomb must hit memory budget"
        );

        // 4. Dict with 10,000 entries sharing a single 64 KiB Data value.
        let mut dict_objects = Vec::new();
        let dict_off = 8u32;
        write_type_and_len(&mut dict_objects, 0xD0, 10_000);
        dict_objects.extend(std::iter::repeat_n(1u8, 10_000)); // keys -> obj 1 ("k")
        dict_objects.extend(std::iter::repeat_n(2u8, 10_000)); // vals -> obj 2 (64 KiB blob)
        let key_off = (8 + dict_objects.len()) as u32;
        dict_objects.extend_from_slice(&[0x51, b'k']);
        let val_off = (8 + dict_objects.len()) as u32;
        write_type_and_len(&mut dict_objects, 0x40, blob_len);
        dict_objects.extend(std::iter::repeat_n(0xCDu8, blob_len));
        let dict_bomb =
            build_raw_bplist_u32_offsets(&dict_objects, &[dict_off, key_off, val_off], 1, 0);
        assert!(
            matches!(
                parse_bplist(&dict_bomb),
                Err(CoreError::BinaryPlist(msg)) if msg.contains("memory budget")
            ),
            "shared Dict value DAG bomb must hit memory budget"
        );
    }

    #[test]
    fn test_bplist_rejects_non_string_dict_keys_and_accepts_utf16_keys() {
        // Dict with Data key -> must be rejected instead of unbounded Debug-formatting.
        let mut bad_data_key = Vec::new();
        let dict_off = 8u8;
        bad_data_key.extend_from_slice(&[0xD1, 0x01, 0x02]);
        let key_off = (8 + bad_data_key.len()) as u8;
        bad_data_key.extend_from_slice(&[0x44, 0xDE, 0xAD, 0xBE, 0xEF]); // Data key
        let val_off = (8 + bad_data_key.len()) as u8;
        bad_data_key.push(0x09); // Bool(true)
        let pkt_data_key = build_raw_bplist(&bad_data_key, &[dict_off, key_off, val_off], 0);
        assert!(
            matches!(
                parse_bplist(&pkt_data_key),
                Err(CoreError::BinaryPlist(msg)) if msg.contains("dictionary key must be a string")
            ),
            "non-string Data dict key must be rejected"
        );

        // Dict with Int key -> must also be rejected.
        let mut bad_int_key = Vec::new();
        let dict_off2 = 8u8;
        bad_int_key.extend_from_slice(&[0xD1, 0x01, 0x02]);
        let key_off2 = (8 + bad_int_key.len()) as u8;
        bad_int_key.extend_from_slice(&[0x10, 0x2A]); // Int(42)
        let val_off2 = (8 + bad_int_key.len()) as u8;
        bad_int_key.push(0x09);
        let pkt_int_key = build_raw_bplist(&bad_int_key, &[dict_off2, key_off2, val_off2], 0);
        assert!(
            matches!(
                parse_bplist(&pkt_int_key),
                Err(CoreError::BinaryPlist(msg)) if msg.contains("dictionary key must be a string")
            ),
            "non-string Int dict key must be rejected"
        );

        // Valid Dict with UTF-16 BE (0x6) string key "hi" -> must parse cleanly.
        let mut utf16_key = Vec::new();
        let dict_off3 = 8u8;
        utf16_key.extend_from_slice(&[0xD1, 0x01, 0x02]);
        let key_off3 = (8 + utf16_key.len()) as u8;
        utf16_key.extend_from_slice(&[0x62, 0x00, b'h', 0x00, b'i']); // UTF-16 BE "hi"
        let val_off3 = (8 + utf16_key.len()) as u8;
        utf16_key.push(0x09); // Bool(true)
        let pkt_utf16 = build_raw_bplist(&utf16_key, &[dict_off3, key_off3, val_off3], 0);
        let parsed = parse_bplist(&pkt_utf16).expect("UTF-16 string dict key must succeed");
        assert_eq!(
            parsed
                .as_dict()
                .and_then(|d| d.get("hi"))
                .and_then(BplistValue::as_bool),
            Some(true)
        );
    }
}
