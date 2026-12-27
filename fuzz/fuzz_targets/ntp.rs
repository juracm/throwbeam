// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use throwbeam_core::{
    pack_ntp_timing_response, unpack_ntp_time_announce, NtpTimingMachine, NtpTimingPacket,
    TimingClock,
};

fuzz_target!(|data: &[u8]| {
    let _ = NtpTimingPacket::unpack(data);
    let _ = pack_ntp_timing_response(data, 0x1000_0000_0000_0000, 0x1000_0000_0000_0001);
    let _ = unpack_ntp_time_announce(data);

    let clock = Arc::new(TimingClock::new(0, 0));
    let mut machine = NtpTimingMachine::new(clock, 7011);
    machine.start(1_000_000_000);
    let _ = machine.handle_datagram(2_000_000_000, 7011, data);
});
