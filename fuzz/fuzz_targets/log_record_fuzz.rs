#![no_main]

use libfuzzer_sys::fuzz_target;
use xfs_rs::log_format::{decode_record, decode_record_header};

fuzz_target!(|data: &[u8]| {
    let uuid = [0u8; 16];
    let _ = decode_record_header(data, uuid);
    let _ = decode_record(data, uuid);
});
