#![no_main]

use libfuzzer_sys::fuzz_target;
use xfs_rs::{directory::parse_shortform_directory, dir_write::parse_block_directory};

fuzz_target!(|data: &[u8]| {
    for has_ftype in [false, true] {
        if let Ok((_, entries)) = parse_shortform_directory(data, has_ftype) {
            for entry in entries.take(1024) {
                if entry.is_err() {
                    break;
                }
            }
        }
        let _ = parse_block_directory(data, has_ftype);
    }
});
