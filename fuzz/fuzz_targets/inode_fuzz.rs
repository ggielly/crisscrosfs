#![no_main]

use libfuzzer_sys::fuzz_target;
use xfs_rs::Inode;

fuzz_target!(|data: &[u8]| {
    for size in [256usize, 512, 1024, 2048] {
        if let Ok(inode) = Inode::parse(data, size) {
            let _ = inode.verify_crc(data, size);
        }
    }
});
