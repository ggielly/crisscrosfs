use proptest::prelude::*;
use xfs_rs::{
    dir_write::parse_block_directory,
    directory::parse_shortform_directory,
    freespace::{AllocBtreeBlock, AllocKey, AllocPtr, AllocRec},
    log_format::{decode_record, decode_record_header},
    superblock::Superblock,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10000))]

    #[test]
    fn superblock_parse_never_panics(data: Vec<u8>) {
        // The parser should never panic, regardless of input
        let _ = Superblock::parse(&data);
    }

    #[test]
    fn inode_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        // Parse with a default inode size of 256 bytes
        let _ = xfs_rs::inode::Inode::parse(&data, 256);
    }

    // ── Allocator B+tree parsers must never panic ─────────────────────────
    // These parsers are called on untrusted on-disk data along write paths;
    // panicking on malformed input would be a DoS.

    #[test]
    fn alloc_rec_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..64)
    ) {
        let _ = AllocRec::parse(&data);
    }

    #[test]
    fn alloc_key_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..64)
    ) {
        let _ = AllocKey::parse(&data);
    }

    #[test]
    fn alloc_ptr_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..64)
    ) {
        let _ = AllocPtr::parse(&data);
    }

    #[test]
    fn alloc_btree_block_parse_v4_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        let _ = AllocBtreeBlock::parse(&data, false);
    }

    #[test]
    fn alloc_btree_block_parse_v5_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..4096)
    ) {
        let _ = AllocBtreeBlock::parse(&data, true);
    }

    // ── Log and directory decoders also consume untrusted bytes ──────────

    #[test]
    fn log_record_decode_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..2048)
    ) {
        let uuid = [0u8; 16];
        let _ = decode_record_header(&data, uuid);
        let _ = decode_record(&data, uuid);
    }

    #[test]
    fn shortform_directory_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..4096),
        has_ftype: bool
    ) {
        if let Ok((_, entries)) = parse_shortform_directory(&data, has_ftype) {
            for (index, entry) in entries.enumerate() {
                if index >= 1024 || entry.is_err() {
                    break;
                }
            }
        }
    }

    #[test]
    fn block_directory_parse_never_panics(
        data in proptest::collection::vec(any::<u8>(), 0..4096),
        has_ftype: bool
    ) {
        let _ = parse_block_directory(&data, has_ftype);
    }
}
