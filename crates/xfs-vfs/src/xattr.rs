//! Mapping between Linux attribute names and XFS namespace flags.
//!
//! XFS stores the name without its namespace prefix and records the namespace
//! in the entry flags: no flag is `user.`, `XFS_ATTR_ROOT` is `trusted.` (or
//! `system.` for kernel ACLs) and `XFS_ATTR_SECURE` is `security.`.

use fs_abstraction::{FsError, FsResult};
use xfs_rs::attr::{XFS_ATTR_ROOT, XFS_ATTR_SECURE};

/// Split a namespaced attribute name into XFS flags and the stored suffix.
pub(crate) fn namespace_from_name(name: &str) -> FsResult<(u8, &[u8])> {
    let (flags, suffix) = if let Some(suffix) = name.strip_prefix("user.") {
        (0, suffix)
    } else if let Some(suffix) = name.strip_prefix("trusted.") {
        (XFS_ATTR_ROOT, suffix)
    } else if let Some(suffix) = name.strip_prefix("security.") {
        (XFS_ATTR_SECURE, suffix)
    } else if let Some(suffix) = name.strip_prefix("system.") {
        (XFS_ATTR_ROOT, suffix)
    } else {
        return Err(FsError::NotSupported);
    };
    Ok((flags, suffix.as_bytes()))
}

/// Present a stored attribute name with its namespace prefix.
pub(crate) fn name_from_flags(name: &str, flags: u8) -> String {
    let prefix = if flags & XFS_ATTR_SECURE != 0 {
        "security."
    } else if flags & XFS_ATTR_ROOT != 0 {
        if name.starts_with("posix_acl") || name.starts_with("SGI_ACL") {
            "system."
        } else {
            "trusted."
        }
    } else {
        "user."
    };
    format!("{prefix}{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_round_trip() {
        for name in [
            "user.one",
            "trusted.two",
            "security.three",
            "system.posix_acl_access",
        ] {
            let (flags, suffix) = namespace_from_name(name).unwrap();
            let suffix = std::str::from_utf8(suffix).unwrap();
            assert_eq!(name_from_flags(suffix, flags), name);
        }
        assert!(namespace_from_name("other.four").is_err());
    }
}
