//! Mapping between Linux attribute names and XFS namespace flags.
//!
//! XFS stores the name without its namespace prefix and records the namespace
//! in the entry flags: no flag is `user.`, `XFS_ATTR_ROOT` is `trusted.` (or
//! `system.` for kernel ACLs) and `XFS_ATTR_SECURE` is `security.`.

use fs_abstraction::{FsError, FsResult};
use xfs_rs::attr::{AclEntryTag, PosixAcl, XFS_ATTR_PARENT, XFS_ATTR_ROOT, XFS_ATTR_SECURE};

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
    } else if let Some(suffix) = name.strip_prefix("parent.") {
        // Parent-pointer namespace: the suffix is the directory entry name.
        (XFS_ATTR_PARENT, suffix)
    } else {
        return Err(FsError::NotSupported);
    };
    Ok((flags, suffix.as_bytes()))
}

/// Present a stored attribute name with its namespace prefix.
pub(crate) fn name_from_flags(name: &str, flags: u8) -> String {
    let prefix = if flags & XFS_ATTR_PARENT != 0 {
        "parent."
    } else if flags & XFS_ATTR_SECURE != 0 {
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

/// Encode ACL entries in the XFS on-disk `struct xfs_acl` layout.
pub(crate) fn encode_acl(entries: &[(AclEntryTag, u32, u8)]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 + entries.len() * 12);
    raw.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (tag, id, perm) in entries {
        raw.extend_from_slice(&(*tag as u16 as u32).to_be_bytes());
        raw.extend_from_slice(&id.to_be_bytes());
        raw.extend_from_slice(&u16::from(*perm).to_be_bytes());
        raw.extend_from_slice(&0u16.to_be_bytes());
    }
    raw
}

/// Apply a parent directory's default ACL to a newly created inode.
///
/// The requested `mode` masks every class (Linux's `acl_create_masq`): the
/// owner entry by the owner bits, the mask (or owning-group entry) by the
/// group bits, other by the other bits, and named entries by the group bits.
/// Returns the resulting mode and the encoded access ACL.
pub(crate) fn inherit_acl(default_acl: &[u8], mode: u32) -> FsResult<(u32, Vec<u8>)> {
    let acl = PosixAcl::parse(default_acl)?;
    let mut owner = 0u8;
    let mut group_obj = 0u8;
    let mut other = 0u8;
    let mut mask = None;
    let mut named: Vec<(AclEntryTag, u32, u8)> = Vec::new();
    for entry in acl.entries() {
        match entry.tag {
            AclEntryTag::UserObj => owner = entry.perm,
            AclEntryTag::GroupObj => group_obj = entry.perm,
            AclEntryTag::Mask => mask = Some(entry.perm),
            AclEntryTag::Other => other = entry.perm,
            AclEntryTag::User | AclEntryTag::Group => {
                named.push((entry.tag, entry.id, entry.perm));
            }
        }
    }

    let owner_mask = ((mode >> 6) & 7) as u8;
    let group_mask = ((mode >> 3) & 7) as u8;
    let other_mask = (mode & 7) as u8;
    owner &= owner_mask;
    other &= other_mask;
    let group_bits = if let Some(mask_perm) = mask {
        for entry in &mut named {
            entry.2 &= group_mask;
        }
        let mask_perm = mask_perm & group_mask;
        mask = Some(mask_perm);
        mask_perm
    } else {
        group_obj &= group_mask;
        group_obj
    };

    let derived_mode = (u32::from(owner) << 6) | (u32::from(group_bits) << 3) | u32::from(other);
    let mut entries = vec![(AclEntryTag::UserObj, u32::MAX, owner)];
    entries.extend(
        named
            .iter()
            .filter(|(tag, ..)| *tag == AclEntryTag::User)
            .copied(),
    );
    entries.push((AclEntryTag::GroupObj, u32::MAX, group_obj));
    entries.extend(
        named
            .iter()
            .filter(|(tag, ..)| *tag == AclEntryTag::Group)
            .copied(),
    );
    if let Some(mask) = mask {
        entries.push((AclEntryTag::Mask, u32::MAX, mask));
    }
    entries.push((AclEntryTag::Other, u32::MAX, other));
    Ok((derived_mode, encode_acl(&entries)))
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

    #[test]
    fn default_acl_masks_the_mode_and_encodes_an_access_acl() {
        let default = encode_acl(&[
            (AclEntryTag::UserObj, u32::MAX, 7),
            (AclEntryTag::GroupObj, u32::MAX, 5),
            (AclEntryTag::Mask, u32::MAX, 5),
            (AclEntryTag::Other, u32::MAX, 0),
        ]);
        let (mode, access) = inherit_acl(&default, 0o644).unwrap();
        assert_eq!(mode, 0o640);
        assert_ne!(mode, 0o644);
        let parsed = PosixAcl::parse(&access).unwrap();
        let entries: Vec<_> = parsed
            .entries()
            .iter()
            .map(|entry| (entry.tag, entry.perm))
            .collect();
        assert!(entries.contains(&(AclEntryTag::UserObj, 6)));
        assert!(entries.contains(&(AclEntryTag::Mask, 4)));
        assert!(entries.contains(&(AclEntryTag::Other, 0)));
    }

    #[test]
    fn named_entries_are_masked_by_the_group_bits() {
        let default = encode_acl(&[
            (AclEntryTag::UserObj, u32::MAX, 7),
            (AclEntryTag::User, 1000, 7),
            (AclEntryTag::GroupObj, u32::MAX, 7),
            (AclEntryTag::Mask, u32::MAX, 7),
            (AclEntryTag::Other, u32::MAX, 7),
        ]);
        let (mode, access) = inherit_acl(&default, 0o750).unwrap();
        assert_eq!(mode, 0o750);
        let parsed = PosixAcl::parse(&access).unwrap();
        assert!(parsed
            .entries()
            .iter()
            .any(|entry| entry.tag == AclEntryTag::User && entry.id == 1000 && entry.perm == 5));
    }

    #[test]
    fn malformed_default_acls_are_rejected() {
        assert!(inherit_acl(&[0, 0, 0], 0o644).is_err());
        assert!(inherit_acl(&[], 0o644).is_err());
    }
}
