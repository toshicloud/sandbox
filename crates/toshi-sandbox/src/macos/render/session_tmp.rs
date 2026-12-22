//! `policy.session_tmp_parent`: the folder this session's `TMPDIR` sits in, whose other entries, the other sessions'
//! temp folders, the profile hides. A parent the rules couldn't hold, or that would hide more than temp folders, is
//! refused rather than dropped.

use std::path::Path;

use crate::{SandboxError, policy};

use super::cache_root::{at_or_under_apfs, norm_apfs, overlaps_apfs};
use super::{is_under, shared_temp};

/// The checked parent, or `None` when the policy names none.
pub(super) fn parent(
    raw: &str,
    tmp: Option<&str>,
    home: &str,
    backend: &str,
) -> Result<Option<String>, SandboxError> {
    if raw.is_empty() {
        return Ok(None);
    }
    let refuse = |why: &str| {
        SandboxError::invalid_argument("policy.session_tmp_parent", format!("{raw:?} {why}"))
    };
    let parent = policy::absolute(raw).map_err(|why| refuse(&why))?;
    if parent.contains(['*', '?', '[', '{']) {
        return Err(refuse("is a pattern, not a folder"));
    }
    let Some(tmp) = tmp else {
        return Err(refuse("needs the session's own TMPDIR in policy.env"));
    };
    if shared_temp(&parent) || shared_temp(&norm_apfs(&parent)) {
        return Err(refuse(
            "is, or holds, a temp folder other programs write too",
        ));
    }
    if at_or_under_apfs(home, &parent) {
        return Err(refuse("is HOME or a folder above it"));
    }
    if overlaps_apfs(&parent, backend) {
        return Err(refuse("overlaps the backend's root"));
    }
    if Path::new(tmp).parent() != Some(Path::new(&parent)) {
        return Err(refuse(&format!("isn't the folder TMPDIR {tmp} sits in")));
    }
    Ok(Some(parent))
}

/// The folders a rename of which would move `parent` out from under its rules: itself and each one above it that
/// some writable root holds. Unlike a deny's guards these include a folder above a nested root, since a session's
/// `TMPDIR` is often a root of its own.
pub(super) fn rename_guards(roots: &[String], parent: &str) -> Vec<String> {
    Path::new(parent)
        .ancestors()
        .filter_map(Path::to_str)
        .take_while(|path| roots.iter().any(|root| is_under(path, root)))
        .map(str::to_string)
        .collect()
}
