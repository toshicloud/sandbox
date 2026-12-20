//! Expand named path groups from a caller's deny lists.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub const DEFAULT_DENY_LISTS: &str = include_str!("deny-lists.json");

#[derive(Deserialize)]
struct RawDenyLists {
    version: u32,
    path_groups: BTreeMap<String, Vec<String>>,
    credential_paths: Vec<String>,
    credential_path_exceptions: Vec<String>,
    strict_read_exceptions: Vec<String>,
    protected_paths: Vec<String>,
    #[serde(default)]
    instruction_paths: Vec<String>,
}

/// Expanded filesystem rules. Use [`Self::parse`] for versioned JSON containing `@group` references.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRules {
    pub path_groups: BTreeMap<String, Vec<String>>,
    pub credential_paths: Vec<String>,
    pub credential_path_exceptions: Vec<String>,
    pub strict_read_exceptions: Vec<String>,
    pub protected_paths: Vec<String>,
    pub instruction_paths: Vec<String>,
}

impl PolicyRules {
    pub fn bundled() -> Result<&'static Self, &'static str> {
        static LISTS: OnceLock<Result<PolicyRules, String>> = OnceLock::new();
        LISTS
            .get_or_init(|| Self::parse(DEFAULT_DENY_LISTS))
            .as_ref()
            .map_err(String::as_str)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawDenyLists = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if raw.version != 1 {
            return Err(format!("version {} is not 1", raw.version));
        }
        let lists = Self {
            credential_paths: expand_checked(&raw, "credential_paths", &raw.credential_paths)?,
            credential_path_exceptions: expand_checked(
                &raw,
                "credential_path_exceptions",
                &raw.credential_path_exceptions,
            )?,
            strict_read_exceptions: expand_checked(
                &raw,
                "strict_read_exceptions",
                &raw.strict_read_exceptions,
            )?,
            protected_paths: expand_checked(&raw, "protected_paths", &raw.protected_paths)?,
            instruction_paths: expand_checked(&raw, "instruction_paths", &raw.instruction_paths)?,
            path_groups: raw.path_groups,
        };
        if lists.credential_paths.is_empty() || lists.protected_paths.is_empty() {
            return Err("credential_paths and protected_paths must not be empty".into());
        }
        Ok(lists)
    }
}

fn expand_checked(raw: &RawDenyLists, list: &str, items: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let patterns = match item.strip_prefix('@') {
            Some(name) => {
                let group = raw
                    .path_groups
                    .get(name)
                    .ok_or_else(|| format!("{list} names @{name}, which no path group defines"))?;
                if group.is_empty() {
                    return Err(format!("{list} names @{name}, which is empty"));
                }
                group.as_slice()
            }
            None => std::slice::from_ref(item),
        };
        for pattern in patterns {
            if !(pattern.starts_with("~/") || pattern.starts_with("**/")) {
                return Err(format!(
                    "{list}: {pattern:?} starts with neither ~/ nor **/"
                ));
            }
            if !out.contains(pattern) {
                out.push(pattern.clone());
            }
        }
    }
    Ok(out)
}
