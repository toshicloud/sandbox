//! Environment-variable name hygiene: which names hijack a child's execution, which carry a secret, and which a
//! session may not inject.
//!
//! Every check is ASCII case-insensitive, so `glibc_tunables` is held to the same rule as `GLIBC_TUNABLES`.

/// Exact names that hijack a spawned program's loader, shell startup, VCS helpers, proxying or Nix config.
const DANGEROUS_EXACT: [&str; 33] = [
    "SSH_AUTH_SOCK",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "PROMPT_COMMAND",
    "PS0",
    "PS1",
    "PS4",
    "SHELLOPTS",
    "CDPATH",
    "IFS",
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "LOCPATH",
    "GETCONF_DIR",
    "NLSPATH",
    "MALLOC_TRACE",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "JAVA_TOOL_OPTIONS",
    "NO_PROXY",
    "HOSTALIASES",
    "NIX_CONFIG",
    "NIX_CONF_DIR",
    "NIX_USER_CONF_FILES",
    "NIX_SSHOPTS",
];

/// Name prefixes that hijack a spawned program or reach agent-internal settings.
const DANGEROUS_PREFIXES: [&str; 6] = [
    "LD_",
    "DYLD_",
    "PYTHON",
    "TOSHI_AGENT_",
    "DIRENV_",
    "GIT_CONFIG_",
];

/// Name suffixes that redirect traffic or install hook shims.
const DANGEROUS_SUFFIXES: [&str; 2] = ["_PROXY", "_HOOK_PATH"];

/// Substrings of a secret-bearing name, matched against its ASCII-uppercased copy.
const SECRET_SUBSTRINGS: [&str; 19] = [
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "CREDENTIAL",
    "AUTH",
    "BEARER",
    "COOKIE",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "_KEY",
    "DATABASE_URL",
    "CONNECTION_STRING",
    "PGPASS",
];

/// Suffix of a personal access token's name (`*_PAT`).
const SECRET_SUFFIX: &str = "_PAT";

/// Exact secret-bearing name: the forwarded SSH agent socket.
const SECRET_EXACT: &str = "SSH_AUTH_SOCK";

/// Benign names the `AUTH` substring reaches; they stay secret when another pattern matches them.
const NOT_SECRET_AUTH: [&str; 4] = [
    "XAUTHORITY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
];

/// Prefix of the X keyboard names the `_KEY` substring reaches; they stay secret when another pattern matches.
const NOT_SECRET_KEY_PREFIX: &str = "XKB_";

fn has_prefix_ignore_case(name: &str, prefix: &str) -> bool {
    name.len() >= prefix.len()
        && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn has_suffix_ignore_case(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Whether `name` hijacks a spawned program's execution: a loader, shell-startup, interpreter-option, VCS-helper,
/// proxy, Nix-config, direnv, hook-shim or agent-internal variable.
///
/// `PATH` is not one: a direct exec rewrites it, and only a request's injection of it is refused
/// (see [`is_denied_session_env`]).
pub fn is_dangerous_exec_env(name: &str) -> bool {
    DANGEROUS_EXACT
        .iter()
        .any(|denied| denied.eq_ignore_ascii_case(name))
        || DANGEROUS_PREFIXES
            .iter()
            .any(|prefix| has_prefix_ignore_case(name, prefix))
        || DANGEROUS_SUFFIXES
            .iter()
            .any(|suffix| has_suffix_ignore_case(name, suffix))
}

/// Whether `name` carries a secret by its name: a secret substring, a `*_PAT` suffix, or `SSH_AUTH_SOCK`.
///
/// `XAUTHORITY` and the `GIT_AUTHOR_*` identity names are exempt from the `AUTH` substring only, and `XKB_*`
/// names from the `_KEY` substring only, so `GIT_AUTHOR_TOKEN` or `XKB_SECRET_KEY` is still a secret.
pub fn is_secret_env_name(name: &str) -> bool {
    if name.eq_ignore_ascii_case(SECRET_EXACT) || has_suffix_ignore_case(name, SECRET_SUFFIX) {
        return true;
    }
    let upper = name.to_ascii_uppercase();
    let exempt_auth = NOT_SECRET_AUTH.contains(&upper.as_str());
    let exempt_key = upper.starts_with(NOT_SECRET_KEY_PREFIX);
    SECRET_SUBSTRINGS.iter().any(|&pattern| {
        if (pattern == "AUTH" && exempt_auth) || (pattern == "_KEY" && exempt_key) {
            return false;
        }
        upper.contains(pattern)
    })
}

/// The shortest value a secret-named variable's value is harvested from, in bytes after trimming, by every redactor
/// that harvests one. A shorter value is a setting, not a credential, and matching it would rewrite ordinary text.
pub const MIN_ENV_SECRET_LEN: usize = 8;

/// Name suffixes, matched without regard to case, of variables that describe a secret's configuration rather than
/// hold one, such as `PROTON_PASS_KEY_PROVIDER`: no redactor harvests their values.
pub const NON_SECRET_ENV_SUFFIXES: &[&str] = &[
    "_PROVIDER",
    "_STORE",
    "_MODE",
    "_BACKEND",
    "_TYPE",
    "_FORMAT",
    "_ENABLED",
    "_DISABLE",
    "_DISABLED",
    "_DIR",
    "_PORT",
    "_TIMEOUT",
];

/// Setting words, matched without regard to case, that no redactor takes for a secret.
pub const NON_SECRET_ENV_LITERALS: &[&str] = &[
    "true",
    "false",
    "auto",
    "none",
    "file",
    "keyring",
    "pass",
    "fs",
    "default",
    "enabled",
    "disabled",
    "ephemeral",
    "keychain",
    "fallback",
    "standard",
    "external",
    "internal",
    "optional",
    "required",
];

/// Whether a variable named `name` describes a secret's configuration rather than holds one: its name ends in one of
/// [`NON_SECRET_ENV_SUFFIXES`], case aside.
pub fn is_non_secret_env_metadata_name(name: &str) -> bool {
    NON_SECRET_ENV_SUFFIXES
        .iter()
        .any(|suffix| has_suffix_ignore_case(name, suffix))
}

/// Whether `value` is one of [`NON_SECRET_ENV_LITERALS`], case aside.
pub fn is_non_secret_env_literal(value: &str) -> bool {
    NON_SECRET_ENV_LITERALS
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
}

/// Whether a session or caller may not inject `name` into a child's environment: `PATH`, a dangerous
/// execution variable, or a secret-bearing name.
pub fn is_denied_session_env(name: &str) -> bool {
    name.eq_ignore_ascii_case("PATH") || is_dangerous_exec_env(name) || is_secret_env_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_exec_env_matches_exact_prefix_and_suffix_without_case() {
        for name in [
            "glibc_tunables",
            "GLIBC_TUNABLES",
            "git_askpass",
            "Git_Ssh_Command",
            "git_config_parameters",
            "prompt_command",
            "ps0",
            "ps1",
            "bash_env",
            "env",
            "zdotdir",
            "node_options",
            "hostaliases",
            "no_proxy",
            "nix_config",
            "nix_sshopts",
            "ssh_auth_sock",
        ] {
            assert!(is_dangerous_exec_env(name), "{name}");
        }
        for name in [
            "ld_preload",
            "DYLD_INSERT_LIBRARIES",
            "pythonpath",
            "PYTHONSTARTUP",
            "toshi_agent_home",
            "direnv_dir",
            "git_config_global",
            "nix_conf_dir",
            "nix_user_conf_files",
        ] {
            assert!(is_dangerous_exec_env(name), "{name}");
        }
        for name in [
            "http_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "foo_hook_path",
            "GIT_HOOK_PATH",
        ] {
            assert!(is_dangerous_exec_env(name), "{name}");
        }
    }

    #[test]
    fn glibc_and_shell_overrides_are_denied_for_exec_and_sessions() {
        for mixed in [
            "Gconv_Path",
            "LocPath",
            "Getconf_Dir",
            "NlsPath",
            "Malloc_Trace",
            "ShellOpts",
            "Ps4",
            "CdPath",
            "Ifs",
        ] {
            for name in [
                mixed,
                &mixed.to_ascii_lowercase(),
                &mixed.to_ascii_uppercase(),
            ] {
                assert!(is_dangerous_exec_env(name), "{name}");
                assert!(is_denied_session_env(name), "{name}");
            }
        }
    }

    #[test]
    fn dangerous_exec_env_leaves_path_and_ordinary_names() {
        for name in [
            "PATH",
            "path",
            "HOME",
            "LANG",
            "TERM",
            "EDITOR",
            "PS2",
            "ENVIRONMENT",
            "MY_PROXY_HOST",
            "GIT_DIR",
            "nix_path",
        ] {
            assert!(!is_dangerous_exec_env(name), "{name}");
        }
    }

    #[test]
    fn secret_env_name_matches_substrings_suffix_and_exact() {
        for name in [
            "GITHUB_PAT",
            "github_pat",
            "MY_API_KEY",
            "my_apikey",
            "DATABASE_URL",
            "database_url",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "PGPASSFILE",
            "SSH_AUTH_SOCK",
            "ssh_auth_sock",
            "SESSION_COOKIE",
            "OAUTH_CLIENT",
            "BEARER",
            "GPG_PASSPHRASE",
            "MONGO_CONNECTION_STRING",
            "STRIPE_KEY",
            "GIT_AUTHOR_TOKEN",
            "GIT_AUTHOR_OAUTH",
        ] {
            assert!(is_secret_env_name(name), "{name}");
        }
        for name in [
            "HOME", "PATH", "LANG", "PATH_SEP", "PATTERN", "KEYBOARD", "TERM",
        ] {
            assert!(!is_secret_env_name(name), "{name}");
        }
    }

    #[test]
    fn secret_env_name_exemptions_cover_only_their_own_pattern() {
        for name in [
            "XAUTHORITY",
            "xauthority",
            "GIT_AUTHOR_NAME",
            "git_author_email",
            "GIT_AUTHOR_DATE",
            "XKB_DEFAULT_KEYMAP",
            "XKB_DEFAULT_KEY",
            "xkb_layout_key",
        ] {
            assert!(!is_secret_env_name(name), "{name}");
            assert!(!is_denied_session_env(name), "{name}");
        }
        for name in [
            "XKB_SECRET_KEY",
            "XKB_TOKEN",
            "XKB_API_KEY",
            "XKB_AUTH",
            "GIT_AUTHOR_PASSWORD",
        ] {
            assert!(is_secret_env_name(name), "{name}");
            assert!(is_denied_session_env(name), "{name}");
        }
        // The `AUTH` exemption is exact: a longer name holding it is still a secret.
        assert!(is_secret_env_name("XAUTHORITY_BACKUP"));
    }

    #[test]
    fn denied_session_env_adds_path_to_dangerous_and_secret_names() {
        for name in [
            "PATH",
            "path",
            "glibc_tunables",
            "direnv_dir",
            "foo_hook_path",
            "nix_config",
            "GITHUB_PAT",
            "MY_API_KEY",
            "DATABASE_URL",
        ] {
            assert!(is_denied_session_env(name), "{name}");
        }
        for name in [
            "HOME",
            "LANG",
            "TERM",
            "EDITOR",
            "COLORTERM",
            "XAUTHORITY",
            "XKB_DEFAULT_KEYMAP",
            "NIX_PATH",
            "NIX_PROFILES",
        ] {
            assert!(!is_denied_session_env(name), "{name}");
        }
    }
}
