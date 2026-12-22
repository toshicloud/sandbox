//! Probe or launch a command, and dispatch the Linux sandbox helper.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use toshi_sandbox::{PolicyMode, PolicyRules, PrepareInput, SandboxPolicy};

const USAGE: &str = "usage: toshi-sandbox probe
       toshi-sandbox run [--rw PATH] [--ro PATH] [--deny-read PATH] [--no-net] -- COMMAND [ARG ...]";

fn main() {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    if let Some(code) = toshi_sandbox::linux::entry(&words) {
        std::process::exit(code);
    }
    let code = match dispatch(&words) {
        Ok(code) => code,
        Err(reason) => {
            eprintln!("toshi-sandbox: {reason}");
            126
        }
    };
    std::process::exit(code);
}

fn dispatch(words: &[OsString]) -> Result<i32, String> {
    match words {
        [cmd] if cmd == "probe" => {
            #[cfg(target_os = "linux")]
            let report = toshi_sandbox::linux::in_this_binary().probe();
            #[cfg(target_os = "macos")]
            let report = toshi_sandbox::macos::Seatbelt::new().probe();
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let report = serde_json::json!({"supported": false, "platform": std::env::consts::OS});
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(0)
        }
        [cmd, rest @ ..] if cmd == "run" => run(rest),
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(0)
        }
        _ => Err(USAGE.into()),
    }
}

fn resolved(path: &Path) -> Result<String, String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let text = path
        .into_os_string()
        .into_string()
        .map_err(|_| "a policy path is not UTF-8")?;
    if text.contains(['*', '?']) || text == "/" {
        return Err(format!("expected a literal path other than /: {text}"));
    }
    Ok(text)
}

// Both platforms require a writable backend. Never grant the working
// directory implicitly when the caller supplied no --rw.
struct PrivateRoot(PathBuf);

impl PrivateRoot {
    fn create() -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("toshi-sandbox-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("private root: {e}"))?;
        Ok(Self(path))
    }
}

impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(mut args: &[OsString]) -> Result<i32, String> {
    let home = resolved(Path::new(&std::env::var_os("HOME").ok_or("HOME is unset")?))?;
    let mut policy = SandboxPolicy {
        policy_id: "cli".into(),
        network_mode: "full".into(),
        policy_preset: "host".into(),
        env: [("HOME".to_string(), home.clone())].into(),
        ..Default::default()
    };
    loop {
        match args {
            [flag, rest @ ..] if flag == "--no-net" => {
                policy.network_mode = "none".into();
                args = rest;
            }
            [end, _, ..] if end == "--" => break,
            [flag, value, rest @ ..] => {
                let paths = match flag.to_str() {
                    Some("--rw") => &mut policy.writable_roots,
                    Some("--ro") => &mut policy.write_denies,
                    Some("--deny-read") => &mut policy.read_denies,
                    _ => return Err(USAGE.into()),
                };
                if flag == "--rw" && !Path::new(value).is_dir() {
                    return Err(format!("not a directory: {}", value.to_string_lossy()));
                }
                let mut path = resolved(Path::new(value))?;
                if flag == "--ro" && Path::new(&path).is_dir() {
                    // Preserve explicit directory denies even for a checkout's own .git.
                    path.push_str("/**");
                }
                paths.push(path);
                args = rest;
            }
            _ => return Err(USAGE.into()),
        }
    }
    for deny in &policy.write_denies {
        let path = Path::new(deny.trim_end_matches("/**"));
        if policy
            .writable_roots
            .iter()
            .any(|root| Path::new(root).starts_with(path))
        {
            return Err(format!(
                "writable root inside read-only path: {}",
                path.display()
            ));
        }
    }
    let private;
    if policy.writable_roots.is_empty() {
        private = PrivateRoot::create()?;
        policy.writable_roots.push(resolved(&private.0)?);
    }
    let backend = policy.writable_roots[0].clone();
    let rules = PolicyRules::bundled()?;
    // Kept apart from the bundled lists added below, so no bundled exception reopens an explicit denial.
    policy.operator_read_denies.clone_from(&policy.read_denies);
    policy
        .operator_write_denies
        .clone_from(&policy.write_denies);
    #[cfg(target_os = "linux")]
    {
        policy
            .read_denies
            .extend_from_slice(&rules.credential_paths);
        policy
            .read_exceptions
            .clone_from(&rules.credential_path_exceptions);
        policy
            .write_denies
            .extend_from_slice(&rules.protected_paths);
        policy
            .write_denies
            .extend_from_slice(&rules.instruction_paths);
    }
    let request = PrepareInput {
        policy: Some(policy),
        git_dir: format!("{backend}/.git"),
        git_common_dir: format!("{backend}/.git"),
        hooks_dir: format!("{backend}/.git/hooks"),
        agent_home: format!("{home}/.local/share/toshi/agent"),
        backend_root: backend,
        ..Default::default()
    };
    #[cfg(target_os = "linux")]
    let sandbox = toshi_sandbox::linux::in_this_binary();
    #[cfg(target_os = "macos")]
    let sandbox =
        toshi_sandbox::macos::Seatbelt::from_profile(toshi_sandbox::macos::PROFILE, rules)?;
    let launch = sandbox
        .prepare_with_policy(&request, PolicyMode::Host(rules))
        .map_err(|e| e.to_string())?;
    let (program, prefix) = launch
        .argv_prefix
        .split_first()
        .ok_or("empty sandbox prefix")?;
    let status = Command::new(program)
        .args(prefix)
        .args(&args[1..])
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .status()
        .map_err(|e| format!("launch: {e}"))?;
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default()))
}
