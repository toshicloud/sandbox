# toshi-sandbox

On Linux, dispatch the helper **before** normal argument handling. The
prepared prefix contains the executable and all fixed arguments. Append
individual command arguments; don't pass it through a shell.

```rust
use toshi_sandbox::{PrepareInput, SandboxPolicy, linux, macos};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some(code) = linux::entry(&args) {
        std::process::exit(code);
    }
    let root = std::env::current_dir()?.into_os_string().into_string().unwrap();
    let home = std::env::var("HOME")?;
    let request = PrepareInput {
        policy: Some(SandboxPolicy {
            network_mode: "none".into(),
            writable_roots: vec![root.clone()],
            read_denies: vec!["**/.env".into()],
            env: [("HOME".into(), home.clone())].into(),
            ..Default::default()
        }),
        backend_root: root.clone(),
        git_dir: format!("{root}/.git"),
        git_common_dir: format!("{root}/.git"),
        hooks_dir: format!("{root}/.git/hooks"),
        agent_home: format!("{home}/.local/share/toshi/agent"),
        ..Default::default()
    };
    let launch = if cfg!(target_os = "linux") {
        linux::in_this_binary().prepare(&request)?
    } else if cfg!(target_os = "macos") {
        macos::Seatbelt::new().prepare(&request)?
    } else {
        return Err("unsupported platform".into());
    };
    let (program, prefix) = launch.argv_prefix.split_first().ok_or("missing prefix")?;
    let status = std::process::Command::new(program)
        .args(prefix).arg("/bin/true").env_clear().env("HOME", home).status()?;
    std::process::exit(status.code().unwrap_or(126));
}
```

Supply real, resolved Git paths for linked checkouts and custom hooks.
Treat the policy, helper, templates and host paths as trusted inputs.
The library prepares arguments, not an environment or a resource limit.
Use `probe()` to inspect support on the current host.

`PolicyRules::parse` expands version-1 JSON deny lists; `PolicyRules::bundled()`
returns the shipped rules. Linux takes effective read and write denies
from `SandboxPolicy`; `Bwrap::with_rules` controls protection of exact write
exceptions at planning and spawn. The CLI also populates the policy from
the bundled lists. On macOS, `Seatbelt::from_profile(sbpl, &rules)` combines
the supplied template and fixed rules with the per-launch policy.
