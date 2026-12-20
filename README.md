# Toshi Sandbox

[Policy library](crates/toshi-sandbox-policy), [runtime library](crates/toshi-sandbox), and [CLI](crates/toshi-sandbox-cli) for running commands under OS restrictions.

- **Linux:** non-setuid bubblewrap 0.8.0 or newer, user namespaces, Landlock
  and seccomp. Full networking needs `pasta`; proxied mode needs `socat`.
- **macOS:** Seatbelt profiles via `/usr/bin/sandbox-exec`.

## CLI

Build with `cargo install --path crates/toshi-sandbox-cli` from the checkout.

```sh
toshi-sandbox probe
toshi-sandbox run --no-net -- /bin/echo hello
toshi-sandbox run --rw . --ro ./Cargo.toml --deny-read ./Cargo.lock --no-net -- /bin/sh -c 'pwd; ls'
```

Use existing paths. Repeat `--rw DIR` to grant writes, `--ro PATH` to keep
a subtree or file read-only, and `--deny-read PATH` to hide contents.
Without a writable root, the CLI supplies a private temporary directory,
not the current directory. The working directory stays unchanged. Commands
receive only a canonical HOME and a system PATH from the CLI.

Networking defaults to full mode. Pass `--no-net` to isolate the command.
The CLI forwards the command's exit status. A launch error exits 126;
the sandbox never retries the command outside isolation.

## Rust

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

## Limits

This is not a virtual machine. Reads are not restricted to writable roots.
Linux resolves glob matches at each launch, not continuously as files
appear. Do not rely on path denies to hide secrets also accessible through
other names, inherited environment variables or open descriptors.

## License

Apache-2.0 OR MIT
