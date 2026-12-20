# toshi-sandbox-cli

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
