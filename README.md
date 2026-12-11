# rust_ansible_stats

Ansible `ansible.builtin.stat` module written in Rust.

The binary accepts a single argument: the path to the JSON arguments file that
Ansible passes to modules. It writes one JSON object to stdout and writes debug
output to stderr.

## Build

```sh
cargo build --release
```

The resulting binary is `target/release/stat`.

## Usage

```sh
target/release/stat /path/to/args.json
```

`args.json` uses the same shape Ansible uses when invoking a module, for example:

```json
{
  "_ansible_module_name": "stat",
  "path": "/etc/hosts",
  "follow": false,
  "get_checksum": true,
  "get_attributes": true,
  "get_mime": true,
  "checksum_algorithm": "sha1"
}
```

The result is returned under the `stat` key, matching `ansible.builtin.stat`:

```json
{
  "changed": false,
  "stat": {
    "exists": true,
    "path": "/etc/hosts",
    "uid": 0,
    "gid": 0,
    "mode": "0644",
    "writeable": false
  }
}
```

## Ansible

Install the binary in a module library directory as `stat` and point Ansible at
that directory, for example with `library = /path/to/module/dir` in
`ansible.cfg`.

This module targets POSIX systems, with Linux as the primary target. Use
`ansible.windows.win_stat` on Windows. Platform-specific fields that
`ansible.builtin.stat` emits on BSD/macOS (for example `flags` and `birthtime`)
are not yet included. `get_selinux_context` is supported on a best-effort basis
using `getfattr` or `ls -Z`; when SELinux information is unavailable it returns
the same three- or four-element null context Ansible returns.

## Tests

```sh
cargo test
```

The integration tests invoke the real binary with Ansible-style arguments files
and check the result shape, file metadata, symlink handling, checksum
algorithms, error handling, and edge cases such as `/proc` files and dangling
symlinks.
