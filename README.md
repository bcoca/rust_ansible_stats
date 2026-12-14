# rust_ansible_stats

Ansible `stat` module written in Rust.

The module detects the operating system it runs on and follows the matching
Ansible contract:

* POSIX (Linux and other Unix systems): `ansible.builtin.stat`.
* Windows: `ansible.windows.win_stat`.

The binary accepts a single argument: the path to the JSON arguments file that
Ansible passes to modules. It writes one JSON object to stdout and writes debug
output to stderr.

## Build

```sh
cargo build --release
```

The resulting binary is `target/release/stat`.

Windows builds use the `windows-sys` crate for the Win32 file APIs. The POSIX
dependencies (`nix`, `uzers`, `phf`) are only pulled in for Unix targets, so the
same source tree builds for Windows.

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

The result is returned under the `stat` key. On POSIX it matches
`ansible.builtin.stat`:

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

On Windows the same invocation returns the `win_stat` field set:

```json
{
  "changed": false,
  "stat": {
    "exists": true,
    "attributes": "Archive",
    "isarchive": true,
    "isdir": false,
    "ishidden": false,
    "isjunction": false,
    "islnk": false,
    "isreadonly": false,
    "isreg": true,
    "isshared": false,
    "nlink": 1,
    "hlnk_targets": [],
    "creationtime": 1477984205.0,
    "lastaccesstime": 1477984205.0,
    "lastwritetime": 1477984205.0,
    "path": "C:\\foo.ini",
    "filename": "foo.ini",
    "owner": "BUILTIN\\Administrators",
    "extension": ".ini",
    "checksum": "09cb79e8fc7453c84a07f644e441fd81623b7f98",
    "size": 3
  }
}
```

## Platform behaviour

The arguments are the union of the two Ansible modules:

* `path` (`name`, `dest`), `get_checksum`, `checksum_algorithm` and `follow`
  behave the same on both platforms.
* `get_size` is a `win_stat` option. Windows omits `size` when it is `false`;
  `ansible.builtin.stat` always reports the size, so the POSIX collector
  accepts and ignores the option.
* `checksum_algorithm` allows `md5`, `sha1`, `sha224`, `sha256`, `sha384` and
  `sha512` on POSIX. Windows follows `win_stat` and rejects `sha224`.
* `get_attributes`, `get_mime` and `get_selinux_context` are POSIX-only; they
  are ignored on Windows.

On Windows, `follow` resolves symbolic links and junction points recursively,
`lnk_target` preserves a relative link target, `lnk_source` is the resolved
absolute target, and hard links report `lnk_type: hard`, `nlink` and
`hlnk_targets` the way `win_stat` does. Directory sizes include all files
below the directory, and `owner` is `null` when the ACL cannot be read.

## Ansible

Install the binary in a module library directory as `stat` and point Ansible at
that directory, for example with `library = /path/to/module/dir` in
`ansible.cfg`.

The Windows build reads the same JSON arguments file and emits the `win_stat`
result schema; how it is invoked on a Windows target depends on the transport
in use.

Platform-specific fields that `ansible.builtin.stat` emits on BSD/macOS (for
example `flags` and `birthtime`) are not yet included. `get_selinux_context` is
supported on a best-effort basis using `getfattr` or `ls -Z`; when SELinux
information is unavailable it returns the same three- or four-element null
context Ansible returns.

## Tests

```sh
cargo test
```

The integration tests invoke the real binary with Ansible-style arguments files
and check the result shape, file metadata, symlink handling, checksum
algorithms, error handling, and edge cases such as `/proc` files and dangling
symlinks. They require a Unix host.

The Windows output contract is covered by platform-independent unit tests for
the serialized field set, `FileAttributes` rendering, `FILETIME` conversion,
reparse point parsing, `%VAR%` path expansion, and OS-aware argument validation,
so those run on any host. A Windows target can be checked from a Linux host with:

```sh
cargo check --target x86_64-pc-windows-gnu --all-targets
```
