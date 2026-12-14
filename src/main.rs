<<<<<<< Updated upstream
/// Returns stat and other info about a file, compatible with ansible.builtin.stat.
use chrono::Local;
use nix::unistd::{AccessFlags, access};
use phf::phf_map;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command};
use uzers::os::unix::UserExt;
use uzers::{get_current_uid, get_group_by_gid, get_user_by_name, get_user_by_uid};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

// used for debug stamp
const DATE_FORMAT_STR: &str = "%Y-%m-%d  %H:%M:%S";

const CHECKSUM_ALGORITHMS: [&str; 6] = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];
=======
//! Returns stat and other info about a file.
//!
//! The output follows `ansible.builtin.stat` on POSIX systems and
//! `ansible.windows.win_stat` on Windows.

// `ModuleArgs!` generates a constructor with one argument per option, and this
// module intentionally exposes the union of stat's and win_stat's options.
#![allow(clippy::too_many_arguments)]

use ansible_utils::prelude::*;
#[cfg(unix)]
use serde::Serialize;

mod checksum;
mod platform;
>>>>>>> Stashed changes

// TODO: move to common lib
fn d_true() -> bool {
    true
}
fn d_false() -> bool {
    false
}
fn d_sha1() -> String {
    "sha1".to_string()
}
fn d_selinux_fs() -> Vec<String> {
    vec![
        "fuse".to_string(),
        "nfs".to_string(),
        "vboxsf".to_string(),
        "ramfs".to_string(),
        "9p".to_string(),
        "vfat".to_string(),
    ]
}
fn d_shell() -> String {
    "/bin/sh".to_string()
}
fn d_syslog_facility() -> String {
    "INFO".to_string()
}
fn d_v() -> u32 {
    0
}
fn d_version() -> String {
    "0.0".to_string()
}

#[derive(Deserialize, Default)]
#[allow(dead_code)]
struct ModuleArgs {
    #[serde(alias = "_ansible_module_name", default)]
    module_name: String,

<<<<<<< Updated upstream
    // common
    #[serde(alias = "_ansible_check_mode", default = "d_false")]
    check_mode: bool,
    #[serde(alias = "_ansible_debug", default = "d_false")]
    debug: bool,
    #[serde(alias = "_ansible_diff", default = "d_false")]
    diff: bool,
    #[serde(alias = "_ansible_keep_remote_files", default = "d_false")]
    keep_remote_files: bool,
    #[serde(alias = "_ansible_ignore_unknown_opts", default = "d_false")]
    ignore_unknown_opts: bool,
    #[serde(alias = "_ansible_no_log", default = "d_false")]
    no_log: bool,
    #[serde(alias = "_ansible_remote_tmp")]
    remote_tmp: Option<String>,
    #[serde(alias = "_ansible_target_log_info")]
    target_log_info: Option<String>,
    #[serde(alias = "_ansible_selinux_special_fs", default = "d_selinux_fs")]
    selinux_special_fs: Vec<String>,
    #[serde(alias = "_ansible_shell_executable", default = "d_shell")]
    shell_executable: String,
    #[serde(alias = "_ansible_socket_path")]
    socket: Option<String>,
    #[serde(alias = "_ansible_syslog_facility", default = "d_syslog_facility")]
    syslog_facility: String,
    #[serde(alias = "_ansible_tmpdir")]
    tmpdir: Option<String>,
    #[serde(alias = "_ansible_verbosity", default = "d_v")]
    verbosity: u32,
    #[serde(alias = "_ansible_version", default = "d_version")]
    version: String,

    // module specific
    #[serde(alias = "name", alias = "dest", default)]
    path: String,
    #[serde(default = "d_false")]
    follow: bool,

    // "checksum" and "checksum_algo" are aliases for the algorithm, not a bool.
    #[serde(
        alias = "checksum_algorithm",
        alias = "checksum",
        alias = "checksum_algo",
        default = "d_sha1"
    )]
    checksum_algorithm: String,
    #[serde(alias = "attr", alias = "attributes", default = "d_true")]
    get_attributes: bool,
    #[serde(default = "d_true")]
    get_checksum: bool,
    #[serde(
        alias = "mime",
        alias = "mime_type",
        alias = "mime-type",
        default = "d_true"
    )]
    get_mime: bool,
    #[serde(default = "d_false")]
    get_selinux_context: bool,
}

impl ModuleArgs {
    fn debug(&self, msg: &str) {
        if self.debug {
            eprintln!(
                " [DEBUG] {} (pid:{}) [{}]: {}",
                self.module_name,
                process::id(),
                Local::now().format(DATE_FORMAT_STR),
                msg
            );
        }
    }

    fn from_argsfile(path: &Path) -> Result<Self, String> {
        let contents = fs::read_to_string(path).map_err(|error| {
            format!("Unable to read the provided arguments file ({path:?}): {error}")
        })?;
        serde_json::from_str(&contents).map_err(|error| {
            format!("Unable to parse the provided arguments file ({path:?}) as JSON: {error}")
        })
=======
        // "checksum" and "checksum_algo" are aliases for the algorithm, not a bool.
        #[serde(alias = "checksum", alias = "checksum_algo", default = "d_sha1")]
        checksum_algorithm: String,
        #[serde(alias = "attr", alias = "attributes", default = "d_true")]
        get_attributes: bool,
        #[serde(default = "d_true")]
        get_checksum: bool,
        // `win_stat` option; `ansible.builtin.stat` always includes the size.
        #[serde(default = "d_true")]
        get_size: bool,
        #[serde(
            alias = "mime",
            alias = "mime_type",
            alias = "mime-type",
            default = "d_true"
        )]
        get_mime: bool,
        #[serde(default)]
        get_selinux_context: bool,
>>>>>>> Stashed changes
    }
}

#[cfg(unix)]
#[derive(Serialize)]
struct MissingStat {
    exists: bool,
<<<<<<< Updated upstream
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isdir: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ischr: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isblk: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isreg: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isfifo: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    islnk: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issock: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nlink: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_type: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_usage_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    atime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wusr: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rusr: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xusr: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wgrp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rgrp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xgrp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    woth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    xoth: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isuid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isgid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    writeable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executable: Option<bool>,
    #[serde(flatten)]
    link: Option<LinkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pw_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gr_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checksum: Option<String>,
    #[serde(flatten)]
    mime: Option<MimeInfo>,
    #[serde(flatten)]
    attributes: Option<AttributesInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selinux_context: Option<Vec<Option<String>>>,
}

#[derive(Serialize, Default)]
struct ModuleResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stat: Option<StatInfo>,
    #[serde(skip_serializing_if = "is_false")]
    failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    msg: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deprecations: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

enum CollectError {
    NotFound,
    Fatal(String),
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        fail_json("Expected exactly one argument: the path to the Ansible arguments file");
    }

    let params = match ModuleArgs::from_argsfile(Path::new(&args[1])) {
        Ok(params) => params,
        Err(error) => fail_json(&error),
    };
    params.debug("initialized");

    if let Err(error) = validate_args(&params) {
        fail_json(&error);
    }

    let path = PathBuf::from(expand_path(&params.path));
    match collect(&path, &params) {
        Ok(stat) => exit_json(ModuleResult {
            changed: Some(false),
            stat: Some(stat),
            ..Default::default()
        }),
        Err(CollectError::NotFound) => exit_json(ModuleResult {
            changed: Some(false),
            stat: Some(StatInfo {
                exists: false,
                ..Default::default()
            }),
            ..Default::default()
        }),
        Err(CollectError::Fatal(error)) => fail_json(&error),
=======
}

fn main() {
    let params = ModuleArgs::load_or_exit();
    let mut result = ModuleResult::for_args(params.ansible());
    let os = platform::detect();
    result.debug(format!("initialized (os: {})", os.name()));

    if let Err(error) = validate_args(&params, os) {
        result.fail_json(error);
    }

    match platform::collect(os, &params) {
        Ok(collected) => {
            for warning in collected.warnings {
                result.warn(warning);
            }
            result.set("stat", collected.stat);
        }
        #[cfg(unix)]
        Err(platform::CollectError::NotFound) => {
            result.set("stat", MissingStat { exists: false });
        }
        Err(platform::CollectError::Fatal(error)) => result.fail_json(error),
>>>>>>> Stashed changes
    }
}

fn validate_args(params: &ModuleArgs, os: platform::Os) -> Result<(), String> {
    if params.path.is_empty() {
        return Err("missing required arguments: path".to_string());
    }

    let algorithms = os.checksum_algorithms();
    if !algorithms.contains(&params.checksum_algorithm.as_str()) {
        return Err(format!(
            "value of checksum_algorithm must be one of: {}, got: {}",
            algorithms.join(", "),
            params.checksum_algorithm
        ));
    }

    Ok(())
}

<<<<<<< Updated upstream
fn collect(path: &Path, params: &ModuleArgs) -> Result<StatInfo, CollectError> {
    let metadata = match if params.follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    } {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(CollectError::NotFound);
        }
        Err(error) => return Err(CollectError::Fatal(io_error_message(&error))),
    };

    let file_type = metadata.file_type();
    let mode = metadata.mode();
    let islnk = file_type.is_symlink();
    let isreg = file_type.is_file();
    let readable = access(path, AccessFlags::R_OK).is_ok();
    let writeable = access(path, AccessFlags::W_OK).is_ok();
    let executable = access(path, AccessFlags::X_OK).is_ok();

    let mut info = StatInfo {
        exists: true,
        path: Some(path.to_string_lossy().into_owned()),
        mode: Some(format!("{:04o}", mode & 0o7777)),
        isdir: Some(file_type.is_dir()),
        ischr: Some(file_type.is_char_device()),
        isblk: Some(file_type.is_block_device()),
        isreg: Some(isreg),
        isfifo: Some(file_type.is_fifo()),
        islnk: Some(islnk),
        issock: Some(file_type.is_socket()),
        uid: Some(metadata.uid()),
        gid: Some(metadata.gid()),
        size: Some(metadata.size()),
        inode: Some(metadata.ino()),
        dev: Some(metadata.dev()),
        nlink: Some(metadata.nlink()),
        blocks: Some(metadata.blocks()),
        block_size: Some(metadata.blksize()),
        device_type: Some(metadata.rdev()),
        disk_usage_bytes: Some(metadata.blocks().saturating_mul(512)),
        atime: Some(timestamp(metadata.atime(), metadata.atime_nsec())),
        mtime: Some(timestamp(metadata.mtime(), metadata.mtime_nsec())),
        ctime: Some(timestamp(metadata.ctime(), metadata.ctime_nsec())),
        wusr: Some(mode & 0o200 != 0),
        rusr: Some(mode & 0o400 != 0),
        xusr: Some(mode & 0o100 != 0),
        wgrp: Some(mode & 0o020 != 0),
        rgrp: Some(mode & 0o040 != 0),
        xgrp: Some(mode & 0o010 != 0),
        woth: Some(mode & 0o002 != 0),
        roth: Some(mode & 0o004 != 0),
        xoth: Some(mode & 0o001 != 0),
        isuid: Some(mode & 0o4000 != 0),
        isgid: Some(mode & 0o2000 != 0),
        readable: Some(readable),
        writeable: Some(writeable),
        executable: Some(executable),
        ..Default::default()
    };

    if islnk {
        let target = fs::read_link(path)
            .map_err(|error| CollectError::Fatal(io_error_message(&error)))?;
        info.link = Some(LinkInfo {
            lnk_source: realpath_lossy(path).to_string_lossy().into_owned(),
            lnk_target: target.to_string_lossy().into_owned(),
        });
    }

    info.pw_name =
        get_user_by_uid(metadata.uid()).map(|user| user.name().to_string_lossy().into_owned());
    info.gr_name =
        get_group_by_gid(metadata.gid()).map(|group| group.name().to_string_lossy().into_owned());

    if params.get_checksum && isreg && readable {
        info.checksum = Some(
            checksum_for(path, &params.checksum_algorithm)
                .map_err(|error| CollectError::Fatal(io_error_message(&error)))?,
        );
    }

    if params.get_mime {
        info.mime = Some(mime_info(path));
    }

    if params.get_attributes {
        info.attributes = Some(attributes_info(path));
    }

    if params.get_selinux_context {
        info.selinux_context = Some(selinux_context(path));
    }

    Ok(info)
}

fn checksum_for(path: &Path, algorithm: &str) -> io::Result<String> {
    match algorithm {
        "md5" => hash_with::<Md5>(path),
        "sha1" => hash_with::<Sha1>(path),
        "sha224" => hash_with::<Sha224>(path),
        "sha256" => hash_with::<Sha256>(path),
        "sha384" => hash_with::<Sha384>(path),
        "sha512" => hash_with::<Sha512>(path),
        _ => unreachable!("checksum_algorithm is validated before use"),
    }
}

fn hash_with<D: Digest>(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = D::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn mime_info(path: &Path) -> MimeInfo {
    let mut info = MimeInfo {
        mimetype: "unknown".to_string(),
        charset: "unknown".to_string(),
    };

    if let Ok(output) = Command::new("file")
        .args(["--mime-type", "--mime-encoding"])
        .arg(path)
        .output()
    {
        if output.status.success() {
            if let Some(parsed) = parse_mime(&String::from_utf8_lossy(&output.stdout)) {
                info = parsed;
            }
        }
    }

    info
}

fn parse_mime(output: &str) -> Option<MimeInfo> {
    let (_, remainder) = output.rsplit_once(':')?;
    let (mimetype, charset_part) = remainder.split_once(';')?;
    let charset = charset_part.trim().strip_prefix("charset=")?;

    Some(MimeInfo {
        mimetype: mimetype.trim().to_string(),
        charset: charset.trim().to_string(),
    })
}

fn attributes_info(path: &Path) -> AttributesInfo {
    let mut info = AttributesInfo::default();

    if let Ok(output) = Command::new("lsattr").args(["-vd"]).arg(path).output() {
        if output.status.success() {
            if let Some((version, flags)) = parse_lsattr(&String::from_utf8_lossy(&output.stdout))
            {
                info.attributes = flags
                    .chars()
                    .filter_map(|flag| {
                        FILE_ATTRIBUTES
                            .get(flag.to_string().as_str())
                            .copied()
                            .map(str::to_string)
                    })
                    .collect();
                info.version = version;
                info.attr_flags = flags;
            }
        }
    }

    info
}

fn parse_lsattr(output: &str) -> Option<(Option<String>, String)> {
    let mut parts = output.split_whitespace();
    let version = parts.next()?.to_string();
    let flags = parts.next()?.replace('-', "");
    Some((Some(version), flags))
}

fn selinux_context(path: &Path) -> Vec<Option<String>> {
    // getfattr does not dereference symlinks with -h, matching lgetfilecon_raw.
    if let Ok(output) = Command::new("getfattr")
        .args(["-h", "--only-values", "-n", "security.selinux"])
        .arg(path)
        .output()
    {
        if output.status.success() {
            let context = String::from_utf8_lossy(&output.stdout);
            let context = context.trim_matches('\0').trim();
            if !context.is_empty() {
                return split_selinux_context(context);
            }
        }
    }

    // fall back to ls -Z when getfattr is not installed.
    if let Ok(output) = Command::new("ls").args(["-Zd"]).arg(path).output() {
        if output.status.success() {
            let output = String::from_utf8_lossy(&output.stdout);
            if let Some(context) = output.split_whitespace().next() {
                if context.contains(':') {
                    return split_selinux_context(context);
                }
            }
        }
    }

    initial_selinux_context()
}

fn initial_selinux_context() -> Vec<Option<String>> {
    // Match Ansible: user, role, type, and (only when MLS is enabled) range.
    let mut context = vec![None, None, None];
    if selinux_mls_enabled() {
        context.push(None);
    }
    context
}

fn selinux_enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists()
}

fn selinux_mls_enabled() -> bool {
    selinux_enabled()
        && fs::read_to_string("/sys/fs/selinux/mls")
            .map(|value| value.trim() == "1")
            .unwrap_or(false)
}

fn split_selinux_context(context: &str) -> Vec<Option<String>> {
    context
        .splitn(4, ':')
        .map(|part| Some(part.to_string()))
        .collect()
}

fn timestamp(seconds: i64, nanoseconds: i64) -> f64 {
    seconds as f64 + nanoseconds as f64 / 1_000_000_000.0
}

fn expand_path(input: &str) -> String {
    expand_tilde(&expand_env_vars(input))
}

fn expand_env_vars(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'$' {
            if index + 1 < bytes.len() && bytes[index + 1] == b'{' {
                if let Some(offset) = input[index + 2..].find('}') {
                    let end = index + 2 + offset;
                    let name = &input[index + 2..end];
                    match env::var(name) {
                        Ok(value) => output.push_str(&value),
                        Err(_) => output.push_str(&input[index..=end]),
                    }
                    index = end + 1;
                    continue;
                }
            } else {
                let start = index + 1;
                if start < bytes.len()
                    && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_')
                {
                    let mut end = start + 1;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let name = &input[start..end];
                    match env::var(name) {
                        Ok(value) => output.push_str(&value),
                        Err(_) => output.push_str(&input[index..end]),
                    }
                    index = end;
                    continue;
                }
            }
        }

        let character = input[index..].chars().next().unwrap();
        output.push(character);
        index += character.len_utf8();
    }

    output
}

fn expand_tilde(input: &str) -> String {
    if let Some(rest) = input.strip_prefix('~') {
        let (user, tail) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };

        if user.is_empty() {
            if let Some(home) = current_home() {
                return format!("{}{}", home.to_string_lossy(), tail);
            }
        } else if let Some(home) = get_user_by_name(user)
            .map(|user| user.home_dir().to_path_buf())
        {
            return format!("{}{}", home.to_string_lossy(), tail);
        }
    }

    input.to_string()
}

fn current_home() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from).or_else(|| {
        get_user_by_uid(get_current_uid()).map(|user| user.home_dir().to_path_buf())
    })
}

fn realpath_lossy(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut resolved = normalize_path(&absolute);

    // canonicalize handles the common case (including intermediate symlinks).
    if let Ok(canonical) = resolved.canonicalize() {
        return canonical;
    }

    // Fall back to resolving the final symlink chain without requiring the
    // target to exist. This matches os.path.realpath(strict=False) for dangling
    // links.
    for _ in 0..40 {
        match fs::symlink_metadata(&resolved) {
            Ok(metadata) if metadata.file_type().is_symlink() => match fs::read_link(&resolved) {
                Ok(target) => {
                    resolved = if target.is_absolute() {
                        target
                    } else {
                        resolved
                            .parent()
                            .unwrap_or_else(|| Path::new("/"))
                            .join(target)
                    };
                    resolved = normalize_path(&resolved);
                }
                Err(_) => break,
            },
            _ => break,
        }
    }

    resolved
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            Component::Normal(part) => result.push(part),
        }
    }

    if result.as_os_str().is_empty() {
        result.push(".");
    }

    result
}

fn io_error_message(error: &io::Error) -> String {
    let message = error.to_string();
    match message.find(" (os error ") {
        Some(index) => message[..index].to_string(),
        None => message,
    }
}

fn render(result: &ModuleResult) -> String {
    match serde_json::to_string(result) {
        Ok(json) => json,
        Err(error) => serde_json::json!({
            "failed": true,
            "msg": format!("Failed to serialize module result: {error}"),
        })
        .to_string(),
    }
}

fn emit(json: &str) {
    let mut stdout = io::stdout();
    let _ = writeln!(stdout, "{json}");
    let _ = stdout.flush();
}

fn exit_json(result: ModuleResult) -> ! {
    emit(&render(&result));
    process::exit(0);
}

fn fail_json(message: &str) -> ! {
    let result = ModuleResult {
        failed: true,
        msg: Some(message.to_string()),
        ..Default::default()
    };
    emit(&render(&result));
    process::exit(1);
}

=======
>>>>>>> Stashed changes
#[cfg(test)]
mod tests {
    use super::*;

    fn args(path: &str, algorithm: &str) -> ModuleArgs {
        ModuleArgs::new(
            path.to_string(),
            false,
            algorithm.to_string(),
            true,
            true,
            true,
            true,
            false,
        )
    }

    #[test]
    fn unix_accepts_sha224() {
        assert!(validate_args(&args("/tmp/file", "sha224"), platform::Os::Unix).is_ok());
    }

    #[test]
    fn windows_rejects_sha224() {
        let error = validate_args(&args(r"C:\file", "sha224"), platform::Os::Windows).unwrap_err();
        assert!(
            error.contains("md5, sha1, sha256, sha384, sha512"),
            "{error}"
        );
        assert!(error.ends_with("got: sha224"), "{error}");
    }

    #[test]
    fn rejects_unknown_checksum_algorithm() {
        assert!(validate_args(&args("/tmp/file", "sha999"), platform::Os::Unix).is_err());
        assert!(validate_args(&args(r"C:\file", "sha999"), platform::Os::Windows).is_err());
    }

    #[test]
    fn requires_a_path() {
        let error = validate_args(&args("", "sha1"), platform::Os::Unix).unwrap_err();
        assert!(error.contains("path"), "{error}");
    }
}
