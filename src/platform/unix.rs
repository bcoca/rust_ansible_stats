//! POSIX collector, compatible with `ansible.builtin.stat`.

use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use nix::unistd::{AccessFlags, access};
use phf::phf_map;
use serde::Serialize;
use uzers::os::unix::UserExt;
use uzers::{get_current_uid, get_group_by_gid, get_user_by_name, get_user_by_uid};

use crate::ModuleArgs;
use crate::checksum::checksum_for;
use crate::platform::CollectError;

// used to turn attribute flags to list, using phf to create constant/static hashmap
static FILE_ATTRIBUTES: phf::Map<&'static str, &'static str> = phf_map! {
    "A" => "noatime",
    "a" => "append",
    "c" => "compressed",
    "C" => "nocow",
    "d" => "nodump",
    "D" => "dirsync",
    "e" => "extents",
    "E" => "encrypted",
    "h" => "blocksize",
    "i" => "immutable",
    "I" => "indexed",
    "j" => "journalled",
    "N" => "inline",
    "s" => "zero",
    "S" => "synchronous",
    "t" => "notail",
    "T" => "blockroot",
    "u" => "undelete",
    "X" => "compressedraw",
    "Z" => "compresseddirty",
};

#[derive(Serialize, Default)]
pub struct MimeInfo {
    mimetype: String,
    charset: String,
}

#[derive(Serialize, Default)]
struct AttributesInfo {
    version: Option<String>,
    attributes: Vec<String>,
    attr_flags: String,
}

#[derive(Serialize, Default)]
struct LinkInfo {
    lnk_source: String,
    lnk_target: String,
}

#[derive(Serialize, Default)]
pub struct StatInfo {
    exists: bool,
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

pub fn collect(path: &Path, params: &ModuleArgs) -> Result<StatInfo, CollectError> {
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
        let target =
            fs::read_link(path).map_err(|error| CollectError::Fatal(io_error_message(&error)))?;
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
            if let Some((version, flags)) = parse_lsattr(&String::from_utf8_lossy(&output.stdout)) {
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

pub fn expand_path(input: &str) -> String {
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
        } else if let Some(home) = get_user_by_name(user).map(|user| user.home_dir().to_path_buf())
        {
            return format!("{}{}", home.to_string_lossy(), tail);
        }
    }

    input.to_string()
}

fn current_home() -> Option<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| get_user_by_uid(get_current_uid()).map(|user| user.home_dir().to_path_buf()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mime_output() {
        let info = parse_mime("/tmp/file: text/plain; charset=us-ascii\n").unwrap();
        assert_eq!(info.mimetype, "text/plain");
        assert_eq!(info.charset, "us-ascii");

        assert!(parse_mime("/tmp/file: text/plain\n").is_none());
    }

    #[test]
    fn parses_lsattr_output() {
        let (version, flags) = parse_lsattr("12 ------------------ /tmp/file").unwrap();
        assert_eq!(version.as_deref(), Some("12"));
        assert_eq!(flags, "");

        let (version, flags) = parse_lsattr("12 -------------e----- /tmp/file").unwrap();
        assert_eq!(version.as_deref(), Some("12"));
        assert_eq!(flags, "e");
    }

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize_path(Path::new("/a/./b/../c")), Path::new("/a/c"));
        assert_eq!(normalize_path(Path::new("/")), Path::new("/"));
        assert_eq!(normalize_path(Path::new("/a/../../b")), Path::new("/b"));
    }

    #[test]
    fn expands_environment_variables() {
        if let Ok(home) = env::var("HOME") {
            assert_eq!(expand_env_vars("$HOME/file"), format!("{home}/file"));
            assert_eq!(expand_env_vars("${HOME}/file"), format!("{home}/file"));
        }
        assert_eq!(
            expand_env_vars("$STAT_TEST_VARIABLE_THAT_DOES_NOT_EXIST/file"),
            "$STAT_TEST_VARIABLE_THAT_DOES_NOT_EXIST/file"
        );
    }

    #[test]
    fn expands_tilde() {
        if let Ok(home) = env::var("HOME") {
            assert_eq!(expand_path("~"), home);
            assert_eq!(expand_path("~/file"), format!("{home}/file"));
        }
    }

    #[test]
    fn converts_timespec_to_float() {
        assert_eq!(timestamp(1, 500_000_000), 1.5);
        assert_eq!(timestamp(-1, 0), -1.0);
    }
}
