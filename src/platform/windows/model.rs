//! Serialized shape and pure helpers for `ansible.windows.win_stat`.
//!
//! This module is compiled on every platform so the Windows contract and its
//! parsers can be unit tested on a POSIX host; the collector itself lives in
//! the `collect` module and is only built for Windows.

use serde::Serialize;

const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
const FILE_ATTRIBUTE_DEVICE: u32 = 0x0000_0040;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x0000_4000;
const FILE_ATTRIBUTE_INTEGRITY_STREAM: u32 = 0x0000_8000;
const FILE_ATTRIBUTE_NO_SCRUB_DATA: u32 = 0x0002_0000;

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const SYMLINK_FLAG_RELATIVE: u32 = 0x0000_0001;

/// Attributes in the order `.NET`'s `FileAttributes.ToString()` prints them.
const ATTRIBUTE_NAMES: [(u32, &str); 16] = [
    (FILE_ATTRIBUTE_READONLY, "ReadOnly"),
    (FILE_ATTRIBUTE_HIDDEN, "Hidden"),
    (FILE_ATTRIBUTE_SYSTEM, "System"),
    (FILE_ATTRIBUTE_DIRECTORY, "Directory"),
    (FILE_ATTRIBUTE_ARCHIVE, "Archive"),
    (FILE_ATTRIBUTE_DEVICE, "Device"),
    (FILE_ATTRIBUTE_NORMAL, "Normal"),
    (FILE_ATTRIBUTE_TEMPORARY, "Temporary"),
    (FILE_ATTRIBUTE_SPARSE_FILE, "SparseFile"),
    (FILE_ATTRIBUTE_REPARSE_POINT, "ReparsePoint"),
    (FILE_ATTRIBUTE_COMPRESSED, "Compressed"),
    (FILE_ATTRIBUTE_OFFLINE, "Offline"),
    (FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, "NotContentIndexed"),
    (FILE_ATTRIBUTE_ENCRYPTED, "Encrypted"),
    (FILE_ATTRIBUTE_INTEGRITY_STREAM, "IntegrityStream"),
    (FILE_ATTRIBUTE_NO_SCRUB_DATA, "NoScrubData"),
];

/// The `stat` dictionary returned by `win_stat`.
#[derive(Debug, Default, Serialize)]
pub struct WinStat {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isarchive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isdir: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ishidden: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isjunction: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub islnk: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isreadonly: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isreg: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isshared: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nlink: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hlnk_targets: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creationtime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastaccesstime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastwritetime: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Always present for an existing path; `null` when the owner cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lnk_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lnk_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lnk_type: Option<String>,
}

impl WinStat {
    /// The exact payload `win_stat` returns for a path that does not exist.
    pub fn missing() -> Self {
        Self {
            exists: false,
            ..Self::default()
        }
    }
}

/// Kind of link reported by `win_stat`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReparseKind {
    SymbolicLink,
    JunctionPoint,
    /// Constructed by the Windows hard-link collector.
    #[cfg_attr(not(windows), allow(dead_code))]
    HardLink,
}

/// A symbolic link or junction point parsed from a reparse point buffer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReparseLink {
    pub kind: ReparseKind,
    /// Target as stored in the link; relative targets stay relative.
    pub target: String,
    /// Whether the stored target is relative to the link's directory.
    pub relative: bool,
}

/// Render `dwFileAttributes` the way `$info.Attributes.ToString()` does.
pub fn attribute_string(attributes: u32) -> String {
    let names: Vec<&str> = ATTRIBUTE_NAMES
        .iter()
        .filter(|(bit, _)| attributes & bit != 0)
        .map(|(_, name)| *name)
        .collect();

    if names.is_empty() {
        attributes.to_string()
    } else {
        names.join(", ")
    }
}

/// Convert a `FILETIME` (100ns ticks since 1601-01-01 UTC) to Unix seconds.
pub fn filetime_to_unix_seconds(high: u32, low: u32) -> f64 {
    const EPOCH_DIFFERENCE_TICKS: i128 = 116_444_736_000_000_000;
    let ticks = (((high as u64) << 32) | low as u64) as i128;
    (ticks - EPOCH_DIFFERENCE_TICKS) as f64 / 10_000_000.0
}

/// The final component of a Windows path, like `FileInfo.Name`.
pub fn windows_file_name(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return path.to_string();
    }

    match trimmed.rfind(['\\', '/']) {
        Some(index) => trimmed[index + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// The extension of a Windows path, like `FileInfo.Extension` (including dot).
pub fn windows_extension(path: &str) -> String {
    let name = windows_file_name(path);
    match name.rfind('.') {
        Some(index) if index + 1 < name.len() => name[index..].to_string(),
        _ => String::new(),
    }
}

/// Expand `%NAME%` references the way `Environment.ExpandEnvironmentVariables`
/// does: unknown variables are left untouched and a lone `%` is literal.
pub fn expand_percent_vars(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(value) if !name.is_empty() => output.push_str(&value),
                    _ => {
                        output.push('%');
                        output.push_str(name);
                        output.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                output.push_str(&rest[start..]);
                rest = "";
            }
        }
    }

    output.push_str(rest);
    output
}

/// Parse a `FSCTL_GET_REPARSE_POINT` buffer for a symlink or junction point.
///
/// The layout is the documented `SYMBOLIC_LINK_REPARSE_BUFFER` and
/// `MOUNT_POINT_REPARSE_BUFFER` structure. Other reparse tags are reported as
/// an error so the caller can emit the same warning `win_stat` does.
pub fn parse_reparse_buffer(buffer: &[u8]) -> Result<ReparseLink, String> {
    if buffer.len() < 16 {
        return Err("reparse point buffer is too small".to_string());
    }

    let tag = u32::from_le_bytes(buffer[0..4].try_into().unwrap());
    let substitute_offset = u16::from_le_bytes(buffer[8..10].try_into().unwrap()) as usize;
    let substitute_length = u16::from_le_bytes(buffer[10..12].try_into().unwrap()) as usize;

    let (kind, relative, path_offset): (ReparseKind, bool, usize) = match tag {
        IO_REPARSE_TAG_SYMLINK => {
            if buffer.len() < 20 {
                return Err("symbolic link reparse buffer is too small".to_string());
            }
            let flags = u32::from_le_bytes(buffer[16..20].try_into().unwrap());
            (
                ReparseKind::SymbolicLink,
                flags & SYMLINK_FLAG_RELATIVE != 0,
                20,
            )
        }
        IO_REPARSE_TAG_MOUNT_POINT => (ReparseKind::JunctionPoint, false, 16),
        other => return Err(format!("Invalid Reparse Tag: {other}")),
    };

    let name_offset = path_offset
        .checked_add(substitute_offset)
        .ok_or_else(|| "reparse point substitute name offset overflowed".to_string())?;
    let target = read_utf16(buffer, name_offset, substitute_length)?;
    let target = target.trim_end_matches('\0');
    let target = target.strip_prefix(r"\??\").unwrap_or(target).to_string();

    Ok(ReparseLink {
        kind,
        target,
        relative,
    })
}

fn read_utf16(buffer: &[u8], offset: usize, length: usize) -> Result<String, String> {
    if !offset.is_multiple_of(2) || !length.is_multiple_of(2) {
        return Err("reparse point name is not UTF-16 aligned".to_string());
    }

    let end = offset
        .checked_add(length)
        .ok_or_else(|| "reparse point name offset overflowed".to_string())?;
    if end > buffer.len() {
        return Err("reparse point name is outside the buffer".to_string());
    }

    let units: Vec<u16> = buffer[offset..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();

    Ok(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symlink_buffer(substitute: &str, flags: u32) -> Vec<u8> {
        let substitute: Vec<u16> = substitute.encode_utf16().collect();
        let print: Vec<u16> = substitute.clone();
        let substitute_length = substitute.len() * 2;

        let mut buffer = vec![0u8; 20];
        buffer[0..4].copy_from_slice(&IO_REPARSE_TAG_SYMLINK.to_le_bytes());
        let data_length = 4 + substitute_length + 2 + print.len() * 2;
        buffer[4..6].copy_from_slice(&(data_length as u16).to_le_bytes());
        buffer[8..10].copy_from_slice(&0u16.to_le_bytes());
        buffer[10..12].copy_from_slice(&(substitute_length as u16).to_le_bytes());
        buffer[12..14].copy_from_slice(&((substitute_length + 2) as u16).to_le_bytes());
        buffer[14..16].copy_from_slice(&((print.len() * 2) as u16).to_le_bytes());
        buffer[16..20].copy_from_slice(&flags.to_le_bytes());

        for unit in &substitute {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        buffer.extend_from_slice(&0u16.to_le_bytes());
        for unit in &print {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        buffer
    }

    fn junction_buffer(substitute: &str) -> Vec<u8> {
        let substitute: Vec<u16> = substitute.encode_utf16().collect();
        let substitute_length = substitute.len() * 2;

        let mut buffer = vec![0u8; 16];
        buffer[0..4].copy_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        let data_length = substitute_length + 2;
        buffer[4..6].copy_from_slice(&(data_length as u16).to_le_bytes());
        buffer[8..10].copy_from_slice(&0u16.to_le_bytes());
        buffer[10..12].copy_from_slice(&(substitute_length as u16).to_le_bytes());
        buffer[12..14].copy_from_slice(&(substitute_length as u16).to_le_bytes());
        buffer[14..16].copy_from_slice(&0u16.to_le_bytes());

        for unit in &substitute {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer
    }

    #[test]
    fn formats_attributes_like_dotnet() {
        assert_eq!(
            attribute_string(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE),
            "Hidden, Archive"
        );
        assert_eq!(
            attribute_string(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE),
            "ReadOnly, Archive"
        );
        assert_eq!(
            attribute_string(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT),
            "Directory, ReparsePoint"
        );
        assert_eq!(
            attribute_string(FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT),
            "Archive, ReparsePoint"
        );
        assert_eq!(attribute_string(FILE_ATTRIBUTE_DIRECTORY), "Directory");
        assert_eq!(attribute_string(0), "0");
    }

    #[test]
    fn converts_filetime_to_unix_seconds() {
        let ticks = (1_477_984_205u64 + 11_644_473_600) * 10_000_000;
        let high = (ticks >> 32) as u32;
        let low = (ticks & 0xFFFF_FFFF) as u32;
        let seconds = filetime_to_unix_seconds(high, low);
        assert!((seconds - 1_477_984_205.0).abs() < 1e-6, "{seconds}");

        let before_epoch = filetime_to_unix_seconds(0x01, 0x0000_0001);
        let expected = (0x0000_0001_0000_0001i128 - 116_444_736_000_000_000) as f64 / 1e7;
        assert!((before_epoch - expected).abs() < 1e-6);
    }

    #[test]
    fn extracts_windows_file_names_and_extensions() {
        assert_eq!(windows_file_name(r"C:\dir\file.ps1"), "file.ps1");
        assert_eq!(windows_file_name("C:/dir/file.ps1"), "file.ps1");
        assert_eq!(windows_file_name(r"C:\dir\"), "dir");
        assert_eq!(windows_file_name("file.txt"), "file.txt");
        assert_eq!(windows_file_name(r"C:\"), r"C:\");

        assert_eq!(windows_extension(r"C:\dir\file.ps1"), ".ps1");
        assert_eq!(windows_extension(r"C:\dir\archive.tar.gz"), ".gz");
        assert_eq!(windows_extension(r"C:\dir\file"), "");
        assert_eq!(windows_extension(r"C:\dir\file."), "");
    }

    #[test]
    fn expands_percent_variables() {
        let path = std::env::var("PATH").expect("PATH is set");
        assert_eq!(expand_percent_vars("%PATH%"), path);
        assert_eq!(expand_percent_vars("x%PATH%y"), format!("x{path}y"));
        assert_eq!(
            expand_percent_vars("%STAT_TEST_VARIABLE_THAT_DOES_NOT_EXIST%"),
            "%STAT_TEST_VARIABLE_THAT_DOES_NOT_EXIST%"
        );
        assert_eq!(expand_percent_vars("a%%b"), "a%%b");
        assert_eq!(expand_percent_vars("100%"), "100%");
    }

    #[test]
    fn parses_absolute_symlink_reparse_point() {
        let parsed = parse_reparse_buffer(&symlink_buffer(r"\??\C:\target", 0)).unwrap();
        assert_eq!(parsed.kind, ReparseKind::SymbolicLink);
        assert_eq!(parsed.target, r"C:\target");
        assert!(!parsed.relative);
    }

    #[test]
    fn parses_relative_symlink_reparse_point() {
        let parsed =
            parse_reparse_buffer(&symlink_buffer(r"..\..\link-dest", SYMLINK_FLAG_RELATIVE))
                .unwrap();
        assert_eq!(parsed.kind, ReparseKind::SymbolicLink);
        assert_eq!(parsed.target, r"..\..\link-dest");
        assert!(parsed.relative);
    }

    #[test]
    fn parses_junction_reparse_point() {
        let parsed = parse_reparse_buffer(&junction_buffer(r"\??\C:\junction-dest")).unwrap();
        assert_eq!(parsed.kind, ReparseKind::JunctionPoint);
        assert_eq!(parsed.target, r"C:\junction-dest");
        assert!(!parsed.relative);
    }

    #[test]
    fn rejects_unknown_reparse_tags_and_bad_offsets() {
        let mut unknown = junction_buffer(r"C:\target");
        unknown[0..4].copy_from_slice(&0x8000_0017u32.to_le_bytes());
        let error = parse_reparse_buffer(&unknown).unwrap_err();
        assert!(error.contains("Invalid Reparse Tag"), "{error}");

        let mut truncated = symlink_buffer(r"C:\target", 0);
        truncated.truncate(24);
        assert!(parse_reparse_buffer(&truncated).is_err());
    }

    #[test]
    fn missing_stat_serializes_to_exists_only() {
        let json = serde_json::to_value(WinStat::missing()).unwrap();
        assert_eq!(json, serde_json::json!({"exists": false}));
    }

    #[test]
    fn existing_stat_keeps_win_stat_field_set() {
        let stat = WinStat {
            exists: true,
            attributes: Some("Archive".to_string()),
            isarchive: Some(true),
            isdir: Some(false),
            ishidden: Some(false),
            isjunction: Some(false),
            islnk: Some(false),
            isreadonly: Some(false),
            isreg: Some(true),
            isshared: Some(false),
            nlink: Some(1),
            hlnk_targets: Some(Vec::new()),
            creationtime: Some(1.0),
            lastaccesstime: Some(1.0),
            lastwritetime: Some(1.0),
            path: Some(r"C:\file.txt".to_string()),
            filename: Some("file.txt".to_string()),
            owner: Some(None),
            extension: Some(".txt".to_string()),
            checksum: Some("abc".to_string()),
            size: Some(3),
            ..WinStat::default()
        };

        let json = serde_json::to_value(stat).unwrap();
        for key in [
            "exists",
            "attributes",
            "isarchive",
            "isdir",
            "ishidden",
            "isjunction",
            "islnk",
            "isreadonly",
            "isreg",
            "isshared",
            "nlink",
            "hlnk_targets",
            "creationtime",
            "lastaccesstime",
            "lastwritetime",
            "path",
            "filename",
            "owner",
            "extension",
            "checksum",
            "size",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
        assert!(json["owner"].is_null());
        assert!(json.get("sharename").is_none());
        assert!(json.get("lnk_target").is_none());
        assert!(json.get("lnk_source").is_none());
        assert!(json.get("lnk_type").is_none());
    }
}
