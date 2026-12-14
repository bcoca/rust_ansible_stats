#![cfg(unix)]

use serde_json::{json, Value};
use std::env;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const SHA1_HELLO: &str = "f572d396fae9206628714fb2ce00f72e94f2258f";
const CHECKSUMS: [(&str, &str); 6] = [
    ("md5", "b1946ac92492d2347c6235b4d2611184"),
    ("sha1", SHA1_HELLO),
    ("sha224", "2d6d67d91d0badcdd06cbbba1fe11538a68a37ec9c2e26457ceff12b"),
    (
        "sha256",
        "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
    ),
    (
        "sha384",
        "1d0f284efe3edea4b9ca3bd514fa134b17eae361ccc7a1eefeff801b9bd6604e01f21f6bf249ef030599f0c218f2ba8c",
    ),
    (
        "sha512",
        "e7c22b994c59d9cf2b48e549b1e24666636045930d3da7c1acb299d1c3b7f931f94aae41edda2c2b207a36e10f8bcb8d45223e54878f5b316e7ce3b6bc019629",
    ),
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let unique = format!(
            "stat-test-{}-{}",
            process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let path = env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunResult {
    code: i32,
    stdout: Value,
    stderr: String,
}

fn parse_result(output: process::Output) -> RunResult {
    let stdout_raw = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stdout = serde_json::from_str(&stdout_raw).unwrap_or_else(|error| {
        panic!("stdout is not valid JSON: {stdout_raw:?}\nstderr: {stderr}\nerror: {error}")
    });

    RunResult {
        code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
    }
}

fn run_args(args: &Value) -> RunResult {
    let dir = TempDir::new();
    let args_path = dir.path().join("args.json");
    fs::write(&args_path, serde_json::to_vec(args).unwrap()).unwrap();
    run_args_file(&args_path)
}

fn run_args_file(path: &Path) -> RunResult {
    let output = Command::new(env!("CARGO_BIN_EXE_stat"))
        .arg(path)
        .output()
        .expect("run stat binary");
    parse_result(output)
}

fn run_no_args() -> RunResult {
    let output = Command::new(env!("CARGO_BIN_EXE_stat"))
        .output()
        .expect("run stat binary");
    parse_result(output)
}

fn stat_args(path: &Path) -> Value {
    json!({
        "_ansible_module_name": "stat",
        "path": path.to_string_lossy(),
    })
}

fn stat_args_with(path: &Path, extra: Value) -> Value {
    let mut args = stat_args(path);
    if let Value::Object(map) = extra {
        let object = args.as_object_mut().unwrap();
        for (key, value) in map {
            object.insert(key, value);
        }
    }
    args
}

fn no_extras() -> Value {
    json!({
        "get_mime": false,
        "get_attributes": false,
        "get_checksum": false,
    })
}

fn follow_no_extras() -> Value {
    json!({
        "follow": true,
        "get_mime": false,
        "get_attributes": false,
        "get_checksum": false,
    })
}

fn assert_ok(result: &RunResult) {
    assert_eq!(result.code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.stdout["changed"], json!(false));
    assert!(
        result.stdout.get("failed").is_none(),
        "unexpected failure: {}",
        result.stdout
    );
    assert!(result.stdout["stat"].is_object());
}

fn stat(result: &RunResult) -> &Value {
    &result.stdout["stat"]
}

fn assert_f64_close(actual: f64, seconds: i64, nanoseconds: i64) {
    let expected = seconds as f64 + nanoseconds as f64 / 1_000_000_000.0;
    assert!(
        (actual - expected).abs() < 1e-6,
        "actual {actual}, expected {expected}"
    );
}

#[test]
fn regular_file_matches_ansible_contract() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    // Capture metadata before running the module: hashing the file updates atime.
    let metadata = fs::metadata(&path).unwrap();
    let result = run_args(&stat_args(&path));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["exists"], json!(true));
    assert_eq!(
        stat["path"].as_str(),
        Some(path.to_string_lossy().as_ref())
    );
    assert_eq!(stat["mode"].as_str(), Some("0644"));
    assert_eq!(stat["isdir"], json!(false));
    assert_eq!(stat["ischr"], json!(false));
    assert_eq!(stat["isblk"], json!(false));
    assert_eq!(stat["isreg"], json!(true));
    assert_eq!(stat["isfifo"], json!(false));
    assert_eq!(stat["islnk"], json!(false));
    assert_eq!(stat["issock"], json!(false));
    assert_eq!(stat["isuid"], json!(false));
    assert_eq!(stat["isgid"], json!(false));
    assert!(stat["readable"].is_boolean());
    assert!(stat["writeable"].is_boolean());
    assert!(stat.get("writable").is_none());
    assert!(stat["executable"].is_boolean());

    assert_eq!(stat["uid"].as_u64(), Some(metadata.uid() as u64));
    assert_eq!(stat["gid"].as_u64(), Some(metadata.gid() as u64));
    assert_eq!(stat["size"].as_u64(), Some(metadata.size()));
    assert_eq!(stat["inode"].as_u64(), Some(metadata.ino()));
    assert_eq!(stat["dev"].as_u64(), Some(metadata.dev()));
    assert_eq!(stat["nlink"].as_u64(), Some(metadata.nlink()));
    assert_eq!(stat["blocks"].as_u64(), Some(metadata.blocks()));
    assert_eq!(stat["block_size"].as_u64(), Some(metadata.blksize()));
    assert_eq!(stat["device_type"].as_u64(), Some(metadata.rdev()));
    assert_eq!(
        stat["disk_usage_bytes"].as_u64(),
        Some(metadata.blocks() * 512)
    );

    assert_f64_close(
        stat["atime"].as_f64().unwrap(),
        metadata.atime(),
        metadata.atime_nsec(),
    );
    assert_f64_close(
        stat["mtime"].as_f64().unwrap(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    );
    assert_f64_close(
        stat["ctime"].as_f64().unwrap(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    );

    assert_eq!(stat["checksum"].as_str(), Some(SHA1_HELLO));
    assert!(stat["mimetype"].is_string());
    assert!(stat["charset"].is_string());
    assert!(stat.get("version").is_some());
    assert!(stat["attributes"].is_array());
    assert!(stat["attr_flags"].is_string());
    assert!(stat.get("lnk_source").is_none());
    assert!(stat.get("lnk_target").is_none());
    assert!(stat.get("selinux_context").is_none());

    if let Some(name) = stat.get("pw_name").and_then(Value::as_str) {
        assert!(!name.is_empty());
        assert!(!name.contains('"'));
    }
    if let Some(name) = stat.get("gr_name").and_then(Value::as_str) {
        assert!(!name.is_empty());
        assert!(!name.contains('"'));
    }
}

#[test]
fn missing_path_has_ansible_shape() {
    let dir = TempDir::new();
    let result = run_args(&stat_args(&dir.path().join("missing")));

    assert_eq!(result.code, 0);
    assert_eq!(
        result.stdout,
        json!({"changed": false, "stat": {"exists": false}})
    );
}

#[test]
fn relative_symlink_without_follow() {
    let dir = TempDir::new();
    let file = dir.path().join("file.txt");
    fs::write(&file, b"hello\n").unwrap();
    let link = dir.path().join("link");
    symlink("file.txt", &link).unwrap();

    let result = run_args(&stat_args_with(&link, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["exists"], json!(true));
    assert_eq!(stat["islnk"], json!(true));
    assert_eq!(stat["isreg"], json!(false));
    assert_eq!(stat["size"].as_u64(), Some("file.txt".len() as u64));
    assert_eq!(stat["lnk_target"].as_str(), Some("file.txt"));

    let expected_source = fs::canonicalize(&file).unwrap();
    assert_eq!(
        stat["lnk_source"].as_str(),
        Some(expected_source.to_string_lossy().as_ref())
    );
}

#[test]
fn relative_symlink_with_follow() {
    let dir = TempDir::new();
    let file = dir.path().join("file.txt");
    fs::write(&file, b"hello\n").unwrap();
    let link = dir.path().join("link");
    symlink("file.txt", &link).unwrap();

    let result = run_args(&stat_args_with(&link, follow_no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["islnk"], json!(false));
    assert_eq!(stat["isreg"], json!(true));
    assert_eq!(stat["size"].as_u64(), Some(6));
    assert!(stat.get("lnk_source").is_none());
    assert!(stat.get("lnk_target").is_none());
}

#[test]
fn dangling_symlink_without_follow() {
    let dir = TempDir::new();
    let link = dir.path().join("dangling");
    symlink("missing", &link).unwrap();

    let result = run_args(&stat_args_with(&link, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["exists"], json!(true));
    assert_eq!(stat["islnk"], json!(true));
    assert_eq!(stat["isreg"], json!(false));
    assert_eq!(stat["lnk_target"].as_str(), Some("missing"));

    let source = stat["lnk_source"].as_str().unwrap();
    assert!(Path::new(source).is_absolute());
    assert!(source.ends_with("missing"));
}

#[test]
fn dangling_symlink_with_follow_is_missing() {
    let dir = TempDir::new();
    let link = dir.path().join("dangling");
    symlink("missing", &link).unwrap();

    let result = run_args(&stat_args_with(&link, json!({"follow": true})));
    assert_eq!(result.code, 0);
    assert_eq!(
        result.stdout,
        json!({"changed": false, "stat": {"exists": false}})
    );
}

#[test]
fn symlink_to_directory_with_follow() {
    let dir = TempDir::new();
    let target = dir.path().join("target");
    fs::create_dir(&target).unwrap();
    let link = dir.path().join("dirlink");
    symlink("target", &link).unwrap();

    let result = run_args(&stat_args_with(&link, follow_no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["isdir"], json!(true));
    assert_eq!(stat["islnk"], json!(false));
}

#[test]
fn absolute_symlink() {
    let dir = TempDir::new();
    let file = dir.path().join("file.txt");
    fs::write(&file, b"hello\n").unwrap();
    let link = dir.path().join("link");
    symlink(&file, &link).unwrap();

    let result = run_args(&stat_args_with(&link, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["lnk_target"].as_str(), Some(file.to_string_lossy().as_ref()));
    let expected_source = fs::canonicalize(&file).unwrap();
    assert_eq!(
        stat["lnk_source"].as_str(),
        Some(expected_source.to_string_lossy().as_ref())
    );
}

#[test]
fn directory() {
    let dir = TempDir::new();
    let path = dir.path().join("directory");
    fs::create_dir(&path).unwrap();

    let result = run_args(&stat_args_with(&path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["isdir"], json!(true));
    assert_eq!(stat["isreg"], json!(false));
    assert_eq!(stat["issock"], json!(false));
}

#[test]
fn fifo() {
    let dir = TempDir::new();
    let path = dir.path().join("fifo");
    let status = Command::new("mkfifo").arg(&path).status();
    if !matches!(status, Ok(status) if status.success()) {
        return;
    }

    let result = run_args(&stat_args_with(&path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["isfifo"], json!(true));
    assert_eq!(stat["isreg"], json!(false));
}

#[test]
fn unix_socket() {
    let dir = TempDir::new();
    let path = dir.path().join("socket");
    let _listener = UnixListener::bind(&path).unwrap();

    let result = run_args(&stat_args_with(&path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["issock"], json!(true));
    assert_eq!(stat["isreg"], json!(false));
}

#[test]
fn character_device() {
    let path = Path::new("/dev/null");
    if !path.exists() {
        return;
    }

    let result = run_args(&stat_args_with(path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["ischr"], json!(true));
    assert!(stat["device_type"].as_u64().unwrap() > 0);
}

#[test]
fn procfs_file_does_not_require_birth_time() {
    let path = Path::new("/proc/self/status");
    if !path.exists() {
        return;
    }

    let result = run_args(&stat_args_with(path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    assert_eq!(stat["exists"], json!(true));
    assert!(stat["ctime"].as_f64().is_some());
}

#[test]
fn computes_all_supported_checksums() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    for (algorithm, expected) in CHECKSUMS {
        let args = stat_args_with(
            &path,
            json!({
                "checksum_algorithm": algorithm,
                "get_mime": false,
                "get_attributes": false,
            }),
        );
        let result = run_args(&args);
        assert_ok(&result);
        assert_eq!(
            stat(&result)["checksum"].as_str(),
            Some(expected),
            "algorithm {algorithm}"
        );
    }
}

#[test]
fn checksum_alias_selects_algorithm() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    for alias in ["checksum", "checksum_algo"] {
        let args = stat_args_with(
            &path,
            json!({
                alias: "sha256",
                "get_mime": false,
                "get_attributes": false,
            }),
        );
        let result = run_args(&args);
        assert_ok(&result);
        assert_eq!(
            stat(&result)["checksum"].as_str(),
            Some("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"),
            "alias {alias}"
        );
    }
}

#[test]
fn invalid_checksum_algorithm_fails() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    let args = stat_args_with(
        &path,
        json!({"checksum_algorithm": "sha999", "get_checksum": false}),
    );
    let result = run_args(&args);

    assert_eq!(result.code, 1);
    assert_eq!(result.stdout["failed"], json!(true));
    assert!(
        result.stdout["msg"]
            .as_str()
            .unwrap()
            .contains("checksum_algorithm")
    );
}

#[test]
fn accepts_win_stat_get_size_option_on_posix() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    // `get_size` belongs to win_stat; ansible.builtin.stat always reports size,
    // so the option is accepted and ignored here.
    let result = run_args(&stat_args_with(&path, json!({"get_size": false})));
    assert_ok(&result);
    assert_eq!(stat(&result)["size"].as_u64(), Some(6));
}

#[test]
fn disabled_features_omit_fields() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    let result = run_args(&stat_args_with(&path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);

    for key in [
        "mimetype",
        "charset",
        "version",
        "attributes",
        "attr_flags",
        "checksum",
    ] {
        assert!(stat.get(key).is_none(), "unexpected field {key}");
    }
}

#[test]
fn special_permission_bits() {
    let dir = TempDir::new();
    let path = dir.path().join("mode");
    fs::write(&path, b"x").unwrap();

    let cases: [(u32, bool, bool); 3] = [
        (0o4755, true, false),
        (0o2755, false, true),
        (0o1755, false, false),
    ];

    for (mode, isuid, isgid) in cases {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let result = run_args(&stat_args_with(&path, no_extras()));
        assert_ok(&result);
        let stat = stat(&result);
        let expected_mode = format!("{mode:04o}");

        assert_eq!(stat["mode"].as_str(), Some(expected_mode.as_str()));
        assert_eq!(stat["isuid"], json!(isuid));
        assert_eq!(stat["isgid"], json!(isgid));
        assert_eq!(stat["xoth"], json!(true));
    }
}

#[test]
fn ctime_is_change_time_not_birth_time() {
    let dir = TempDir::new();
    let path = dir.path().join("ctime");
    fs::write(&path, b"x").unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let result = run_args(&stat_args_with(&path, no_extras()));
    assert_ok(&result);
    let stat = stat(&result);
    let ctime = stat["ctime"].as_f64().unwrap();
    let mtime = stat["mtime"].as_f64().unwrap();

    assert!(
        ctime > mtime,
        "ctime {ctime} should be later than mtime {mtime} after chmod"
    );

    let metadata = fs::metadata(&path).unwrap();
    assert_f64_close(ctime, metadata.ctime(), metadata.ctime_nsec());
}

#[test]
fn expands_tilde_and_environment_variables() {
    let home = match env::var("HOME") {
        Ok(home) => home,
        Err(_) => return,
    };

    for input in ["~", "$HOME", "${HOME}"] {
        let result = run_args(&stat_args_with(Path::new(input), no_extras()));
        assert_ok(&result);
        assert_eq!(
            stat(&result)["path"].as_str(),
            Some(home.as_str()),
            "input {input}"
        );
    }
}

#[test]
fn path_aliases_work() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    for alias in ["name", "dest"] {
        let mut args = no_extras();
        args.as_object_mut().unwrap().insert(
            "_ansible_module_name".to_string(),
            json!("stat"),
        );
        args.as_object_mut()
            .unwrap()
            .insert(alias.to_string(), json!(path.to_string_lossy()));

        let result = run_args(&args);
        assert_ok(&result);
        assert_eq!(
            stat(&result)["path"].as_str(),
            Some(path.to_string_lossy().as_ref()),
            "alias {alias}"
        );
    }
}

#[test]
fn missing_args_file_fails() {
    let dir = TempDir::new();
    let result = run_args_file(&dir.path().join("missing.json"));

    assert_eq!(result.code, 1);
    assert_eq!(result.stdout["failed"], json!(true));
    assert!(result.stdout["msg"].as_str().unwrap().contains("read"));
}

#[test]
fn missing_path_argument_fails() {
    let result = run_args(&json!({"_ansible_module_name": "stat"}));

    assert_eq!(result.code, 1);
    assert_eq!(result.stdout["failed"], json!(true));
    assert!(result.stdout["msg"].as_str().unwrap().contains("path"));
}

#[test]
fn invalid_args_file_fails() {
    let dir = TempDir::new();
    let path = dir.path().join("bad.json");
    fs::write(&path, "{not json").unwrap();

    let result = run_args_file(&path);

    assert_eq!(result.code, 1);
    assert_eq!(result.stdout["failed"], json!(true));
    assert!(result.stdout["msg"].as_str().unwrap().contains("parse"));
}

#[test]
fn no_args_fails() {
    let result = run_no_args();

    assert_eq!(result.code, 1);
    assert_eq!(result.stdout["failed"], json!(true));
    assert!(result.stdout["msg"].as_str().unwrap().contains("argument"));
}

#[test]
fn debug_output_goes_to_stderr() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    let args = stat_args_with(
        &path,
        json!({
            "_ansible_debug": true,
            "get_mime": false,
            "get_attributes": false,
            "get_checksum": false,
        }),
    );
    let result = run_args(&args);

    assert_ok(&result);
    assert!(
        result.stderr.contains("[DEBUG]"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn selinux_context_has_ansible_shape() {
    let dir = TempDir::new();
    let path = dir.path().join("file.txt");
    fs::write(&path, b"hello\n").unwrap();

    let args = stat_args_with(
        &path,
        json!({
            "get_selinux_context": true,
            "get_mime": false,
            "get_attributes": false,
            "get_checksum": false,
        }),
    );
    let result = run_args(&args);

    assert_ok(&result);
    let context = stat(&result)["selinux_context"]
        .as_array()
        .expect("selinux_context should be an array");
    // Ansible returns user/role/type, plus range only when MLS is enabled.
    assert!(context.len() == 3 || context.len() == 4);
    for part in context {
        assert!(part.is_null() || part.is_string());
    }
}
