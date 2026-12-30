#![cfg(unix)]
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cleaner-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let rules = format!(
            r#"alert_pct = 100
worktree_idle_days = 7
archive_idle_days = 0
archive_before_delete = "off"
report_dir = "{}/reports"
already_compressed_extensions = []
live = []
[hosts."local"]
kind = "posix"
archive = ["{}/inputs/*"]
"#,
            dir.display(),
            dir.display()
        );
        fs::write(dir.join("test.toml"), rules).unwrap();
        fs::create_dir(dir.join("inputs")).unwrap();
        Self(dir)
    }

    fn run(&self, args: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_coldcleaner-rs"))
            .current_dir(&self.0)
            .env_clear()
            .env("HOME", &self.0)
            .env("PATH", self.0.join("no-programs"))
            .args(args)
            .args(["--rules", "test.toml", "--json"])
            .output()
            .unwrap();
        let data: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(data["schema_version"], 1);
        (out.status.code().unwrap(), data)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn no_interpreter_or_git_required_for_local_status_and_validation() {
    let f = Fixture::new();
    let (code, checked) = f.run(&["check-rules"]);
    assert_eq!(code, 0, "{checked}");
    assert_eq!(checked["live"], serde_json::json!([]));
    let (code, status) = f.run(&["status", "--host", "local"]);
    assert_eq!(code, 0, "{status}");
    assert!(status["hosts"][0]["disk_total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(status["report_count"], 0);
    let (code, doctor) = f.run(&["doctor", "--host", "local"]);
    assert_eq!(code, 1);
    assert_eq!(doctor["status"], "attention");
    let checks = doctor["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|v| v["name"] == "rust" && v["ok"] == true)
    );
    assert!(
        checks
            .iter()
            .any(|v| v["name"] == "git" && v["ok"] == false)
    );
    assert!(
        checks
            .iter()
            .any(|v| v["name"] == "local scheduler inventory" && v["ok"] == false)
    );
    let ok = |name: &str| &checks.iter().find(|v| v["name"] == name).unwrap()["ok"];
    assert_eq!(ok("local open files"), ok("local process inventory"));
    assert!(!f.0.join("reports").exists());
}

#[test]
fn doctor_rejects_a_local_archive_drive_for_an_ssh_host_that_would_archive() {
    let f = Fixture::new();
    let drive = f.0.join("drive");
    fs::create_dir_all(drive.join("archive")).unwrap();
    let base = fs::read_to_string(f.0.join("test.toml")).unwrap();
    for (tier, archiving, expected) in [
        ("archive", "on", false),
        ("worktree", "on", false),
        ("clone", "on", false),
        ("rebuild", "on", true),
        ("archive", "off", true),
    ] {
        let rules = base
            .replace("live = []", &format!("live = [\"{tier}\"]"))
            .replace(
                "archive_before_delete = \"off\"",
                &format!(
                    "archive_before_delete = \"{archiving}\"\nlocal_archive_mount = \"{0}\"\nnas_root = \"{0}/archive\"",
                    drive.display()
                ),
            );
        fs::write(
            f.0.join("test.toml"),
            rules + "[hosts.box]\nkind = \"posix\"\nssh = \"box.example.invalid\"\n",
        )
        .unwrap();
        let (code, doctor) = f.run(&["doctor", "--host", "box"]);
        assert_eq!(code, 1, "{doctor}");
        let checks = doctor["checks"].as_array().unwrap();
        let storage = checks.iter().find(|v| v["name"] == "nas_root").unwrap();
        assert_eq!(storage["ok"], expected, "{tier} {archiving} {storage}");
        if !expected {
            assert_eq!(
                storage["detail"],
                "box: local_archive_mount only supports data on the controller; the remote host cannot recheck the drive"
            );
        }
        let files = checks.iter().find(|v| v["name"] == "box open files");
        assert_eq!(files.unwrap()["detail"], "not checked: host unreachable");
    }
}

#[test]
fn preview_without_inventory_cannot_propose_or_authorize_cleanup() {
    let f = Fixture::new();
    let source = f.0.join("inputs/example");
    fs::write(&source, b"original data").unwrap();
    let (code, data) = f.run(&["reclaim", "--host", "local", "--no-gh"]);
    assert_eq!(code, 0, "{data}");
    assert_eq!(data["mode"], "dry-run");
    assert_eq!(data["hosts"][0]["acted_bytes"], 0);
    assert_eq!(data["hosts"][0]["skipped"], 1);
    assert!(data["hosts"][0]["actions"].as_array().unwrap().is_empty());
    for key in ["plan", "report"] {
        let path = Path::new(data[key].as_str().unwrap());
        assert_eq!(path.parent(), Some(f.0.join("reports").as_path()));
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        let text = fs::read_to_string(path).unwrap();
        assert!(!text.contains("Reclaim dry run complete for:"));
    }
    let (code, status) = f.run(&["status", "--host", "local"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["last_report"]["readable"], true);
    assert_eq!(fs::read(source).unwrap(), b"original data");
}

#[test]
fn refuses_invalid_arguments_and_unsafe_report_overrides() {
    let f = Fixture::new();
    let (code, bad) = f.run(&["status", "--unknown"]);
    assert_eq!((code, bad["status"].as_str()), (2, Some("incomplete")));
    let (code, bad) = f.run(&[
        "reclaim",
        "--host",
        "local",
        "--report-dir",
        "inputs/report",
    ]);
    assert_eq!((code, bad["status"].as_str()), (1, Some("refused")));
    assert!(!f.0.join("inputs/report").exists());
}
