use crate::{
    Reply, activity, checkout,
    platform::*,
    rules::{Config, strings},
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn version() -> (Option<String>, Option<String>) {
    let Some(root) = checkout() else {
        let label = format!(
            "installed coldcleaner {} (not a Git checkout; revision unknown)",
            env!("CARGO_PKG_VERSION")
        );
        return (Some(label.clone()), Some(label));
    };
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&root)
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    if git(&["rev-parse", "--show-prefix"]).as_deref() != Some("") {
        return (None, None);
    }
    let Some(commit) = git(&["rev-parse", "HEAD"]) else {
        return (None, None);
    };
    let branch = git(&["branch", "--show-current"])
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "detached".into());
    let short = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| commit.clone());
    let mut code = format!("{branch} @ {short}");
    if Command::new("git")
        .current_dir(&root)
        .args(["merge-base", "--is-ancestor", "origin/main", "HEAD"])
        .output()
        .is_ok_and(|out| out.status.code() == Some(1))
    {
        code.push_str(
            " (WARNING: does not contain origin/main; newer hosts and fixes are not in use)",
        );
    }
    (Some(code), Some(commit))
}

#[derive(Clone, Copy)]
pub struct Usage {
    pub total: u64,
    pub used: u64,
    pub percent: f64,
}

#[cfg(unix)]
pub fn disk() -> Result<Usage, String> {
    let path = if cfg!(target_os = "macos") {
        c"/System/Volumes/Data"
    } else {
        c"/"
    };
    let mut data = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), data.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        data.assume_init()
    };
    let unit = stat.f_frsize as u64;
    let total = stat.f_blocks as u64 * unit;
    let used = total.saturating_sub(stat.f_bfree as u64 * unit);
    let available = stat.f_bavail as u64 * unit;
    if total == 0 || used + available == 0 {
        return Err("invalid disk usage".into());
    }
    Ok(Usage {
        total,
        used,
        percent: (used as f64 * 100.0 / (used + available) as f64).ceil(),
    })
}

#[cfg(windows)]
pub fn disk() -> Result<Usage, String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let (mut total, mut available, mut free) = (0u64, 0u64, 0u64);
    let drive: Vec<_> = "C:\\\0".encode_utf16().collect();
    if unsafe { GetDiskFreeSpaceExW(drive.as_ptr(), &mut available, &mut total, &mut free) } == 0
        || total == 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let used = total.saturating_sub(free);
    Ok(Usage {
        total,
        used,
        percent: ((used as f64 * 10000.0 / total as f64).round() / 100.0),
    })
}

pub fn pressure(disk: Usage, threshold: u64) -> String {
    if disk.percent >= threshold as f64 {
        format!(
            "disk {:.2}% is at or above alert_pct {threshold}%",
            disk.percent
        )
    } else {
        String::new()
    }
}

pub fn report_name(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(".md") else {
        return false;
    };
    if !stem.is_ascii() || !(stem.len() == 10 || stem.len() == 57) {
        return false;
    }
    if !stem[..10].bytes().enumerate().all(|(i, c)| {
        if matches!(i, 4 | 7) {
            c == b'-'
        } else {
            c.is_ascii_digit()
        }
    }) {
        return false;
    }
    stem.len() == 10
        || stem[10..].bytes().enumerate().all(|(i, c)| match i {
            0 | 7 | 14 => c == b'-',
            1..=13 => c.is_ascii_digit(),
            _ => c.is_ascii_hexdigit() && !c.is_ascii_uppercase(),
        })
}

fn report_summary(path: &Path) -> Result<Value, String> {
    let text = read_bounded(path, 128 * 1024 * 1024)?;
    if text.is_empty() {
        return Err("report file is empty".into());
    }
    if !text.ends_with('\n') {
        return Err("report file is truncated (missing trailing newline)".into());
    }
    let written = text
        .lines()
        .next()
        .and_then(|s| s.strip_prefix("# coldcleaner "))
        .filter(|s| s.ends_with(" UTC") && s.len() == 23 && s.is_ascii())
        .ok_or("missing or invalid coldcleaner report header")?;
    crate::holds::timestamp(&format!("{}T{}Z", &written[..10], &written[11..19]))
        .map_err(|_| "invalid coldcleaner report timestamp")?;
    let header = |prefix: &str| {
        text.lines()
            .take_while(|s| !s.starts_with("## "))
            .find_map(|s| s.strip_prefix(prefix))
    };
    let mode = match header("Mode: ") {
        Some(s) if s.starts_with("dry run.") => "dry-run",
        Some(s) if s.starts_with("apply.") || s.starts_with("apply, limited to live tiers.") => {
            "apply"
        }
        _ => return Err("missing or truncated coldcleaner report mode".into()),
    };
    let rules = header("Rules: sha256 ").filter(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    });
    let mut hosts = Vec::new();
    let (mut actions, mut skipped, mut attention) = (0u64, 0u64, 0u64);
    let (mut would, mut acted) = (None, None);
    let mut host = None;
    let mut fields = 0;
    let mut action_table = false;
    let mut largest = false;
    let mut category = false;
    let mut totals = None;
    let mut metrics = false;
    let mut metrics_done = false;
    let mut referenced = Vec::new();
    let mut needs_person = false;
    let check = |host: Option<&str>, fields: u8| -> Result<(), String> {
        if let Some(name) = host.filter(|_| fields != 31) {
            return Err(format!(
                "report file is truncated (incomplete host section: {name})"
            ));
        }
        Ok(())
    };
    for line in text.lines() {
        if line.starts_with('|') && !line.ends_with('|') {
            return Err("report file is truncated (incomplete table row)".into());
        }
        if let Some(heading) = line.strip_prefix("## ") {
            check(host, fields)?;
            fields = 0;
            host = None;
            if heading.is_empty() {
                return Err("report file is truncated (empty section heading)".into());
            }
            category = heading == "Totals by category";
            metrics = heading == "Metrics";
            needs_person = heading == "Needs a person";
            if metrics {
                metrics_done = false;
            }
            if category {
                totals = Some((false, false, 0u64, 0u64, 0u64));
            }
            action_table = false;
            largest = false;
            if !matches!(
                heading,
                "Totals by category"
                    | "Needs a person"
                    | "Metrics"
                    | "Collection failures"
                    | "Manual fixes, report only"
            ) {
                hosts.push(heading);
                host = Some(heading);
            }
            continue;
        }
        if needs_person
            && let Some((who, _)) = line.strip_prefix("- ").and_then(|s| s.split_once(": "))
        {
            referenced.push(who);
        }
        if metrics {
            metrics_done |=
                line.starts_with("Metrics unavailable: ") || line.starts_with("| ") && action_table;
            action_table |= line.starts_with("| --- |");
        }
        if category && let Some((sep, row, n, free, done)) = &mut totals {
            if line.starts_with("| --- |") {
                *sep = true;
            } else if *sep && line.starts_with("| ") {
                let values: Vec<_> = line
                    .trim_matches('|')
                    .split('|')
                    .skip(1)
                    .map(|x| x.trim().parse::<u64>())
                    .collect();
                let [Ok(items), Ok(bytes), Ok(acted)] = values.as_slice() else {
                    return Err("report file is truncated (invalid category totals row)".into());
                };
                *row = true;
                *n = n.saturating_add(*items);
                *free = free.saturating_add(*bytes);
                *done = done.saturating_add(*acted);
            }
        }
        if host.is_none() {
            continue;
        }
        let amount = |s: &str| {
            s.rsplit_once('(')?
                .1
                .strip_suffix(" bytes)")?
                .parse::<u64>()
                .ok()
        };
        for (key, bit) in [("Before", 1), ("After", 2)] {
            if let Some(value) = line.strip_prefix(&format!("{key}: ")) {
                if value != "unavailable" && !(value.contains("% (") && value.ends_with(" bytes))"))
                {
                    return Err(format!("report file is truncated (invalid {key} line)"));
                }
                fields |= bit;
            }
        }
        if line.starts_with("Would free: ") {
            would = Some(would.unwrap_or(0u64).saturating_add(
                amount(line).ok_or("report file is truncated (invalid Would free line)")?,
            ));
            fields |= 4;
        }
        if line.starts_with("Acted on: ") {
            acted = Some(acted.unwrap_or(0u64).saturating_add(
                amount(line).ok_or("report file is truncated (invalid Acted on line)")?,
            ));
        }
        if line.starts_with("- ATTENTION: ") {
            attention += 1;
        }
        if line == "| --- | --- | --- | ---: | --- |" {
            if largest {
                fields |= 16;
            } else if fields & 8 == 0 {
                action_table = true;
            }
        } else if let Some(count) = line
            .strip_prefix("### Skipped: ")
            .and_then(|s| s.parse::<u64>().ok())
        {
            fields |= 8;
            skipped = skipped.saturating_add(count);
            action_table = false;
        } else if line.starts_with("Largest ") && line.ends_with(" skipped:") {
            largest = true;
            action_table = false;
        } else if action_table && line.starts_with("| ") {
            actions += 1;
        } else {
            action_table = false;
        }
    }
    check(host, fields)?;
    if let Some((sep, row, n, free, done)) = totals {
        if !sep || !row {
            return Err("report file is truncated (incomplete category totals table)".into());
        }
        if n > actions
            || done > acted.unwrap_or(0)
            || free > would.unwrap_or(0).saturating_add(acted.unwrap_or(0))
        {
            return Err("report file is truncated (category totals exceed host sections)".into());
        }
    }
    if text.contains("\n## Metrics\n") && !metrics_done {
        return Err("report file is truncated (incomplete metrics table)".into());
    }
    if hosts.is_empty() && !metrics_done {
        return Err("report file is truncated (missing report body)".into());
    }
    for key in ["Hosts: ", "Reclaim dry run complete for: "] {
        if let Some(names) = header(key) {
            referenced.extend(names.split(", "));
        }
    }
    referenced.retain(|n| !hosts.contains(n));
    referenced.sort();
    referenced.dedup();
    if !referenced.is_empty() {
        return Err(format!(
            "report file is truncated (missing host section(s): {})",
            referenced.join(", ")
        ));
    }
    Ok(
        json!({"path":path_text(path),"readable":true,"written":written,"mode":mode,"rules_sha256":rules,
        "would_free_bytes":would,"acted_bytes":acted,"hosts":hosts.len(),"actions":actions,"skipped":skipped,"attention":attention}),
    )
}

pub fn show(cfg: &Config, names: &[String]) -> Reply {
    let dir = Path::new(cfg.data["report_dir"].as_str().unwrap());
    let threshold = cfg.data["alert_pct"].as_u64().unwrap();
    let mut hosts = Vec::new();
    let mut errors = Vec::new();
    let mut attention = Vec::new();
    let mut missing = 0;
    for name in names {
        let host = &cfg.data["hosts"][name];
        let local = host["ssh"].is_null();
        let usage = if local {
            disk()
        } else {
            Err("run the standalone binary on this host with --local".into())
        };
        let note = usage
            .as_ref()
            .map(|d| pressure(*d, threshold))
            .unwrap_or_default();
        if !note.is_empty() {
            attention.push(format!("{name}: {note}"));
        }
        if let Err(e) = &usage {
            errors.push(format!("{name}: {e}"));
            missing += 1;
        }
        let d = usage.as_ref().ok();
        hosts.push(json!({"name":name,"kind":host["kind"],"local":local,"available":d.is_some(),
            "disk_total_bytes":d.map(|d|d.total),"disk_used_bytes":d.map(|d|d.used),"disk_percent":d.map(|d|d.percent),
            "at_or_above_alert":!note.is_empty(),"attention":note,"error":usage.as_ref().err()}));
    }
    let mut files: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| report_name(&e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .collect();
    files.sort();
    let last=files.last().map(|path|report_summary(path).unwrap_or_else(|e|{
        errors.push(format!("last report unreadable ({e}): {}",path_text(path)));
        json!({"path":path_text(path),"readable":false,"error":e,"written":null,"mode":null,"rules_sha256":null,
            "would_free_bytes":null,"acted_bytes":null,"hosts":0,"actions":0,"skipped":0,"attention":0})
    }));
    let (code, status) = if (missing > 0 && missing == hosts.len())
        || last.as_ref().is_some_and(|v| v["readable"] == false)
    {
        (2, "incomplete")
    } else if missing > 0 || !attention.is_empty() {
        (1, "attention")
    } else {
        (0, "ok")
    };
    Ok((
        code,
        json!({"schema_version":1,"status":status,"code":version().0,"alert_pct":threshold,"report_dir":cfg.data["report_dir"],
        "report_count":files.len(),"hosts":hosts,"last_report":last,"attention":attention,"errors":errors}),
    ))
}

fn writable(path: &Path) -> Result<String, String> {
    let Some(ancestor) = path.ancestors().find(|p| p.exists()) else {
        return Err("directory unavailable".into());
    };
    let label = path_text(path);
    if !ancestor.is_dir() {
        return Err(format!(
            "{label}: {} is not a directory",
            path_text(ancestor)
        ));
    }
    #[cfg(unix)]
    {
        let raw = std::ffi::CString::new(ancestor.as_os_str().as_encoded_bytes())
            .map_err(|e| e.to_string())?;
        if unsafe { libc::access(raw.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
            return Err(format!("{label}: {} is not writable", path_text(ancestor)));
        }
    }
    #[cfg(windows)]
    if !ancestor
        .metadata()
        .is_ok_and(|m| !m.permissions().readonly())
    {
        return Err(format!("{label}: {} is not writable", path_text(ancestor)));
    }
    Ok(if ancestor == path {
        label
    } else {
        format!("{label} (will be created in {})", path_text(ancestor))
    })
}

fn needs_verified_storage(live: &Value, windows: bool) -> bool {
    strings(live).any(|tier| windows || matches!(tier, "worktree" | "clone" | "archive"))
}

fn windows_share(target: &Path) -> bool {
    path_text(target).starts_with(r"\\?\UNC\")
}

fn check_nas(
    root: &Path,
    local: Option<&Path>,
    mounts: &[(PathBuf, String)],
    device: impl Fn(&Path) -> std::io::Result<u64>,
) -> Result<(), String> {
    let resolve = |p: &Path| {
        p.canonicalize()
            .map_err(|e| format!("{}: {e}", path_text(p)))
    };
    let target = resolve(root)?;
    if cfg!(windows) {
        return windows_share(&target).then_some(()).ok_or_else(|| {
            "Windows archives require a mounted SMB share addressed by UNC path".into()
        });
    }
    let filesystems = |path: &Path| {
        let point = mounts
            .iter()
            .map(|(p, _)| p)
            .filter(|p| path.starts_with(p))
            .max_by_key(|p| p.components().count())
            .ok_or_else(|| format!("cannot identify the filesystem for {}", path_text(path)))?;
        Ok::<Vec<_>, String>(
            mounts
                .iter()
                .filter(|(p, _)| p == point)
                .map(|(_, kind)| kind.as_str())
                .collect(),
        )
    };
    let Some(mount) = local else {
        let kinds = filesystems(&target)?;
        let network = |k: &str| matches!(k, "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs");
        return if kinds.iter().any(|k| network(k))
            && kinds.iter().all(|k| network(k) || *k == "autofs")
        {
            Ok(())
        } else {
            Err("archive target is not a mounted NAS filesystem".into())
        };
    };
    let label = path_text(mount);
    let unmounted = |_| format!("archive drive is not mounted at {label}");
    let drive = device(mount).map_err(unmounted)?;
    if mount.is_symlink() || drive == device(&mount.join("..")).map_err(unmounted)? {
        return Err(format!("archive drive is not mounted at {label}"));
    }
    if device(&target).map_err(|e| e.to_string())? != drive {
        return Err(format!(
            "archive folder {} is not on the drive mounted at {label}",
            path_text(root)
        ));
    }
    if device(Path::new("/")).map_err(|e| e.to_string())? == drive {
        return Err(format!(
            "archive drive at {label} is on the same filesystem as /"
        ));
    }
    if filesystems(&resolve(mount)?)?
        .iter()
        .any(|k| matches!(*k, "tmpfs" | "ramfs" | "devtmpfs"))
    {
        return Err(format!(
            "archive drive at {label} is memory-backed and will not survive a reboot"
        ));
    }
    Ok(())
}

fn tool(name: &str) -> Result<PathBuf, String> {
    let name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|p| p.join(&name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} not found on PATH"))
}

fn open_files(inventory: &Result<String, String>) -> Result<String, String> {
    match inventory {
        Ok(_) => Ok("no separate lsof scan; see process inventory".into()),
        Err(_) => Err("not checked: process inventory failed".into()),
    }
}

pub fn doctor(cfg: &Config, names: &[String]) -> Reply {
    let mut checks = Vec::new();
    let mut add = |name: &str, result: Result<String, String>| {
        checks.push(json!({"name":name,"ok":result.is_ok(),"detail":result.unwrap_or_else(|e|e)}));
    };
    add(
        "rust",
        Ok(format!("coldcleaner-rs {}", env!("CARGO_PKG_VERSION"))),
    );
    if cfg.data.get("nas_root").is_some() {
        add("zstd", Ok("built-in zstd reader".into()));
    }
    add("git", tool("git").map(|p| path_text(&p)));
    add(
        "gh auth",
        tool("gh").and_then(|gh| {
            let out = Command::new(gh)
                .args(["auth", "status"])
                .env("GH_TELEMETRY", "false")
                .stdin(Stdio::null())
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("gh auth status OK".to_owned())
            } else if String::from_utf8_lossy(&out.stderr)
                .contains("not logged into any GitHub hosts")
            {
                Err(
                    "You are not logged into any GitHub hosts. To log in, run: gh auth login"
                        .to_owned(),
                )
            } else {
                Err(format!(
                    "gh auth status exited {}. Check GitHub access on the controller.",
                    out.status.code().unwrap_or(1)
                ))
            }
        }),
    );
    if let Some(root) = cfg.data["nas_root"].as_str() {
        let path = Path::new(root);
        let agents = names
            .iter()
            .any(|n| cfg.agent(n, "dehydrate") || cfg.agent(n, "cold-archive"));
        let live = &cfg.data["live"];
        let archives = cfg.data["archive_before_delete"] != "off";
        let applies = archives && live.as_array().is_some_and(|tiers| !tiers.is_empty());
        let local = cfg.data["local_archive_mount"]
            .as_str()
            .filter(|s| !s.is_empty());
        let ssh_hosts = names
            .iter()
            .filter(|n| !cfg.data["hosts"][n.as_str()]["ssh"].is_null())
            .map(String::as_str)
            .collect::<Vec<_>>();
        let mounted = agents || archives && needs_verified_storage(live, cfg!(windows));
        let check = if (applies || agents) && !path.is_dir() {
            Err(format!(
                "{root}: mount the archive and verify the directory is accessible"
            ))
        } else if archives
            && local.is_some()
            && !ssh_hosts.is_empty()
            && needs_verified_storage(live, false)
        {
            Err(format!(
                "{}: local_archive_mount only supports data on the controller; the remote host cannot recheck the drive",
                ssh_hosts.join(", ")
            ))
        } else if !mounted {
            writable(path)
        } else {
            mount_points()
                .and_then(|mounts| {
                    check_nas(path, local.map(Path::new), &mounts, |p| {
                        p.metadata().map(|m| key(&m).0)
                    })
                })
                .and_then(|()| writable(path))
        };
        add("nas_root", check);
    }
    add(
        "report_dir",
        writable(Path::new(cfg.data["report_dir"].as_str().unwrap())),
    );
    for name in names {
        let local = cfg.data["hosts"][name]["ssh"].is_null();
        add(
            &format!("{name} reach"),
            if local {
                Ok("local shell".into())
            } else {
                Err("run on this host with --local".into())
            },
        );
        let inventory = if local {
            activity::references()
                .map(|refs| format!("{} process references readable", refs.len()))
                .map_err(|e| {
                    if cfg!(target_os = "linux") {
                        e.replace("README#sudo", "docs/native.md#linux-process-inventory")
                    } else {
                        e
                    }
                })
        } else {
            Err("not checked: host unreachable".into())
        };
        let files = if local {
            open_files(&inventory)
        } else {
            inventory.clone()
        };
        add(&format!("{name} process inventory"), inventory);
        add(
            &format!("{name} scheduler inventory"),
            if local {
                activity::scheduler()
                    .map(|refs| format!("{} scheduler path references readable", refs.len()))
                    .map_err(|e| e.split_whitespace().collect::<Vec<_>>().join(" "))
            } else {
                Err("not checked: host unreachable".into())
            },
        );
        if cfg.data["hosts"][name]["kind"] == "posix" {
            add(&format!("{name} open files"), files);
        }
    }
    let failed = checks.iter().any(|c| c["ok"] == false);
    Ok((
        u8::from(failed),
        json!({"schema_version":1,"status":if failed{"attention"}else{"ok"},"checks":checks}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_recognized_report_files() {
        assert!(report_name("2026-01-02.md"));
        assert!(report_name(
            "2026-01-02-123456-000000-0123456789abcdef0123456789abcdef.md"
        ));
        assert!(!report_name("2026-01-02.md.old"));
        assert!(!report_name("2026-01-02-x.md"));
    }
    #[test]
    fn at_threshold_is_attention() {
        let u = Usage {
            total: 100,
            used: 87,
            percent: 87.0,
        };
        assert!(pressure(u, 88).is_empty());
        assert_eq!(pressure(u, 87), "disk 87.00% is at or above alert_pct 87%");
    }

    #[test]
    fn windows_needs_verified_storage_for_every_live_tier() {
        for (live, windows, posix) in [
            (json!([]), false, false),
            (json!(["rebuild"]), true, false),
            (json!(["archive"]), true, true),
            (json!(["worktree"]), true, true),
            (json!(["clone"]), true, true),
            (json!(["rebuild", "clone"]), true, true),
        ] {
            assert_eq!(needs_verified_storage(&live, true), windows, "{live}");
            assert_eq!(needs_verified_storage(&live, false), posix, "{live}");
        }
    }

    #[test]
    fn open_files_are_unchecked_when_the_process_inventory_fails() {
        assert_eq!(
            open_files(&Ok("3 process references readable".into())),
            Ok("no separate lsof scan; see process inventory".into())
        );
        assert_eq!(
            open_files(&Err("process inventory incomplete".into())),
            Err("not checked: process inventory failed".into())
        );
    }

    #[test]
    fn windows_archives_need_a_resolved_unc_share() {
        for (target, expected) in [
            (r"\\?\UNC\nas.example\backup\coldcleaner", true),
            (r"\\?\UNC\nas.example\backup\", true),
            (r"\\?\C:\backup\coldcleaner", false),
            (r"\\?\Volume{0a1b}\coldcleaner", false),
            (r"C:\backup\coldcleaner", false),
        ] {
            assert_eq!(windows_share(Path::new(target)), expected, "{target}");
        }
    }

    #[cfg(unix)]
    struct Storage(PathBuf);
    #[cfg(unix)]
    impl Storage {
        fn new(name: &str) -> Self {
            let base = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("cleaner-nas-{name}-{}", std::process::id()));
            fs::create_dir_all(base.join("drive/archive")).unwrap();
            fs::create_dir_all(base.join("ordinary/archive")).unwrap();
            for (target, link) in [
                ("ordinary/archive", "drive/escape"),
                ("drive/archive", "ordinary/inward"),
                ("drive", "alias"),
            ] {
                std::os::unix::fs::symlink(base.join(target), base.join(link)).unwrap();
            }
            Self(base)
        }
        fn check(
            &self,
            root: &str,
            local: Option<&str>,
            kinds: &[&str],
            devices: [u64; 2],
        ) -> Result<(), String> {
            let drive = self.0.join("drive");
            let mut mounts = vec![(PathBuf::from("/"), "ext4".to_owned())];
            mounts.extend(kinds.iter().map(|k| (drive.clone(), (*k).to_owned())));
            let local = local.map(|p| self.0.join(p));
            check_nas(&self.0.join(root), local.as_deref(), &mounts, |p| {
                Ok(devices[usize::from(p.canonicalize()?.starts_with(&drive))])
            })
        }
    }
    #[cfg(unix)]
    impl Drop for Storage {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(unix)]
    fn network_archives_use_the_filesystem_at_the_resolved_destination() {
        let storage = Storage::new("network");
        for (root, kinds, expected) in [
            ("drive/archive", &["nfs4"][..], true),
            ("drive/archive", &["autofs", "cifs"], true),
            ("ordinary/inward", &["nfs4"], true),
            ("drive/escape", &["nfs4"], false),
            ("ordinary/archive", &["nfs4"], false),
            ("drive/archive", &["ext4"], false),
            ("drive/archive", &["autofs"], false),
            ("drive/archive", &["nfs4", "ext4"], false),
        ] {
            let result = storage.check(root, None, kinds, [1, 2]);
            assert_eq!(result.is_ok(), expected, "{root} {kinds:?} {result:?}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn local_archives_must_resolve_onto_the_separate_mounted_drive() {
        let storage = Storage::new("local");
        for (root, mount, kind, devices, problem) in [
            (
                "drive/escape",
                "drive",
                "ext4",
                [1, 2],
                "is not on the drive mounted at",
            ),
            ("drive/archive", "drive", "ext4", [1, 2], ""),
            ("ordinary/inward", "drive", "ext4", [1, 2], ""),
            (
                "drive/escape",
                "drive",
                "nfs4",
                [1, 2],
                "is not on the drive mounted at",
            ),
            (
                "drive/archive",
                "drive",
                "ext4",
                [1, 1],
                "is not mounted at",
            ),
            (
                "drive/archive",
                "alias",
                "ext4",
                [1, 2],
                "is not mounted at",
            ),
            (
                "drive/archive",
                "absent",
                "ext4",
                [1, 2],
                "is not mounted at",
            ),
            (
                "drive/archive",
                "drive",
                "tmpfs",
                [1, 2],
                "is memory-backed",
            ),
        ] {
            let result = storage.check(root, Some(mount), &[kind], devices);
            match result {
                Ok(()) => assert_eq!(problem, "", "{root} {mount} {kind}"),
                Err(e) => assert!(!problem.is_empty() && e.contains(problem), "{root} {e}"),
            }
        }
        let drive = storage.0.join("drive");
        let mounts = [(drive.clone(), "ext4".to_owned())];
        let same_as_root = check_nas(&drive.join("archive"), Some(&drive), &mounts, |p| {
            Ok(if p.ends_with("..") { 1 } else { 2 })
        });
        assert!(same_as_root.unwrap_err().contains("same filesystem as /"));
    }
}
