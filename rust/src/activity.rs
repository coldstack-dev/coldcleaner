use crate::platform::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::{fs, io};

pub type References = BTreeSet<PathBuf>;

#[cfg(unix)]
fn add_paths(found: &mut References, text: impl AsRef<[u8]>) {
    use std::os::unix::ffi::OsStrExt;
    let mut add = |part: &[u8]| {
        if let Some(pos) = part.iter().position(|&b| b == b'/')
            && part.len() > pos + 1
        {
            found.insert(PathBuf::from(std::ffi::OsStr::from_bytes(&part[pos..])));
        }
    };
    for item in text.as_ref().split(|c| b"\0:='\",;|()<>\n".contains(c)) {
        add(item);
        if let Ok(s) = std::str::from_utf8(item) {
            for word in s.split_whitespace() {
                add(word.as_bytes());
            }
        } else {
            item.split(u8::is_ascii_whitespace).for_each(&mut add);
        }
    }
}

#[cfg(target_os = "linux")]
fn process(dir: &Path, found: &mut References) -> io::Result<()> {
    let cmd = fs::read(dir.join("cmdline"))?;
    for key in ["cwd", "exe"] {
        match dir.join(key).read_link() {
            Ok(path) => {
                found.insert(path);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    for entry in fs::read_dir(dir.join("fd"))? {
        match entry?.path().read_link() {
            Ok(path) => {
                if path.is_absolute() {
                    found.insert(path);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    add_paths(found, cmd);
    add_paths(found, fs::read(dir.join("environ"))?);
    for line in fs::read(dir.join("maps"))?.split(|&c| c == b'\n') {
        if let Some(pos) = line.iter().position(|&c| c == b'/') {
            let name = line[pos..]
                .strip_suffix(b" (deleted)")
                .unwrap_or(&line[pos..]);
            found.insert(PathBuf::from(
                os_string(name.to_vec()).map_err(io::Error::other)?,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn local_references() -> Result<References, String> {
    let mut result = References::new();
    for entry in fs::read_dir("/proc").map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        if let Err(e) = process(&entry.path(), &mut result) {
            if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            if e.kind() == io::ErrorKind::PermissionDenied {
                return Err(
                    "IN USE: process inventory needs passwordless sudo (see README#sudo)".into(),
                );
            }
            return Err(format!("process-use inventory incomplete: {e}"));
        }
    }
    Ok(result
        .into_iter()
        .map(|p| p.canonicalize().unwrap_or(p))
        .collect())
}

#[cfg(target_os = "linux")]
pub fn process_scan() -> Result<(), String> {
    use std::io::Write;
    let mut output = io::stdout().lock();
    for path in local_references()?.iter().filter(|p| p.is_absolute()) {
        output
            .write_all(path.as_os_str().as_encoded_bytes())
            .and_then(|_| output.write_all(&[0]))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn references() -> Result<References, String> {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return local_references();
    }
    let helper = Path::new("/usr/local/libexec/coldcleaner-proc-scan-rs");
    let refused = "IN USE: process inventory needs passwordless sudo (see README#sudo)";
    for path in helper.ancestors() {
        let m = path.symlink_metadata().map_err(|_| refused)?;
        if linked(&m) || m.uid() != 0 || m.mode() & 0o022 != 0 || path == helper && !m.is_file() {
            return Err(refused.into());
        }
    }
    let out = Command::new("/usr/bin/sudo")
        .args(["-n", "--"])
        .arg(helper)
        .arg("_proc-scan-v1")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| refused)?;
    if !out.status.success() || !out.stdout.ends_with(&[0]) {
        return Err(refused.into());
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| {
            let p = PathBuf::from(os_string(b.to_vec())?);
            if !p.is_absolute() {
                return Err("process inventory incomplete".into());
            }
            Ok(p)
        })
        .collect()
}

fn capture(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    let err = String::from_utf8_lossy(&out.stderr);
    let missing = cmd == "crontab" && err.to_lowercase().contains("no crontab");
    let absent = cmd == "systemctl"
        && args == ["--user", "cat", "*"]
        && !err.is_empty()
        && (out.status.success() || out.status.code() == Some(1))
        && err.lines().all(|l| l.starts_with("No files found for "));
    if !missing && !absent && (!out.status.success() || !err.trim().is_empty()) {
        let label = match (cmd, args) {
            ("systemctl", ["--user", "cat", "*"]) => "user systemd inventory",
            ("systemctl", ["--user", "list-unit-files", ..]) => "installed user systemd inventory",
            _ => return Err(format!("{cmd} inventory failed: {}", err.trim())),
        };
        return Err(format!("{label} failed: {}", err.trim()));
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

pub fn owner_running(owner: &str) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    let text = {
        if unsafe { libc::geteuid() } != 0 {
            let mounts = fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
            if mounts.lines().any(|l| {
                l.split_whitespace().nth(4) == Some("/proc")
                    && l.split([',', ' '])
                        .filter_map(|s| s.strip_prefix("hidepid="))
                        .any(|v| !matches!(v, "0" | "off"))
            }) {
                return Err("/proc hides other users' processes".into());
            }
        }
        capture("ps", &["-A", "-ww", "-o", "pid=,args="])?
    };
    #[cfg(target_os = "macos")]
    let text = capture("sudo", &["-n", "--", "ps", "-A", "-ww", "-o", "pid=,args="])?;
    #[cfg(windows)]
    let text = capture(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop'; Get-CimInstance Win32_Process | Where-Object ProcessId -gt 4 | ForEach-Object { if (!$_.CommandLine) { throw 'Windows process command line unavailable' }; '{0} {1} {2}' -f $_.ProcessId,$_.Name,$_.CommandLine }",
        ],
    )?;
    let invalid = "empty process list or a process without a command line";
    if text.trim().is_empty() {
        return Err(invalid.into());
    }
    let owner = owner.to_lowercase();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut args = line.split_whitespace();
        let pid = args
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or(invalid)?;
        let mut args = args.peekable();
        if args.peek().is_none() {
            return Err(invalid.into());
        }
        if pid != std::process::id()
            && args.any(|s| {
                s.rsplit(['\\', '/'])
                    .next()
                    .unwrap()
                    .split('.')
                    .next()
                    .unwrap()
                    .to_lowercase()
                    == owner
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
pub fn references() -> Result<References, String> {
    let mut result = References::new();
    for line in capture("/usr/bin/sudo", &["-n", "--", "lsof", "-nP", "-Fn"])?.lines() {
        if let Some(path) = line.strip_prefix('n').filter(|s| s.starts_with('/')) {
            result.insert(PathBuf::from(path));
            result.insert(lsof_path(path)?);
        }
    }
    add_paths(
        &mut result,
        capture(
            "/usr/bin/sudo",
            &["-n", "--", "ps", "-axww", "-o", "command="],
        )?,
    );
    Ok(result)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn lsof_path(path: &str) -> Result<PathBuf, String> {
    let mut name = Vec::new();
    let mut bytes = path.as_bytes();
    while let Some(&byte) = bytes.first() {
        if bytes.starts_with(b"\\x")
            && bytes.len() >= 4
            && bytes[2..4].iter().all(u8::is_ascii_hexdigit)
        {
            name.push(u8::from_str_radix(std::str::from_utf8(&bytes[2..4]).unwrap(), 16).unwrap());
            bytes = &bytes[4..];
        } else {
            name.push(byte);
            bytes = &bytes[1..];
        }
    }
    os_string(name).map(PathBuf::from)
}

#[cfg(windows)]
pub fn references() -> Result<References, String> {
    let raw = capture(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); Get-CimInstance Win32_Process | Where-Object ProcessId -gt 4 | ForEach-Object { if (!$_.CommandLine) { throw 'Windows process command line unavailable' }; $_.ExecutablePath; $_.CommandLine }; Get-CimInstance Win32_SystemDriver -Filter \"State='Running'\" | ForEach-Object { if (!$_.PathName) { throw 'Windows driver path unavailable' }; [Environment]::ExpandEnvironmentVariables($_.PathName) }",
        ],
    )?;
    Ok(windows_paths(&raw))
}

#[cfg(windows)]
fn windows_paths(raw: &str) -> References {
    let mut result = References::new();
    for line in raw.lines() {
        let line = line.replace('/', "\\");
        for field in line.split(['"', '\'', ';']) {
            for s in std::iter::once(field.trim()).chain(field.split_whitespace()) {
                if let Some(pos) = s
                    .find(":\\")
                    .filter(|p| *p > 0 && s.as_bytes()[*p - 1].is_ascii_alphabetic())
                {
                    result.insert(windows_key(Path::new(&s[pos - 1..])));
                } else if s.starts_with("\\\\") {
                    result.insert(windows_key(Path::new(s)));
                }
            }
        }
    }
    result
}

#[cfg(target_os = "linux")]
const USER_UNITS: &[&str] = &[
    "--user",
    "list-unit-files",
    "--no-legend",
    "--no-pager",
    "--full",
];

#[cfg(target_os = "linux")]
fn user_unit_absent(name: &str) -> bool {
    if let Some((prefix, suffix)) = name.rsplit_once('.')
        && prefix.ends_with('@')
    {
        return !name.contains(['*', '?', '['])
            && capture(
                "systemctl",
                &[
                    "--user",
                    "list-units",
                    "--all",
                    "--no-legend",
                    "--no-pager",
                    "--full",
                    "--",
                    &format!("{prefix}*.{suffix}"),
                ],
            )
            .is_ok_and(|s| s.trim().is_empty());
    }
    capture(
        "systemctl",
        &[
            "--user",
            "show",
            "--property=LoadState",
            "--value",
            "--",
            name,
        ],
    )
    .is_ok_and(|s| s.trim() == "not-found")
}

#[cfg(target_os = "linux")]
fn vanished<'a>(batch: &[&str], diagnostics: &'a str) -> Option<BTreeSet<&'a str>> {
    let missing = diagnostics
        .lines()
        .map(|line| {
            let name = line
                .strip_prefix("No files found for ")?
                .strip_suffix('.')?;
            batch.contains(&name).then_some(name)
        })
        .collect::<Option<BTreeSet<_>>>()?;
    if missing.is_empty() {
        return None;
    }
    let list = capture("systemctl", USER_UNITS).ok()?;
    let installed = list
        .lines()
        .filter_map(|s| s.split_whitespace().next())
        .collect::<BTreeSet<_>>();
    missing
        .iter()
        .all(|name| !installed.contains(name) && user_unit_absent(name))
        .then_some(missing)
}

#[cfg(target_os = "linux")]
fn read_user_units(names: &[&str], text: &mut String) -> Result<(), String> {
    let mut batch = names.to_vec();
    while !batch.is_empty() {
        let out = Command::new("systemctl")
            .args(["--user", "cat", "--"])
            .args(&batch)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        text.push('\n');
        text.push_str(std::str::from_utf8(&out.stdout).map_err(|e| e.to_string())?);
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.success() && err.trim().is_empty() {
            break;
        }
        if out.status.code() == Some(1)
            && let Some(missing) = vanished(&batch, &err)
        {
            batch.retain(|name| !missing.contains(name));
            continue;
        }
        let detail = if err.trim().is_empty() {
            format!("exit {}", out.status.code().unwrap_or(-1))
        } else {
            err.trim().to_owned()
        };
        return Err(format!("installed user systemd unit read failed: {detail}"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn system_unit_absent(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        Command::new("systemctl")
            .args(["show", "--property=LoadState", "--value", "--"])
            .arg(name)
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"not-found")
    })
}

#[cfg(target_os = "linux")]
fn units(
    root: &Path,
    found: &mut String,
    seen: &mut References,
    errors: &mut Vec<String>,
) -> Result<(), String> {
    if !exists(root) {
        return Ok(());
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(&folder).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                pending.push(path);
                continue;
            }
            let target = match path.canonicalize() {
                Ok(p) => p,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let link = path.read_link().ok();
                    let target = link
                        .as_ref()
                        .map_or_else(|| path.clone(), |p| folder.join(p));
                    if link.is_none()
                        || root == Path::new("/etc/cron.d")
                        || !system_unit_absent(&path)
                        || !system_unit_absent(&target)
                    {
                        errors.push(format!(
                            "[Errno 2] No such file or directory: {}",
                            repr_string(target.as_os_str())
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(e.to_string()),
            };
            if target == Path::new("/dev/null") || target.is_dir() || !seen.insert(target.clone()) {
                continue;
            }
            found.push_str(&read_bounded(&target, 16 * 1024 * 1024)?);
            found.push('\n');
        }
    }
    Ok(())
}

pub fn scheduler() -> Result<References, String> {
    #[cfg(windows)]
    {
        let text = capture(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); (Get-ScheduledTask).Actions | ForEach-Object {$_.Execute; $_.Arguments; $_.WorkingDirectory} | ForEach-Object { [Environment]::ExpandEnvironmentVariables([string]$_) }",
            ],
        )?;
        return Ok(windows_paths(&text));
    }
    #[cfg(unix)]
    {
        let mut text = String::new();
        let mut errors = Vec::new();
        #[cfg(target_os = "linux")]
        {
            match capture("systemctl", &["--user", "cat", "*"]) {
                Ok(units) => text.push_str(&units),
                Err(e) => errors.push(e),
            }
            let units_list = capture("systemctl", USER_UNITS).unwrap_or_else(|e| {
                errors.push(e);
                String::new()
            });
            let names = units_list
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .collect::<Vec<_>>();
            for chunk in names.chunks(128) {
                if let Err(e) = read_user_units(chunk, &mut text) {
                    errors.push(e);
                }
                text.push('\n');
            }
            let mut seen = References::new();
            for path in [
                "/etc/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
                "/etc/cron.d",
            ] {
                units(Path::new(path), &mut text, &mut seen, &mut errors)?;
            }
            if exists(Path::new("/etc/crontab")) {
                text.push_str(&read_bounded(Path::new("/etc/crontab"), 16 * 1024 * 1024)?);
            }
        }
        #[cfg(target_os = "macos")]
        for path in [
            "~/Library/LaunchAgents/*.plist",
            "/Library/LaunchAgents/*.plist",
            "/Library/LaunchDaemons/*.plist",
        ] {
            for file in crate::rules::expand_glob(path)? {
                text.push_str(&capture(
                    "plutil",
                    &[
                        "-convert",
                        "xml1",
                        "-o",
                        "-",
                        "--",
                        file.to_str().ok_or("invalid plist path")?,
                    ],
                )?);
            }
        }
        match capture("crontab", &["-l"]) {
            Ok(cron) => {
                text.push('\n');
                text.push_str(&cron);
            }
            Err(e) => errors.push(e),
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        let home = path_text(&home());
        for key in ["$HOME", "\u{24}{HOME}", "%h"] {
            text = text.replace(key, &home);
        }
        text = text
            .replace("~/", &format!("{home}/"))
            .replace("\\ ", " ")
            .replace("\\/", "/");
        let mut found = References::new();
        add_paths(&mut found, text);
        let mut result = References::new();
        for path in found {
            let mut prefix = PathBuf::new();
            for part in path.components() {
                if part
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .any(|b| b"*?[".contains(b))
                {
                    break;
                }
                prefix.push(part);
            }
            result.insert(prefix.canonicalize().unwrap_or(prefix));
        }
        Ok(result)
    }
}

pub fn reference(paths: &References, path: &Path) -> Option<String> {
    #[cfg(windows)]
    let path = windows_key(path);
    #[cfg(windows)]
    let path = path.as_path();
    if paths.contains(path) {
        return Some(format!("running process uses {}", path_text(path)));
    }
    paths
        .range(path.to_owned()..)
        .next()
        .filter(|p| p.starts_with(path))
        .map(|p| format!("running process uses {}", path_text(p)))
}

pub fn scheduled(paths: &References, path: &Path, broad: &[PathBuf]) -> Option<String> {
    #[cfg(windows)]
    let (path, broad) = (
        windows_key(path),
        broad.iter().map(|p| windows_key(p)).collect::<Vec<_>>(),
    );
    #[cfg(windows)]
    let path = path.as_path();
    let wide = |p: &Path| {
        broad.iter().any(|base| base == p)
            || p == home()
            || matches!(
                p.to_str(),
                Some(
                    "/" | "/usr"
                        | "/etc"
                        | "/var"
                        | "/opt"
                        | "/bin"
                        | "/sbin"
                        | "/tmp"
                        | "/Users"
                        | "/home"
                        | "/System"
                        | "/Library"
                )
            )
            || p.parent() == Some(Path::new("/"))
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("lib"))
    };
    let reasons = path
        .ancestors()
        .filter(|p| paths.contains(*p) && (*p == path || !wide(p)))
        .chain(
            paths
                .range(path.to_owned()..)
                .map(PathBuf::as_path)
                .take_while(|p| p.starts_with(path))
                .filter(|p| *p != path && !wide(p)),
        )
        .take(3)
        .map(path_text)
        .collect::<Vec<_>>();
    (!reasons.is_empty()).then(|| format!("scheduler references {}", reasons.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn process_arguments_and_environment_keep_raw_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("cleaner-proc-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::create_dir(dir.join("fd")).unwrap();
        fs::write(dir.join("cmdline"), b"tool\0--data=/job-\xff data\0").unwrap();
        fs::write(dir.join("environ"), b"DIR=/work-\xfe tree\0").unwrap();
        fs::write(dir.join("maps"), b"").unwrap();
        let mut refs = References::new();
        let result = process(&dir, &mut refs);
        fs::remove_dir_all(dir).unwrap();
        result.unwrap();
        for name in [b"/job-\xff data".as_slice(), b"/work-\xfe tree"] {
            let path = Path::new(std::ffi::OsStr::from_bytes(name));
            assert!(reference(&refs, path).is_some());
            assert!(reference(&refs, Path::new(path.to_string_lossy().as_ref())).is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn hold_literal_brackets_and_escaped_lsof_names() {
        let mut refs = References::new();
        add_paths(&mut refs, "--out=/work/queue[0]\0CACHE=/work/idle}");
        assert!(reference(&refs, Path::new("/work/queue[0]")).is_some());
        assert!(reference(&refs, Path::new("/work/idle}")).is_some());
        assert_eq!(
            lsof_path(r"/work/a\x09b\x5dc").unwrap(),
            Path::new("/work/a\tb]c")
        );
    }
    #[test]
    fn holds_only_matching_process_subtrees() {
        let refs = References::from([PathBuf::from("/work/sub/active")]);
        assert!(reference(&refs, Path::new("/work/s")).is_none());
        assert!(reference(&refs, Path::new("/work/sub")).is_some());
    }
    #[test]
    fn scheduler_broad_root_is_exact() {
        let refs = References::from([PathBuf::from("/tmp"), PathBuf::from("/work/queue")]);
        assert!(scheduled(&refs, Path::new("/tmp/out"), &[]).is_none());
        assert!(scheduled(&refs, Path::new("/work/queue/out"), &[]).is_some());
    }
}
