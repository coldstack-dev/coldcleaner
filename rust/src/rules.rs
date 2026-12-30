use crate::platform::*;
use glob::{MatchOptions, Pattern};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const TOP: &str = "abandoned_idle_days actions_log_mb agent_presets agent_worktree_hosts alert_pct already_compressed_extensions approval archive_before_delete archive_idle_days attention_note backup_copy_check collect_hosts hosts live local_archive_mount manual_notes max_gib_per_run max_items_per_run memory_store nas_root notes_vault quarantine_days reclaim_hosts report_dir report_only wait_period_days worktree_idle_days";
const HOST: &str = "archive archive_before_delete distro exclude kind live managed_bytes_target max_gib_per_run max_items_per_run protected report_dir roots shared_roots ssh";
const ENTRY: &str = "path days backup exclude category approval preservation age_days children";
const OUTPUT_KEYS: [&str; 4] = ["nas_root", "report_dir", "attention_note", "memory_store"];
const TIERS: &[&str] = &[
    "worktree",
    "clone",
    "archive",
    "rebuild",
    "dehydrate",
    "cold-archive",
];
const PRESET: &str = r#"alert_pct = 80
worktree_idle_days = 7
archive_idle_days = 7
report_dir = "~/.local/state/coldcleaner/agent-reports"
nas_root = "~/.local/share/coldcleaner/archive"
already_compressed_extensions = []
live = []
approval = ["dehydrate"]
agent_worktree_hosts = ["local"]
agent_presets = true
[hosts."local"]
kind = "posix"
"#;

pub struct Config {
    pub data: Value,
    pub sha: String,
    pub preview: bool,
}

pub fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

pub fn has(v: &Value, name: &str) -> bool {
    strings(v).any(|s| s == name)
}

pub fn patterns(host: &Value) -> impl Iterator<Item = (&str, &Value)> {
    host["archive"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| item["path"].as_str())
                .map(|s| (s, item))
        })
}

pub fn valid_host(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn matches(pattern: &str, s: &str) -> bool {
    Pattern::new(pattern).map_or_else(|_| pattern == s, |p| p.matches(s))
}

pub fn expand_glob(pattern: &str) -> Result<Vec<PathBuf>, String> {
    let path = expand(pattern);
    let mut paths = vec![PathBuf::new()];
    for part in path.components() {
        let name = part.as_os_str();
        if !name.as_encoded_bytes().iter().any(|b| b"*?[".contains(b)) {
            for path in &mut paths {
                path.push(name);
            }
            continue;
        }
        let glob = name.to_string_lossy();
        let pattern =
            Pattern::new(&glob).unwrap_or_else(|_| Pattern::new(&Pattern::escape(&glob)).unwrap());
        let mut next = Vec::new();
        for parent in &paths {
            if !exists(parent) || !parent.is_dir() {
                continue;
            }
            unlinked(parent)?;
            for entry in std::fs::read_dir(parent).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                if pattern.matches_with(
                    &glob_text(&entry.file_name()),
                    MatchOptions {
                        require_literal_leading_dot: true,
                        ..MatchOptions::new()
                    },
                ) {
                    next.push(entry.path());
                }
            }
        }
        paths = next;
    }
    paths.retain(|p| exists(p));
    paths.sort();
    Ok(paths)
}

fn repr(v: &Value) -> String {
    match v {
        Value::String(s) => repr_string(s.as_ref()),
        Value::Bool(b) => {
            if *b {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Null => "None".into(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => {
            let entries = map
                .iter()
                .map(|(key, value)| format!("{}: {}", repr_string(key.as_ref()), repr(value)));
            format!("{{{}}}", entries.collect::<Vec<_>>().join(", "))
        }
        _ => v.to_string(),
    }
}

fn list<'a>(obj: &'a Value, key: &str, label: &str) -> Result<&'a [Value], String> {
    match obj.get(key) {
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("{label} must be an array, got {}", repr(v))),
        None => Ok(&[]),
    }
}

fn unknown(v: &Value, allowed: &str, kind: &str, prefix: &str) -> Result<(), String> {
    if let Some(k) = v.as_object().and_then(|obj| {
        obj.keys()
            .find(|s| !allowed.split_whitespace().any(|key| *s == key))
    }) {
        return Err(format!(
            "unknown {kind} option: {prefix}{k}; known options: {}",
            allowed.replace(' ', ", ")
        ));
    }
    Ok(())
}

fn positive(obj: &Value, key: &str, prefix: &str) -> Result<(), String> {
    if let Some(v) = obj.get(key)
        && v.as_u64().unwrap_or(0) == 0
    {
        return Err(format!(
            "{prefix}{key} must be a positive integer, got {}",
            repr(v)
        ));
    }
    Ok(())
}

fn root_or_home(s: &str) -> bool {
    let path = s.replace('\\', "/");
    let mut components = parts(&path);
    let Some(first) = components.next() else {
        return true;
    };
    Path::new(&path) == home()
        || (!path.starts_with('/')
            && components.next().is_none()
            && (first == "~"
                || first.eq_ignore_ascii_case("%USERPROFILE%")
                || first.len() == 2
                    && first.ends_with(':')
                    && first.as_bytes()[0].is_ascii_alphabetic()))
}

fn control(s: &str) -> bool {
    s.bytes().any(|b| b < 32 || b == 127)
}

fn valid_path(s: &str) -> bool {
    !root_or_home(s)
        && !control(s)
        && s == s.trim()
        && !s.split(['/', '\\']).any(|c| c == "..")
        && (s.starts_with('/')
            || s.starts_with("~/")
            || s.starts_with('%')
            || s.as_bytes().get(1..3) == Some(b":\\"))
}

fn output_path(key: &str, v: &Value) -> Result<String, String> {
    let path = expand_user(v.as_str().unwrap_or(""));
    let raw = repr(v);
    let s = path_text(&path);
    if !v.is_string() || !path.is_absolute() {
        return Err(format!("{key} must be absolute, got {raw}"));
    }
    if s.contains(['*', '?', '[']) {
        return Err(format!("{key} must not contain glob characters, got {raw}"));
    }
    if control(&s) {
        return Err(format!(
            "{key} must not contain control characters, got {raw}"
        ));
    }
    if s.trim() != s {
        return Err(format!(
            "{key} must not start or end with whitespace, got {raw}"
        ));
    }
    if s.split(['/', '\\']).any(|p| p == "..") {
        return Err(format!("{key} must not contain '..' segments, got {raw}"));
    }
    if root_or_home(&s) || (cfg!(windows) && path.parent().is_none()) {
        return Err(format!(
            "{key} must not be a filesystem root or the home folder, got {raw}"
        ));
    }
    Ok(s)
}

fn aliases(s: &str) -> Vec<String> {
    let key = s.replace('\\', "/").to_lowercase();
    let mut a = Vec::new();
    if let Some(tail) = key.strip_prefix("~/") {
        for root in ["/home", "/users"] {
            a.push(format!("{root}/*/{tail}"));
        }
    }
    if let Some(tail) = key.strip_prefix("%userprofile%/") {
        a.push(["c:/users", "*", tail].join("/"));
    }
    a.push(key);
    a
}

fn parts(s: &str) -> impl Iterator<Item = &str> {
    s.split('/').filter(|p| !p.is_empty() && *p != ".")
}

fn overlaps_pattern(a: &str, b: &str) -> bool {
    let b = aliases(b);
    aliases(a).iter().any(|s| {
        b.iter().any(|t| {
            s.starts_with('/') == t.starts_with('/')
                && parts(s)
                    .zip(parts(t))
                    .all(|(x, y)| matches(x, y) || matches(y, x))
        })
    })
}

pub fn builtins(windows: bool) -> Vec<String> {
    let mut items = if windows {
        vec![
            "C:\\Program Files*",
            "%PROGRAMFILES%",
            "%PROGRAMFILES(X86)%",
            "%PROGRAMW6432%",
            "%ONEDRIVE%",
            "%ONEDRIVECONSUMER%",
            "%ONEDRIVECOMMERCIAL%",
        ]
    } else {
        vec!["/etc", "/usr", "/System"]
    }
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    for name in [
        "Documents",
        "Desktop",
        "Pictures",
        "Library",
        "iCloud Drive",
        "iCloudDrive",
        "Google Drive",
        "OneDrive*",
    ] {
        items.push(if windows {
            format!("%USERPROFILE%\\{name}")
        } else {
            format!("~/{name}")
        });
    }
    items
}

fn protected(path: &str, windows: bool, extra: &[String]) -> Option<String> {
    let mut locations = builtins(windows);
    let lower = path.replace('\\', "/").to_lowercase();
    if windows
        && ![
            "%temp%",
            "%tmp%",
            "%localappdata%/temp",
            "%userprofile%/appdata/local/temp",
            "c:/windows/temp",
            "%systemroot%/temp",
            "%windir%/temp",
        ]
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}/")))
    {
        locations.extend(["C:\\Windows", "%SYSTEMROOT%", "%WINDIR%"].map(String::from));
    }
    locations.extend_from_slice(extra);
    locations
        .into_iter()
        .find(|loc| overlaps_pattern(path, loc))
}

fn check_entry(row: &Value, at: &str, kind: &str) -> Result<(), String> {
    unknown(row, ENTRY, "archive", &format!("{at}."))?;
    if row.get("path").is_none() {
        return Err(format!("{at}.path is missing"));
    }
    if let Some(d) = row.get("days")
        && !d.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
    {
        return Err(format!(
            "{at}.days must be a non-negative finite number, got {}",
            repr(d)
        ));
    }
    if let Some(age) = row.get("age_days") {
        if !matches!(age.as_u64(), Some(30 | 60 | 90)) {
            return Err(format!("{at}.age_days must be 30, 60 or 90"));
        }
        if row.get("days").is_some() {
            return Err(format!("{at}: use age_days or days, not both"));
        }
        if kind != "posix" {
            return Err(format!("{at}.age_days needs a posix host"));
        }
    }
    for (key, opts) in [
        ("backup", "nas, none-if-regenerable"),
        ("category", "scratch, test-output, artifact"),
    ] {
        if let Some(s) = row.get(key)
            && !opts.split(", ").any(|v| s == v)
        {
            return Err(format!("{at}.{key} must be one of {opts}, got {}", repr(s)));
        }
    }
    if row["backup"] == "none-if-regenerable" {
        let names = "node_modules, .venv, venv, target, dist, build, __pycache__, .cache, .next";
        if !names.split(", ").any(|v| {
            Some(v)
                == row["path"]
                    .as_str()
                    .and_then(|s| s.rsplit(['/', '\\']).next())
        }) {
            return Err(format!(
                "{at}.backup none-if-regenerable needs a path ending in one of {names}, got {}",
                repr(&row["path"])
            ));
        }
    }
    if let Some(v) = row.get("preservation")
        && (row["category"] != "artifact" || !matches!(v.as_str(), Some("sha256" | "summary")))
    {
        return Err(format!(
            "{at}.preservation must be one of sha256, summary on an artifact entry, got {}",
            repr(v)
        ));
    }
    for key in ["approval", "children"] {
        if let Some(v) = row.get(key)
            && !v.is_boolean()
        {
            return Err(format!("{at}.{key} must be true or false, got {}", repr(v)));
        }
    }
    for (i, path) in list(row, "exclude", &format!("{at}.exclude"))?
        .iter()
        .enumerate()
    {
        if !path.as_str().is_some_and(valid_path) {
            return Err(format!(
                "{at}.exclude[{i}]: not an explicit absolute or home path: {}",
                repr(path)
            ));
        }
    }
    Ok(())
}

fn check_host(
    data: &Value,
    outputs: &Value,
    name: &str,
    host: &Value,
    local: Option<&str>,
) -> Result<(), String> {
    let kind = host["kind"].as_str().unwrap_or("");
    let windows = kind == "powershell";
    unknown(host, HOST, "host", &format!("{name}."))?;
    if !valid_host(name) {
        return Err(format!(
            "invalid host name '{name}': use letters, digits, dot, dash or underscore, starting with a letter or digit"
        ));
    }
    if host.get("kind").is_none() {
        return Err(format!(
            "{name}.kind is missing: rules files from before configured hosts must add kind = \"posix\", \"powershell\" or \"wsl\" to every host table, and ssh = \"<destination>\" to every remote host; a table without ssh runs on this machine"
        ));
    }
    if !matches!(kind, "posix" | "powershell" | "wsl") {
        return Err(format!(
            "{name}.kind must be posix, powershell or wsl, got {}",
            repr(&host["kind"])
        ));
    }
    if host.get("ssh").is_none() {
        if kind == "wsl" || windows && !cfg!(windows) {
            return Err(format!(
                "{name}.ssh is required for {kind} hosts: the controller runs on Linux or macOS"
            ));
        }
        if cfg!(windows) && kind == "posix" {
            return Err(format!(
                "{name}.ssh is required for posix hosts on a Windows controller"
            ));
        }
    }
    for key in ["ssh", "distro"] {
        if let Some(v) = host.get(key)
            && v.as_str().is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!(
                "{name}.{key} must be a nonempty string, got {}",
                repr(v)
            ));
        }
    }
    for key in [
        "max_items_per_run",
        "max_gib_per_run",
        "managed_bytes_target",
    ] {
        positive(host, key, &format!("{name}."))?;
    }
    let mut extra: Vec<_> = strings(&host["protected"]).map(str::to_owned).collect();
    let mut targets = Vec::new();
    for key in [
        "roots",
        "archive",
        "shared_roots",
        "protected",
        "exclude",
        "report_only",
    ] {
        let obj = if key == "report_only" {
            &data["report_only"]
        } else {
            host
        };
        let field = if key == "report_only" { name } else { key };
        if key == "report_only" && obj.get(name).is_some() && kind != "posix" {
            return Err(format!("report_only.{name} requires a POSIX host"));
        }
        let mut seen = HashSet::new();
        for (idx, row) in list(obj, field, &format!("{name}.{key}"))?
            .iter()
            .enumerate()
        {
            let at = format!("{name}.{key}[{idx}]");
            let value = if key == "archive" && row.is_object() {
                check_entry(row, &at, kind)?;
                &row["path"]
            } else {
                row
            };
            let Some(path) = value.as_str().filter(|s| valid_path(s)) else {
                return Err(format!(
                    "{at}: not an explicit absolute or home path: {}",
                    repr(value)
                ));
            };
            if matches!(key, "shared_roots" | "protected") && path.contains(['*', '?', '[']) {
                return Err(format!("{at}: {key} must not contain globs"));
            }
            if key == "report_only" {
                let prefix = path.strip_suffix('*').unwrap_or(path);
                if !(path.starts_with('/') || path.starts_with("~/"))
                    || prefix.ends_with('/')
                    || prefix.contains(['*', '?', '[', '$', '\\'])
                    || protected(path, windows, &extra).is_some()
                {
                    return Err(format!(
                        "{at}: expected a disjoint, unprotected POSIX path with at most one trailing wildcard: {}",
                        repr(value)
                    ));
                }
                extra.push(path.to_owned());
            }
            let norm = if path.starts_with('%') || path.as_bytes().get(1..3) == Some(b":\\") {
                path.replace('\\', "/").to_lowercase()
            } else {
                path.to_owned()
            };
            if !seen.insert((
                norm.starts_with('/'),
                parts(&norm).collect::<Vec<_>>().join("/"),
            )) {
                return Err(format!("{at}: repeated path: {}", repr(value)));
            }
            if matches!(key, "roots" | "archive") {
                targets.push((at, path, value));
            }
        }
    }
    for (at, path, value) in targets {
        if let Some(location) = protected(path, windows, &extra) {
            return Err(format!(
                "{at}: overlaps protected location {}, got {}",
                repr(&json!(location)),
                repr(value)
            ));
        }
        if host.get("ssh").is_some() && local != Some(name) {
            continue;
        }
        for key in OUTPUT_KEYS {
            let Some(output) = outputs[key].as_str() else {
                continue;
            };
            let mut pattern = path_text(&expand_user(path));
            let mut output = output.to_owned();
            if windows {
                pattern = pattern.replace('\\', "/").to_lowercase();
                output = output.replace('\\', "/").to_lowercase();
            }
            let a: Vec<_> = parts(&pattern).collect();
            let b: Vec<_> = parts(&output).collect();
            if (a.len() <= b.len() || key == "memory_store")
                && a.iter()
                    .zip(&b)
                    .all(|(p, s)| matches(p, s) && (!s.starts_with('.') || p.starts_with('.')))
            {
                return Err(format!(
                    "{at}: would clean up {key} {}, got {}",
                    repr(&data[key]),
                    repr(value)
                ));
            }
        }
    }
    Ok(())
}

impl Config {
    pub fn override_reports(&mut self, path: &Path) -> Result<(), String> {
        let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
        self.data["report_dir"] = json!(output_path("report_dir", &json!(path_text(&absolute)))?);
        for (name, host) in self.data["hosts"].as_object().unwrap() {
            if host["ssh"].is_null() {
                check_host(&self.data, &self.data, name, host, None)?;
            }
        }
        Ok(())
    }

    pub fn preset() -> Result<Self, String> {
        let mut cfg = Self::parse(PRESET, None)?;
        cfg.preview = true;
        Ok(cfg)
    }

    pub fn load(path: &Path, local: Option<&str>) -> Result<Self, (u8, String)> {
        let msg = |s: &str| {
            format!(
                "coldcleaner: {}: {}",
                path_text(path),
                s.lines().collect::<Vec<_>>().join(" ")
            )
        };
        let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let raw = read_bounded(&resolved, 1_048_576).map_err(|s| {
            if s.starts_with("file is larger") {
                (1, msg(&s))
            } else if matches!(path.try_exists(), Ok(false)) {
                (
                    2,
                    msg(&format!(
                        "[Errno 2] No such file or directory: '{}'",
                        path_text(path)
                    )),
                )
            } else if s == "not a regular file" {
                (
                    2,
                    msg(&format!(
                        "[Errno 22] Not a regular file: '{}'",
                        path_text(path)
                    )),
                )
            } else {
                (2, msg(&s))
            }
        })?;
        Self::parse(&raw, local)
            .map_err(|s| (if s.starts_with("--local") { 2 } else { 1 }, msg(&s)))
    }

    pub fn parse(raw: &str, local: Option<&str>) -> Result<Self, String> {
        let mut data: Value = toml::from_str(raw).map_err(|e| {
            if e.message().starts_with("unclosed array") && raw.trim_end().ends_with('[') {
                "Invalid value (at end of document)".into()
            } else {
                e.to_string()
            }
        })?;
        let mut obsolete = Vec::new();
        if data.get("cache_idle_days").is_some() {
            return Err("cache_idle_days: removed; caches are out of scope".into());
        }
        for key in [
            "hard_pct",
            "project_idle_days",
            "compact_idle_days",
            "compact_weekday",
            "nas_cap_gb",
            "regenerable_paths",
        ] {
            if data.get(key).is_some() {
                obsolete.push(key.to_owned());
            }
        }
        for (i, tier) in strings(&data["live"]).enumerate() {
            if tier == "cache" {
                return Err(format!("live[{i}]: removed; caches are out of scope"));
            }
            if matches!(tier, "github" | "project" | "compact") {
                obsolete.push(format!("live[{i}]"));
            }
        }
        for (name, h) in data["hosts"].as_object().into_iter().flatten() {
            for key in ["cache", "cache_tools"] {
                if h.get(key).is_some() {
                    return Err(format!("{name}.{key}: removed; caches are out of scope"));
                }
            }
            if h.get("compact").is_some() {
                obsolete.push(format!("{name}.compact"));
            }
        }
        if !obsolete.is_empty() {
            return Err(format!(
                "removed with the legacy run tiers; delete {}",
                obsolete.join(", ")
            ));
        }
        unknown(&data, TOP, "rules", "")?;
        for key in [
            "alert_pct",
            "worktree_idle_days",
            "archive_idle_days",
            "live",
            "nas_root",
            "report_dir",
            "already_compressed_extensions",
            "hosts",
        ] {
            if data.get(key).is_none()
                && !(key == "nas_root"
                    && data["archive_before_delete"] == "off"
                    && data["local_archive_mount"]
                        .as_str()
                        .unwrap_or("")
                        .is_empty())
            {
                return Err(format!("missing required key {key}"));
            }
        }
        let hosts = data["hosts"]
            .as_object()
            .ok_or_else(|| format!("hosts must be a table, got {}", repr(&data["hosts"])))?;
        if let Some(inventory) = data.get("report_only") {
            for name in inventory
                .as_object()
                .ok_or("report_only must be a table of hosts and directory patterns")?
                .keys()
            {
                if !hosts.contains_key(name) {
                    return Err(format!("unknown report_only host: {name}"));
                }
            }
        }
        let mut override_local = false;
        for (name, host) in hosts {
            if !host.is_object() {
                return Err(format!("{name} must be a table, got {}", repr(host)));
            }
            if ["report_dir", "live", "archive_before_delete"]
                .iter()
                .any(|k| host.get(k).is_some())
            {
                let live: Vec<_> = strings(&host["live"]).collect();
                if host["kind"] != "posix"
                    || host["archive_before_delete"] != "off"
                    || host.get("report_dir").is_none()
                    || live.is_empty()
                    || live.len() != host["live"].as_array().map_or(0, Vec::len)
                    || live.iter().any(|s| !matches!(*s, "worktree" | "clone"))
                    || live.iter().collect::<HashSet<_>>().len() != live.len()
                {
                    return Err(format!(
                        "{name}: local policy needs a POSIX host, report_dir, archive_before_delete = \"off\" and live tiers limited to worktree and clone"
                    ));
                }
                output_path(&format!("{name}.report_dir"), &host["report_dir"])?;
                if Some(name.as_str()) == local {
                    override_local = true;
                }
            }
        }
        if !matches!(data["alert_pct"].as_u64(), Some(1..=100)) {
            return Err(format!(
                "alert_pct must be an integer from 1 through 100, got {}",
                repr(&data["alert_pct"])
            ));
        }
        for (key, value) in [
            ("abandoned_idle_days", json!(30)),
            ("quarantine_days", json!(7)),
            ("approval", json!([])),
        ] {
            if data.get(key).is_none() {
                data[key] = value;
            }
        }
        for key in [
            "worktree_idle_days",
            "archive_idle_days",
            "abandoned_idle_days",
            "wait_period_days",
        ] {
            if let Some(v) = data.get(key)
                && !v.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0)
            {
                let suffix = if key == "wait_period_days" {
                    String::new()
                } else if v.is_null() {
                    // JSON loses the sign and kind of non-finite TOML floats.
                    let source: toml::Table = toml::from_str(raw).map_err(|e| e.to_string())?;
                    let n = source
                        .get(key)
                        .and_then(toml::Value::as_float)
                        .ok_or("invalid number")?;
                    format!(", got {}", n.to_string().to_lowercase())
                } else {
                    format!(", got {}", repr(v))
                };
                return Err(format!(
                    "{key} must be a non-negative finite number{suffix}"
                ));
            }
        }
        for key in ["archive_before_delete", "backup_copy_check", "notes_vault"] {
            if data.get(key).is_some_and(|v| v != "on" && v != "off") {
                return Err(format!("{key} must be on or off"));
            }
        }
        for key in [
            "quarantine_days",
            "actions_log_mb",
            "max_items_per_run",
            "max_gib_per_run",
        ] {
            positive(&data, key, "")?;
        }
        let known = if strings(&data["agent_worktree_hosts"]).next().is_some() {
            TIERS
        } else {
            &TIERS[..4]
        };
        for key in ["live", "approval"] {
            let values = list(&data, key, key)?;
            for (i, tier) in values.iter().enumerate() {
                if !known.iter().any(|s| tier == *s) {
                    return Err(format!(
                        "{key}[{i}]: unknown tier: {}; known tiers: {}",
                        repr(tier),
                        known.join(", ")
                    ));
                }
                if values[..i].contains(tier) {
                    return Err(format!("{key}[{i}]: repeated tier: {}", repr(tier)));
                }
            }
        }
        if (has(&data["live"], "dehydrate") || has(&data["live"], "cold-archive"))
            && (data["archive_before_delete"] == "off" || data["backup_copy_check"] == "off")
        {
            return Err(
                "dehydrate and cold-archive require archive_before_delete and backup_copy_check"
                    .into(),
            );
        }
        if has(&data["live"], "rebuild")
            && (has(&data["live"], "dehydrate") || has(&data["approval"], "dehydrate"))
        {
            return Err(
                "choose dehydrate or rebuild so a cache has just one removal policy".into(),
            );
        }
        let mut policy = raw.as_bytes().to_vec();
        if let Some(name) = local.filter(|_| override_local) {
            for key in ["report_dir", "archive_before_delete", "live"] {
                data[key] = data["hosts"][name][key].clone();
            }
            for key in [
                "nas_root",
                "local_archive_mount",
                "attention_note",
                "memory_store",
            ] {
                data.as_object_mut().unwrap().remove(key);
            }
            policy.push(0);
            policy.extend(name.as_bytes());
        }
        let mut outputs = json!({});
        for key in OUTPUT_KEYS {
            if let Some(v) = data.get(key) {
                outputs[key] = json!(output_path(key, v)?);
            }
        }
        if let Some(mount) = data.get("local_archive_mount").filter(|v| *v != "") {
            if cfg!(windows) {
                return Err("local_archive_mount needs a POSIX controller".into());
            }
            let m = mount.as_str().unwrap_or("");
            if !m.starts_with('/') || output_path("local_archive_mount", mount).is_err() {
                return Err(format!(
                    "local_archive_mount must be an absolute mount point, not a root, home or glob path, got {}",
                    repr(mount)
                ));
            }
            if !Path::new(outputs["nas_root"].as_str().unwrap_or("")).starts_with(m) {
                return Err(format!(
                    "nas_root must be inside local_archive_mount, got {} outside {}",
                    repr(&data["nas_root"]),
                    repr(mount)
                ));
            }
        }
        let notes = list(&data, "manual_notes", "manual_notes")?;
        for (idx, note) in notes.iter().enumerate() {
            if !note
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && !control(s))
            {
                return Err(format!(
                    "manual_notes[{idx}]: not a nonempty single-line string: {}",
                    repr(note)
                ));
            }
            if notes[..idx].contains(note) {
                return Err(format!(
                    "manual_notes[{idx}]: repeated note: {}",
                    repr(note)
                ));
            }
        }
        let mut extensions = HashSet::new();
        for (idx, v) in list(
            &data,
            "already_compressed_extensions",
            "already_compressed_extensions",
        )?
        .iter()
        .enumerate()
        {
            let s = v.as_str().unwrap_or("");
            if !s.starts_with('.')
                || s.len() < 2
                || s.contains(['/', '\\', '*', '?', '['])
                || s.contains(char::is_whitespace)
            {
                return Err(format!(
                    "already_compressed_extensions[{idx}]: not a file extension like '.zip': {}",
                    repr(v)
                ));
            }
            if !extensions.insert(s.to_lowercase()) {
                return Err(format!(
                    "already_compressed_extensions[{idx}]: repeated extension: {}",
                    repr(v)
                ));
            }
        }
        let hosts = data["hosts"].as_object().unwrap();
        for (name, host) in hosts {
            check_host(&data, &outputs, name, host, local)?;
        }
        let known = hosts.keys().cloned().collect::<Vec<_>>().join(", ");
        if let Some(name) = local {
            let kind = if cfg!(windows) { "powershell" } else { "posix" };
            if data["hosts"][name]["kind"] != kind {
                return Err(format!(
                    "--local needs a configured {kind} host, got '{name}'; known hosts: {known}"
                ));
            }
        }
        if cfg!(windows) {
            let names = hosts
                .iter()
                .filter(|(name, h)| h["ssh"].is_null() || local == Some(name.as_str()))
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            if names.len() > 1 {
                return Err(format!(
                    "a Windows controller can run only one local PowerShell host, got {}",
                    names.join(", ")
                ));
            }
        }
        if data.get("agent_presets").is_some_and(|v| {
            !v.is_boolean() || v == true && strings(&data["agent_worktree_hosts"]).next().is_none()
        }) {
            return Err(
                "agent_presets must be a boolean and requires agent_worktree_hosts when enabled"
                    .into(),
            );
        }
        for key in ["reclaim_hosts", "agent_worktree_hosts", "collect_hosts"] {
            if key != "reclaim_hosts" && data.get(key).is_some_and(|v| !v.is_array()) {
                return Err(format!("{key} must be an array of host names"));
            }
            let values = list(&data, key, key)?;
            for (i, name) in values.iter().enumerate() {
                let host = &data["hosts"][name.as_str().unwrap_or("")];
                if key == "reclaim_hosts" {
                    if host.is_null() {
                        return Err(format!(
                            "{key}[{i}]: unknown host: {}; known hosts: {known}",
                            repr(name)
                        ));
                    }
                    continue;
                }
                if key == "agent_worktree_hosts" && host["kind"] != "posix" {
                    return Err(format!(
                        "{key}[{i}]: expected a configured POSIX host, got {}",
                        repr(name)
                    ));
                }
                if key == "collect_hosts"
                    && (host["kind"] != "posix"
                        || !host["ssh"].is_string()
                        || !host["report_dir"].is_string())
                {
                    return Err(format!(
                        "{key}[{i}]: expected a remote POSIX host with a local report_dir, got {}",
                        repr(name)
                    ));
                }
                if values[..i].contains(name) {
                    return Err(format!("{key}[{i}]: repeated host {}", repr(name)));
                }
            }
        }
        if let Some(name) = local {
            data["hosts"][name].as_object_mut().unwrap().remove("ssh");
        }
        for key in OUTPUT_KEYS {
            if let Some(value) = outputs.get_mut(key) {
                data[key] = value.take();
            }
        }
        Ok(Self {
            data,
            sha: sha256(policy),
            preview: false,
        })
    }

    pub fn select(&self, name: Option<&str>, status: bool) -> Result<Vec<String>, String> {
        let hosts = self.data["hosts"].as_object().unwrap();
        if let Some(n) = name {
            if !hosts.contains_key(n) {
                return Err(format!(
                    "coldcleaner: unknown --host host: {n}; known hosts: {}",
                    hosts.keys().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            return Ok(vec![n.to_owned()]);
        }
        if status {
            return Ok(hosts.keys().cloned().collect());
        }
        let all = if self.data["reclaim_hosts"].is_array() {
            strings(&self.data["reclaim_hosts"])
                .map(str::to_owned)
                .collect::<Vec<_>>()
        } else {
            hosts
                .iter()
                .filter(|(_, h)| h["kind"] != "wsl")
                .map(|(k, _)| k.clone())
                .collect()
        };
        Ok(all
            .into_iter()
            .filter(|n| !has(&self.data["collect_hosts"], n))
            .collect())
    }

    pub fn agent(&self, name: &str, tier: &str) -> bool {
        let d = &self.data;
        has(&d["agent_worktree_hosts"], name)
            && d["hosts"][name]["ssh"].is_null()
            && d["hosts"][name]["kind"] == "posix"
            && d["archive_before_delete"] != "off"
            && d["backup_copy_check"] != "off"
            && (has(&d["live"], tier) || has(&d["approval"], tier))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roots_and_home_aliases_are_never_candidates() {
        for path in [
            "/.",
            "///./",
            "~/./.",
            "%userprofile%/.",
            "C:\\.",
            "z:\\.\\.\\",
        ] {
            assert!(!valid_path(path), "{path}");
        }
        assert!(root_or_home(&path_text(&home().join("."))));
        assert!(valid_path("~/./work"));
        assert!(valid_path("C:\\.\\work"));
        assert_eq!(expand("~//projects"), home().join("projects"));
    }
    #[test]
    fn safe_preset() {
        let config = Config::preset().unwrap();
        assert!(config.agent("local", "dehydrate"));
        assert!(!config.agent("local", "cold-archive"));
        assert_eq!(config.data["live"], json!([]));
    }
    #[test]
    fn invalid_rules_fail_closed() {
        for (from, to) in [
            ("alert_pct = 80", "alert_pct = true"),
            ("live = []", "live = [\"other\"]"),
            ("worktree_idle_days = 7", "worktree_idle_days = -1"),
            ("live = []", "live = [\"rebuild\"]"),
            (
                "kind = \"posix\"",
                "kind = \"posix\"\narchive = [\"~/Documents\"]",
            ),
        ] {
            assert!(
                Config::parse(&PRESET.replace(from, to), None).is_err(),
                "{to}"
            );
        }
    }
    #[test]
    fn wildcard_protection_includes_aliases() {
        for root in ["/home", "/Users"] {
            assert!(overlaps_pattern(
                &format!("{root}/*/Documents/x"),
                "~/Documents"
            ));
        }
        assert!(!overlaps_pattern("/srv/app", "/srv/app2"));
    }
}
