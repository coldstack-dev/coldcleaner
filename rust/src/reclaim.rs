use crate::{
    Args, Reply,
    activity::{self, References},
    holds,
    inventory::{self, Policy},
    platform::*,
    report::{self, Preview},
    rules::{self, Config, strings},
    scan::{self, Options},
    sessions::Sessions,
    status,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Safety {
    pub sessions: Sessions,
    pub running: Result<References, String>,
    scheduled: Result<References, String>,
    leases: Result<Vec<(PathBuf, String)>, String>,
    mounts: Result<Vec<(PathBuf, String)>, String>,
    broad: Vec<PathBuf>,
    shared: Vec<PathBuf>,
    protected: Vec<PathBuf>,
}

fn real(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

impl Safety {
    pub fn registered(&self, path: &Path) -> Result<(), String> {
        let leases = self.leases.as_ref().map_err(Clone::clone)?;
        if let Some((_, reason)) = leases.iter().find(|(p, _)| overlap(path, p)) {
            return Err(reason.clone());
        }
        Ok(())
    }
    pub fn load(cfg: &Config, name: &str) -> Self {
        let host = &cfg.data["hosts"][name];
        let shared = strings(&host["shared_roots"])
            .map(expand)
            .collect::<Vec<_>>();
        let mut broad = shared.clone();
        broad.extend(strings(&host["roots"]).map(expand));
        broad.push(home());
        let mut protected = vec![expand("~/.config/coldcleaner/quarantine")];
        protected.extend(rules::builtins(cfg!(windows)).iter().map(|s| expand(s)));
        protected.extend(
            strings(&host["protected"])
                .chain(strings(&cfg.data["report_only"][name]))
                .map(expand),
        );
        protected.extend(
            ["report_dir", "nas_root", "memory_store"]
                .into_iter()
                .filter_map(|s| cfg.data[s].as_str().map(expand)),
        );
        Self {
            broad,
            shared,
            protected,
            sessions: Sessions::collect(),
            running: activity::references(),
            scheduled: activity::scheduler(),
            leases: holds::registered(),
            mounts: mount_points(),
        }
    }

    pub fn busy(&self, path: &Path, days: f64) -> Result<(), String> {
        let refs = self.running.as_ref().map_err(Clone::clone)?;
        let key = real(path);
        self.sessions.check(&key, days, &self.broad)?;
        if let Some(reason) = activity::reference(refs, &key) {
            return Err(reason);
        }
        Ok(())
    }

    pub fn markers(&self, path: &Path) -> Result<(), String> {
        let key = real(path);
        for loc in &self.protected {
            let text = path_text(loc);
            let protected = if let Some(prefix) = text.strip_suffix('*') {
                let parent = loc.parent().ok_or("invalid protected path")?;
                parent.starts_with(&key) || path_text(&key).starts_with(prefix)
            } else {
                overlap(&key, &real(loc))
            };
            if protected {
                return Err(format!("protected location: {text}"));
            }
        }
        if let Some(first) = path
            .strip_prefix(home())
            .ok()
            .and_then(|p| p.components().next())
            .filter(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .to_lowercase()
                    .starts_with("onedrive")
            })
        {
            return Err(format!(
                "protected location: {}",
                path_text(&home().join(first))
            ));
        }
        holds::ancestors(path, self.leases.as_ref().map_err(Clone::clone)?)?;
        if let Some((mount, _)) = self
            .mounts
            .as_ref()
            .map_err(Clone::clone)?
            .iter()
            .find(|(mount, _)| mount.starts_with(path))
        {
            return Err(format!(
                "mounted filesystem in cleanup candidate: {}",
                path_text(mount)
            ));
        }
        Ok(())
    }

    pub fn schedule(&self, path: &Path) -> Result<(), String> {
        let refs = self
            .scheduled
            .as_ref()
            .map_err(|e| format!("protection inventory incomplete: {e}"))?;
        if let Some(reason) = activity::scheduled(refs, path, &self.shared) {
            return Err(reason);
        }
        Ok(())
    }

    pub fn check_schedule(
        &self,
        path: &Path,
        tier: &str,
        rule: &str,
        days: &Value,
    ) -> Result<Option<Value>, String> {
        match self.schedule(path) {
            Ok(()) => Ok(None),
            Err(reason) if self.scheduled.is_err() => Ok(Some(json!({
                "tier":tier,"path":path_text(path),"action":"error","bytes":0,
                "reason":reason,"rule":rule,"idle_days":days
            }))),
            Err(hold) => Err(hold),
        }
    }

    pub fn inspect(&self, path: &Path, days: f64, opt: Options) -> Result<Value, String> {
        self.running.as_ref().map_err(Clone::clone)?;
        if !self.sessions.blocked.is_empty() {
            return Err(self.sessions.blocked.join("; "));
        }
        self.markers(path)?;
        self.busy(path, days)?;
        let info = scan::tree(
            path,
            Options {
                days: (days > 0.0).then_some(days),
                ..opt
            },
        )?;
        if info["newest"].as_f64().unwrap() > now() - days * 86400.0 {
            return Err(format!("recent activity within {days} days"));
        }
        Ok(info)
    }
}

struct Target<'a> {
    path: PathBuf,
    patterns: Vec<(&'a str, &'a Value)>,
}

pub fn exclusions<'a>(patterns: impl Iterator<Item = &'a str>) -> Result<Vec<PathBuf>, String> {
    let mut excluded = Vec::new();
    for pat in patterns {
        excluded.extend(rules::expand_glob(pat)?.iter().map(|p| real(p)));
    }
    Ok(excluded)
}

fn targets(host: &Value) -> Result<Vec<Target<'_>>, String> {
    let patterns = rules::patterns(host).collect::<Vec<_>>();
    let mut found: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    let mut containers = HashSet::new();
    let mut excluded = Vec::new();
    let common = exclusions(strings(&host["exclude"]))?;
    for (i, (pattern, row)) in patterns.iter().enumerate() {
        excluded.push(exclusions(strings(&row["exclude"]))?);
        for path in rules::expand_glob(pattern)? {
            if row["children"] == true {
                containers.insert(path.clone());
            }
            if row.get("age_days").is_some() || row["children"] == true {
                if path.is_symlink() || !path.is_dir() {
                    continue;
                }
                unlinked(&path)?;
                for item in fs::read_dir(path).map_err(|e| e.to_string())? {
                    let item = item.map_err(|e| e.to_string())?;
                    if row.get("age_days").is_none()
                        && item.file_name().as_encoded_bytes().starts_with(b".")
                    {
                        continue;
                    }
                    found.entry(item.path()).or_default().push(i);
                }
            } else {
                found.entry(path).or_default().push(i);
            }
        }
    }
    let mut related: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let mut entries = Vec::new();
    for (path, indices) in found {
        if path.components().any(|p| {
            p.as_os_str()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(".coldcleaner-quarantine-")
        }) {
            continue;
        }
        let key = real(&path);
        related.entry(key.clone()).or_default().extend(&indices);
        entries.push((path, key, indices));
    }
    for (_, key, indices) in &entries {
        for parent in key.ancestors().skip(1) {
            if let Some(others) = related.get_mut(parent) {
                others.extend(indices);
            }
        }
    }
    let mut items = Vec::new();
    for (path, key, mut indices) in entries {
        if containers.contains(&path) || common.iter().any(|p| overlap(p, &key)) {
            continue;
        }
        for node in key.ancestors() {
            if let Some(more) = related.get(node) {
                for &i in more {
                    if !indices.contains(&i) {
                        indices.push(i);
                    }
                }
            }
        }
        if indices
            .iter()
            .any(|&i| excluded[i].iter().any(|p| overlap(p, &key)))
        {
            continue;
        }
        items.push(Target {
            path,
            patterns: indices.iter().map(|&i| patterns[i]).collect(),
        });
    }
    items.sort_by(|a, b| name_order(a.path.as_os_str(), b.path.as_os_str()));
    Ok(items)
}

fn retention(cfg: &Value, target: &Target) -> Value {
    if let Some(days) = cfg.get("wait_period_days") {
        return days.clone();
    }
    let mut days = target
        .patterns
        .iter()
        .map(|(_, row)| {
            row.get("age_days")
                .or_else(|| row.get("days"))
                .unwrap_or(&cfg["archive_idle_days"])
        })
        .max_by(|a, b| a.as_f64().unwrap().total_cmp(&b.as_f64().unwrap()))
        .unwrap()
        .clone();
    let path = path_text(&target.path).replace('\\', "/").to_lowercase();
    if (path.starts_with("/tmp/")
        || path.starts_with("/var/tmp/")
        || path.contains("/appdata/local/temp/")
        || path.contains("/windows/temp/"))
        && days.as_f64().unwrap() <= 7.0
    {
        days = json!(7);
    }
    days
}

fn preservation(config: &Value, host: &str, path: &Path, policy: &str) -> Result<(), String> {
    let root = config["memory_store"]
        .as_str()
        .ok_or("no preservation receipt: memory_store is not configured")?;
    let name = format!("{}.json", sha256(format!("{host}:{}", path_text(path))));
    let receipt = Path::new(root).join(&name);
    if !exists(&receipt) {
        return Err(format!("no preservation receipt {name} in {root}"));
    }
    let data = unlinked(&receipt)
        .and_then(|_| read_bounded(&receipt, 1024 * 1024))
        .and_then(|s| crate::json::checked(&s))
        .map_err(|_| format!("invalid preservation receipt {name}"))?;
    if data["schema_version"] == 1 || data.get("summary").is_some() && data.get("sha256").is_none()
    {
        return Err("not eligible: legacy or summary-only preservation receipt".into());
    }
    let invalid = || format!("invalid preservation receipt {name} for {policy} policy");
    let hash = data["sha256"].as_str().ok_or_else(invalid)?;
    let dest = Path::new(data["destination"].as_str().ok_or_else(invalid)?);
    if data["schema_version"] != 2
        || data["host"] != host
        || data["path"] != path_text(path)
        || data.as_object().is_none_or(|m| m.len() != 6)
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(invalid());
    }
    holds::timestamp(data["verified_at"].as_str().ok_or_else(invalid)?)
        .map_err(|_| format!("invalid preservation receipt {name}: verified_at"))?;
    let meta = |p: &Path| {
        p.symlink_metadata()
            .map_err(|e| format!("preservation destination unavailable: {e}"))
    };
    let source = meta(path)?;
    if !source.is_file() {
        return Err("preservation receipt requires a regular source file".into());
    }
    if !dest.is_absolute() || overlap(path, dest) || real(dest) != dest {
        return Err(
            "preservation destination must be an independent file outside the cleanup target"
                .into(),
        );
    }
    let target = meta(dest)?;
    let (dest_id, links) = identity(dest, &target).map_err(|e| e.to_string())?;
    if !target.is_file()
        || links > 1
        || identity(path, &source).map_err(|e| e.to_string())?.0 == dest_id
    {
        return Err("preservation destination is not an independent regular file".into());
    }
    for (file, m, why) in [
        (
            path,
            &source,
            "preservation receipt sha256 does not match the original",
        ),
        (
            dest,
            &target,
            "preservation destination changed or its sha256 does not match",
        ),
    ] {
        let mut stream = regular(file, false).map_err(|_| why)?;
        if stamp(&stream.metadata().map_err(|_| why)?) != stamp(m)
            || digest_reader(&mut stream).map_err(|_| why)? != hash
        {
            return Err(why.into());
        }
    }
    if stamp(&meta(path)?) != stamp(&source) {
        return Err("preservation source changed during verification".into());
    }
    if stamp(&meta(dest)?) != stamp(&target) || real(dest) != dest {
        return Err("preservation destination changed".into());
    }
    Ok(())
}

pub fn skip(tier: &str, path: &Path, reason: String) -> Value {
    let size = scan::measure(
        path,
        &HashSet::new(),
        Instant::now() + Duration::from_secs(30),
    );
    json!({"tier":tier,"action":"skip","path":path_text(path),"reason":reason,"bytes":size.bytes,"complete":size.complete})
}

pub fn skip_inspected(tier: &str, path: &Path, reason: String, info: &Value) -> Value {
    json!({"tier":tier,"action":"skip","path":path_text(path),"reason":reason,"bytes":info["bytes"],"complete":true})
}

fn archive(
    cfg: &Config,
    name: &str,
    safe: &Safety,
    target: &Target,
    approved: bool,
) -> Result<Value, String> {
    let data = &cfg.data;
    let path = &target.path;
    if scan::package_cache(path) {
        return Err("package caches are excluded".into());
    }
    let standalone = data["archive_before_delete"] == "off";
    if !standalone && data["nas_root"].is_null() {
        return Err("archive requires nas_root".into());
    }
    let days = retention(data, target);
    let info = safe.inspect(path, days.as_f64().unwrap(), Options::default())?;
    if path.ancestors().any(|p| exists(&p.join(".git"))) {
        return Err("git metadata requires GitHub safety review".into());
    }
    let category = target
        .patterns
        .iter()
        .find_map(|(_, row)| row["category"].as_str())
        .unwrap_or("scratch");
    let rule = format!("{name}.archive:{}", target.patterns[0].0);
    if let Some(mut row) = safe.check_schedule(path, "archive", &rule, &days)? {
        row["category"] = json!(category);
        return Ok(row);
    }
    if data["notes_vault"] != "off" {
        let policies: Vec<_> = target
            .patterns
            .iter()
            .filter(|(_, r)| r["category"] == "artifact")
            .map(|(_, r)| r["preservation"].as_str().unwrap_or("sha256"))
            .collect();
        if !policies.is_empty() {
            let policy = if policies.contains(&"sha256") {
                "sha256"
            } else {
                "summary"
            };
            if let Err(reason) = preservation(data, name, path, policy) {
                return Ok(skip_inspected("archive", path, reason, &info));
            }
        }
    }
    let reason = if standalone {
        format!("Local quarantine for {} days", data["quarantine_days"])
    } else if data["backup_copy_check"] == "off" {
        "Copy to NAS; copy check disabled".into()
    } else {
        "UNIQUE: copy to NAS and verify every file SHA-256 before removal".into()
    };
    let approval = approved
        || rules::has(&data["approval"], "archive")
        || target.patterns.iter().any(|(_, r)| r["approval"] == true);
    let mut row = json!({"tier":"archive","path":path_text(path),"action":if standalone{"would remove"}else{"would archive and remove"},
        "bytes":info["freeable"],"allocated_bytes":info["bytes"],"reason":reason,"rule":rule,"idle_days":days,
        "category":category,"id":report::item_id(name,"archive",path,"null",&info),"approval":approval});
    if standalone {
        row["quarantine_days"] = data["quarantine_days"].clone();
    }
    Ok(report::with_links(row, &info))
}

fn path_from_text(text: &str) -> Result<PathBuf, String> {
    if !text.contains('\0') {
        return Ok(PathBuf::from(text));
    }
    let mut bytes = Vec::new();
    let mut parts = text.split('\0');
    bytes.extend_from_slice(parts.next().unwrap().as_bytes());
    for part in parts {
        let code = part.get(..2).ok_or("invalid path encoding")?;
        bytes.push(u8::from_str_radix(code, 16).map_err(|e| e.to_string())?);
        bytes.extend_from_slice(&part.as_bytes()[2..]);
    }
    os_string(bytes).map(PathBuf::from)
}

fn preview(
    cfg: &Config,
    a: &Args,
    name: &str,
    revision: Option<&str>,
    load: fn(&Config, &str) -> Safety,
) -> Result<Preview, String> {
    let host = &cfg.data["hosts"][name];
    if !host["ssh"].is_null() {
        return Err(format!(
            "{name}: standalone reclaim requires a local host. Run on the target with --local --host {name}"
        ));
    }
    let mut p = Preview::new(name, status::disk()?);
    if a.no_gh {
        p.notes.push("Pull requests not checked (--no-gh): only checkouts whose head is an ancestor of the published default branch qualify, by local Git ancestry; closed, squash-merged and abandoned work stays held.".into());
    }
    let owner = &cfg.data["report_only"][name];
    if owner.is_array() {
        inventory::report_only(&mut p, owner);
    }
    let roots = crate::git::roots(cfg, name)?;
    let discovery = crate::git::discover(&roots, false);
    if cfg.preview {
        p.notes.push(format!(
            "Agent presets found {} linked worktrees and {} repositories. Local preview only.",
            discovery.worktrees.len(),
            discovery.clones.len()
        ));
    }
    p.errors.extend(
        discovery
            .errors
            .iter()
            .map(|e| format!("Worktree discovery incomplete: {e}")),
    );
    p.notes.extend(discovery.notes.iter().cloned());
    let safe = load(cfg, name);
    if safe.running.is_ok() {
        p.notes.extend(safe.sessions.notes.iter().cloned());
        p.notes.extend(safe.sessions.blocked.iter().cloned());
    }
    let discovered = discovery.worktrees.iter().cloned().collect();
    let mut seen = BTreeSet::new();
    if !cfg.preview
        && let Err(e) = crate::retire::plan(cfg, a, &mut p, &safe, &discovery, &mut seen)
    {
        p.errors.push(format!("worktrees incomplete: {e}"));
    }
    if let Err(e) = crate::outputs::plan(cfg, &mut p, &safe, &discovery, &mut seen) {
        p.errors.push(format!("dehydrate incomplete: {e}"));
    }
    if !cfg.preview {
        match targets(host) {
            Ok(items) => {
                let results = scan::parallel(&items, |target| {
                    archive(cfg, name, &safe, target, a.approved_only)
                        .unwrap_or_else(|reason| skip("archive", &target.path, reason))
                });
                p.rows.extend(results);
            }
            Err(e) => p.errors.push(format!("archives incomplete: {e}")),
        }
        if let Err(err) = inventory::unlisted(&mut p, host, owner, discovered) {
            p.complete = false;
            p.notes
                .push(format!("Large unlisted folder scan unavailable: {err}"));
        }
    }
    let policy = if !cfg.preview && p.rows.iter().any(|r| r.get("id").is_some()) {
        Policy::load()
    } else {
        None
    };
    let mut partial = 0;
    for row in &mut p.rows {
        if row["action"] == "skip" {
            if row["complete"] == false {
                partial += 1;
            }
            continue;
        }
        row["rules_sha256"] = json!(cfg.sha);
        row["code"] = json!(revision);
        if !cfg.preview
            && row["id"].is_string()
            && row["tier"] != "rebuild"
            && row.get("quarantine_days").is_none()
        {
            let path = path_from_text(row["path"].as_str().unwrap())?;
            row["local_policy"] = json!(
                policy
                    .as_ref()
                    .map_or("unknown", |pol| pol.check(&path, row["tier"] == "archive"))
            );
        }
    }
    if partial > 0 {
        p.notes.push(format!(
            "{partial} skip sizes incomplete. Sizes are lower bounds."
        ));
    }
    p.after = status::disk()?;
    let unreadable = safe.sessions.blocked.join("; ");
    p.precaution = !a.json && p.rows.iter().any(|r| r["reason"] == unreadable);
    let mut warnings = Vec::new();
    if p.rows.iter().any(|r| r["reason"] == crate::origin::DENIED) {
        warnings.push(crate::origin::DENIED.to_owned());
    }
    if p.notes
        .iter()
        .any(|s| s.starts_with("Unreadable, skipped") || s.contains("skip sizes"))
    {
        warnings.push(
            "managed coverage partial. Check unreadable paths and sizing notes before cleanup."
                .to_owned(),
        );
    }
    let pressure = status::pressure(p.after, cfg.data["alert_pct"].as_u64().unwrap());
    if !pressure.is_empty() {
        warnings.push(pressure);
    }
    p.attention = warnings.join("; ");
    Ok(p)
}

pub fn run(cfg: &Config, a: &Args, names: &[String]) -> Reply {
    let (code, revision) = status::version();
    let mut reports = Vec::new();
    for name in names {
        reports.push(preview(cfg, a, name, revision.as_deref(), Safety::load).map_err(|e| (2, e))?);
    }
    report::finish(cfg, code, reports, a.no_cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn temp_retention_override() {
        let row = json!({"path":"/var/tmp/job","days":0});
        let target = Target {
            path: "/var/tmp/job".into(),
            patterns: vec![("/var/tmp/job", &row)],
        };
        assert_eq!(retention(&json!({}), &target), 7);
        assert_eq!(retention(&json!({"wait_period_days":0}), &target), 0);
    }
    #[cfg(unix)]
    #[test]
    fn non_utf8_policy_is_lossless() {
        let path = PathBuf::from(os_string(vec![47, 255, 255, 32, 50]).unwrap());
        assert_eq!(path_from_text(&path_text(&path)).unwrap(), path);
    }
    #[cfg(unix)]
    fn synthetic(_: &Config, _: &str) -> Safety {
        Safety {
            sessions: Sessions::collect(),
            running: match fs::read_to_string(home().join("inventory-error")) {
                Ok(reason) => Err(reason),
                Err(_) => Ok(References::new()),
            },
            scheduled: Ok(References::new()),
            leases: Ok(Vec::new()),
            mounts: Ok(Vec::new()),
            broad: Vec::new(),
            shared: Vec::new(),
            protected: Vec::new(),
        }
    }
    #[cfg(unix)]
    #[test]
    fn printed_preview_tells_a_precaution_from_a_busy_or_unprotected_path() {
        if std::env::var_os("COLDCLEANER_TEST_PREVIEW").is_some() {
            let cfg = Config::load(&home().join("rules.toml"), None).unwrap();
            let args = Args {
                no_gh: true,
                ..Args::default()
            };
            let found = preview(&cfg, &args, "local", None, synthetic).unwrap();
            let (code, data) = report::finish(&cfg, None, vec![found], true).unwrap();
            assert_eq!(code, 0, "{data}");
            crate::print_text("reclaim", &data);
            let args = Args { json: true, ..args };
            let found = preview(&cfg, &args, "local", None, synthetic).unwrap();
            let (_, data) = report::finish(&cfg, None, vec![found], true).unwrap();
            assert!(data["hosts"][0].get("precaution").is_none(), "{data}");
            return;
        }
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "cleaner-holds-{}-{}",
            std::process::id(),
            now()
        ));
        let (busy, idle) = (root.join("inputs/busy"), root.join("inputs/idle"));
        let old = std::time::SystemTime::now() - Duration::from_secs(30 * 86400);
        for dir in [&busy, &idle] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("data"), b"keep").unwrap();
            for path in [&dir.join("data"), dir] {
                fs::File::open(path).unwrap().set_modified(old).unwrap();
            }
        }
        let rules = r#"alert_pct = 100
worktree_idle_days = 7
archive_idle_days = 4
archive_before_delete = "off"
report_dir = "ROOT/reports"
already_compressed_extensions = []
live = []
[hosts."local"]
kind = "posix"
archive = ["ROOT/inputs/*"]
"#;
        fs::write(
            root.join("rules.toml"),
            rules.replace("ROOT", &path_text(&root)),
        )
        .unwrap();
        let run = || {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("reclaim::tests::printed_preview_tells_a_precaution_from_a_busy_or_unprotected_path")
                .current_dir(&root)
                .env_clear()
                .env("HOME", &root)
                .env("COLDCLEANER_TEST_PREVIEW", "1")
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let errors = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{text}{errors}");
            assert!(
                !format!("{text}{errors}").contains(".codex"),
                "{text}{errors}"
            );
            let saved = text.lines().find_map(|s| s.strip_prefix("Report  "));
            let skips = fs::read_to_string(saved.expect(&text))
                .unwrap()
                .lines()
                .filter_map(|s| s.strip_prefix("| archive | skip | "))
                .map(|s| {
                    let cells = s.trim_end_matches(" |").split(" | ").collect::<Vec<_>>();
                    (PathBuf::from(cells[0]), cells[2].to_owned())
                })
                .collect::<BTreeMap<_, _>>();
            let printed = text
                .lines()
                .filter(|s| s.starts_with("local  ") || s.starts_with("  would "))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (skips, printed)
        };
        let held =
            |reason: &str| BTreeMap::from([&busy, &idle].map(|p| (p.clone(), reason.to_owned())));

        let (inputs, aside) = (root.join("inputs"), root.join("aside"));
        let scan_nothing = || {
            fs::rename(&inputs, &aside).unwrap();
            let (skips, printed) = run();
            assert!(skips.is_empty(), "{skips:?}");
            assert_eq!(printed, ["local  0 bytes reclaimable  0 skipped"]);
            fs::rename(&aside, &inputs).unwrap();
        };

        scan_nothing();
        let (skips, printed) = run();
        assert!(skips.is_empty(), "{skips:?}");
        assert_eq!(printed.len(), 3, "{printed:?}");
        assert!(printed[0].ends_with("bytes reclaimable  0 skipped"));
        assert!(printed[1].ends_with(&output(&json!(path_text(&busy)))));
        assert!(printed[2].ends_with(&output(&json!(path_text(&idle)))));

        let state = root.join(".codex");
        fs::create_dir(&state).unwrap();
        let (skips, printed) = run();
        let reason = format!(
            "IN USE: Codex state unreadable, protecting every candidate: ValueError: no state_*.sqlite in {}",
            path_text(&state)
        );
        assert_eq!(skips, held(&reason));
        assert_eq!(
            printed,
            [
                "local  0 bytes reclaimable  2 skipped",
                "local  Codex state unreadable, so active use could not be checked and every candidate is held as a precaution. The report gives the error.",
            ]
        );

        scan_nothing();
        fs::rename(&inputs, &aside).unwrap();
        let cache = inputs.join("npm-cache");
        fs::create_dir_all(&cache).unwrap();
        let (skips, printed) = run();
        let reason = "package caches are excluded".to_owned();
        assert_eq!(skips, BTreeMap::from([(cache, reason)]));
        assert_eq!(printed, ["local  0 bytes reclaimable  1 skipped"]);
        fs::remove_dir_all(&inputs).unwrap();
        fs::rename(&aside, &inputs).unwrap();

        let reason = "IN USE: process inventory unavailable";
        fs::write(root.join("inventory-error"), reason).unwrap();
        scan_nothing();
        let (skips, printed) = run();
        assert_eq!(skips, held(reason));
        assert_eq!(printed, ["local  0 bytes reclaimable  2 skipped"]);
        fs::remove_file(root.join("inventory-error")).unwrap();

        rusqlite::Connection::open(state.join("state_5.sqlite"))
            .unwrap()
            .execute_batch(&format!(
                "CREATE TABLE threads(cwd,updated_at,archived); INSERT INTO threads VALUES('{}',{},0)",
                path_text(&busy),
                now() as i64
            ))
            .unwrap();
        let (skips, printed) = run();
        let reason = format!("Codex thread uses {}", path_text(&busy));
        assert_eq!(skips, BTreeMap::from([(busy, reason)]));
        assert_eq!(printed.len(), 2, "{printed:?}");
        assert!(printed[0].ends_with("bytes reclaimable  1 skipped"));
        assert!(printed[1].ends_with(&output(&json!(path_text(&idle)))));
        fs::remove_dir_all(&root).unwrap();
    }
}
