use crate::{
    Args, Reply, git, holds,
    platform::*,
    rules::{self, Config, strings},
    sessions::Sessions,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
mod linux;

const LINUX: &str = "linux-fideduperange";
const APFS: &str = "apfs-no-atomic-inplace";
const NO: &str = "unsupported";
const APFS_NOTE: &str =
    "macOS APFS lacks kernel-atomic in-place extent deduplication (FIDEDUPERANGE); ";

#[derive(Clone, Debug)]
enum Failure {
    Skip(&'static str),
    #[cfg(target_os = "linux")]
    Error(String),
    #[cfg(target_os = "linux")]
    Sessions(Vec<String>),
}

#[cfg(target_os = "linux")]
impl Failure {
    const CHANGED: Self = Self::Skip("changed_during_reflink");
}

struct Entry {
    path: PathBuf,
    repo: PathBuf,
    meta: Metadata,
}

impl Entry {
    fn relative(&self) -> &Path {
        self.path.strip_prefix(&self.repo).unwrap()
    }
    fn unchanged(&self, file: &File) -> bool {
        let same = |m: Metadata| m.is_file() && !linked(&m) && stamp(&m) == stamp(&self.meta);
        file.metadata().is_ok_and(same) && self.path.symlink_metadata().is_ok_and(same)
    }
    fn open(&self, write: bool) -> io::Result<File> {
        let file = regular(&self.path, write)?;
        if !self.unchanged(&file) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        Ok(file)
    }
    fn digest(&self) -> Option<String> {
        let file = self.open(false).ok()?;
        let digest = digest_reader(&file).ok()?;
        self.unchanged(&file).then_some(digest)
    }
}

fn open_writers() -> HashSet<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        linux::writers()
    }
    #[cfg(target_os = "macos")]
    {
        let mut writers = HashSet::new();
        let uid = unsafe { libc::geteuid() }.to_string();
        if let Ok(out) = std::process::Command::new("lsof")
            .args(["-nP", "-u", &uid, "-F", "an"])
            .output()
        {
            let mut writable = false;
            for line in out.stdout.split(|&b| b == b'\n') {
                match line {
                    [b'a', mode] => writable = matches!(*mode, b'w' | b'u'),
                    [b'f', ..] => writable = false,
                    [b'n', name @ ..] if writable && name.starts_with(b"/") => {
                        if let Ok(s) = os_string(name.to_vec())
                            && let Ok(m) = fs::symlink_metadata(s)
                            && m.is_file()
                        {
                            writers.insert(key(&m));
                        }
                        writable = false;
                    }
                    _ => (),
                }
            }
        }
        writers
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        HashSet::new()
    }
}

fn backend(path: &Path, mounts: &[(PathBuf, String)]) -> &'static str {
    let closest = mounts
        .iter()
        .filter(|(p, _)| path.starts_with(p))
        .max_by_key(|(p, _)| p.components().count());
    match closest.map(|(_, kind)| kind.as_str()) {
        Some("btrfs" | "xfs" | "bcachefs" | "ocfs2") if cfg!(target_os = "linux") => LINUX,
        Some("apfs") if cfg!(target_os = "macos") => APFS,
        _ => NO,
    }
}

fn protected_paths(host: &Value, report_only: &Value) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for name in strings(&host["protected"]).chain(strings(report_only)) {
        let path = expand(name);
        if name.ends_with('*')
            && let Ok(extra) = rules::expand_glob(name)
        {
            paths.extend(extra);
        }
        paths.push(path);
    }
    paths
}

struct Policy {
    broad: Vec<PathBuf>,
    protected: Vec<PathBuf>,
}

impl Policy {
    fn new(mut broad: Vec<PathBuf>, mut protected: Vec<PathBuf>) -> Self {
        broad.push(home());
        protected.extend(rules::builtins(false).iter().map(|s| expand(s)));
        if let Ok(entries) = fs::read_dir(home()) {
            protected.extend(
                entries
                    .flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .to_lowercase()
                            .starts_with("onedrive")
                    })
                    .map(|e| e.path()),
            );
        }
        let aliases = protected
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect::<Vec<_>>();
        protected.extend(aliases);
        Self { broad, protected }
    }

    fn protected(&self, path: &Path) -> bool {
        self.protected.iter().any(|p| {
            path.starts_with(p)
                || p.as_os_str()
                    .as_encoded_bytes()
                    .strip_suffix(b"*")
                    .is_some_and(|prefix| {
                        if cfg!(target_os = "macos") {
                            path_text(path)
                                .to_lowercase()
                                .starts_with(&String::from_utf8_lossy(prefix).to_lowercase())
                        } else {
                            path.as_os_str().as_encoded_bytes().starts_with(prefix)
                        }
                    })
        })
    }
}

fn markers(dir: &Path, items: &[fs::DirEntry]) -> Result<(), &'static str> {
    for entry in items {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == holds::LEASE && holds::lease(&entry.path()).is_err() {
            return Err("leased");
        }
        if holds::is_agent(&name) && dir.parent().is_some() && dir != home() {
            let m = entry.metadata().map_err(|_| "active_agent_session")?;
            holds::agent_dir(&entry.path(), &name, &m).map_err(|_| "active_agent_session")?;
        }
    }
    Ok(())
}

fn guard_dir(dir: &Path) -> Result<(), &'static str> {
    let items = fs::read_dir(dir)
        .and_then(|entries| entries.collect::<io::Result<Vec<_>>>())
        .map_err(|_| "leased")?;
    markers(dir, &items)
}

fn eligible(
    wt: &Path,
    roots: &[PathBuf],
    policy: &Policy,
    sessions: &Sessions,
    leases: Option<&[(PathBuf, String)]>,
) -> Result<(), &'static str> {
    if !roots.iter().any(|r| wt.starts_with(r)) {
        return Err("outside_roots");
    }
    if policy.protected(wt)
        || wt.ancestors().any(|p| exists(&p.join(".keep-local")))
        || exists(&wt.join(".obsidian"))
    {
        return Err("protected");
    }
    if leases.is_none_or(|list| list.iter().any(|(p, _)| overlap(p, wt))) {
        return Err("leased");
    }
    for p in wt.ancestors() {
        guard_dir(p)?;
    }
    sessions
        .check(wt, 7.0, &policy.broad)
        .map_err(|_| "active_agent_session")
}

#[derive(Default)]
struct Totals {
    groups: u64,
    worktrees: u64,
    bytes: u64,
    skipped: BTreeMap<&'static str, u64>,
    candidates: Vec<Value>,
    errors: Vec<String>,
    notes: Vec<String>,
    devices: HashMap<u64, &'static str>,
    abort: bool,
}

impl Totals {
    fn skip(&mut self, label: &'static str, n: usize) {
        if n > 0 {
            *self.skipped.entry(label).or_default() += n as u64;
        }
    }

    fn duplicate(
        &mut self,
        donor: &Entry,
        target: &Entry,
        digest: &str,
        policy: &Policy,
        apply: bool,
    ) {
        let shared = key(&donor.meta) == key(&target.meta);
        #[cfg(target_os = "linux")]
        let shared = shared || linux::shared(donor, target);
        if shared {
            self.skip("already_shared", 1);
            return;
        }
        if hardlinked(&donor.meta) || hardlinked(&target.meta) {
            self.skip("hardlinked", 1);
            return;
        }
        let (bytes, result) = if !apply {
            (target.meta.len(), Ok(()))
        } else {
            #[cfg(target_os = "linux")]
            {
                let mut bytes = 0;
                let result = linux::apply(donor, target, policy, &mut bytes);
                (bytes, result)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = policy;
                (0, Err(Failure::Skip("unsupported_filesystem")))
            }
        };
        self.record(donor, target, digest, apply, bytes, result);
    }

    fn record(
        &mut self,
        donor: &Entry,
        target: &Entry,
        digest: &str,
        apply: bool,
        bytes: u64,
        result: Result<(), Failure>,
    ) {
        match result {
            Ok(()) if bytes == 0 => self.skip("not_deduped", 1),
            Ok(()) => {}
            Err(Failure::Skip(why)) => {
                if why == "unsupported_filesystem" {
                    self.devices.insert(key(&target.meta).0, NO);
                }
                self.skip(why, 1);
            }
            #[cfg(target_os = "linux")]
            Err(Failure::Error(e)) => {
                self.errors
                    .push(format!("{}: {e}", path_text(&target.path)));
            }
            #[cfg(target_os = "linux")]
            Err(Failure::Sessions(errors)) => {
                self.errors.extend(errors);
                self.abort = true;
            }
        }
        if bytes == 0 {
            return;
        }
        let action = if !apply {
            "would reflink"
        } else if bytes < target.meta.len() {
            "partially reflinked"
        } else {
            "reflinked"
        };
        self.bytes += bytes;
        self.candidates.push(json!({"donor":path_text(&donor.path),
            "target":path_text(&target.path),"bytes":bytes,"sha256":digest,"action":action}));
    }

    fn compare(
        &mut self,
        items: &[Entry],
        mounts: &[(PathBuf, String)],
        policy: &Policy,
        apply: bool,
    ) {
        if items.len() < 2 {
            return;
        }
        let mut devices = BTreeMap::<u64, Vec<&Entry>>::new();
        for item in items {
            devices.entry(key(&item.meta).0).or_default().push(item);
        }
        for (dev, files) in devices {
            if files.len() < 2 {
                if dev != key(&items[0].meta).0 {
                    self.skip("cross_device", 1);
                }
                continue;
            }
            let kind = *self
                .devices
                .entry(dev)
                .or_insert_with(|| backend(&files[0].path, mounts));
            if kind == NO || kind == APFS && apply {
                self.skip(
                    if kind == NO {
                        "unsupported_filesystem"
                    } else {
                        "apfs_no_atomic_inplace"
                    },
                    files.len() - 1,
                );
                continue;
            }
            let primary_size = files[0].meta.len();
            let mut sizes = BTreeMap::<u64, Vec<&Entry>>::new();
            for item in files {
                sizes.entry(item.meta.len()).or_default().push(item);
            }
            for (size, same) in sizes {
                if same.len() < 2 {
                    if size != primary_size {
                        self.skip("content_differs", 1);
                    }
                    continue;
                }
                let mut donors = HashMap::<String, (&Entry, usize, usize)>::new();
                for (pos, item) in same.into_iter().enumerate() {
                    if self.devices[&dev] == NO {
                        self.skip("unsupported_filesystem", 1);
                        continue;
                    }
                    let Some(hash) = item.digest() else {
                        self.skip("changed_during_scan", 1);
                        continue;
                    };
                    if let Some((donor, count, _)) = donors.get_mut(&hash) {
                        *count += 1;
                        self.duplicate(donor, item, &hash, policy, apply);
                        if self.abort {
                            return;
                        }
                    } else {
                        donors.insert(hash, (item, 1, pos));
                    }
                }
                self.skip(
                    "content_differs",
                    donors
                        .values()
                        .filter(|(_, count, index)| *count == 1 && *index != 0)
                        .count(),
                );
            }
        }
    }
}

struct Checkout {
    root: PathBuf,
    dirty: HashSet<PathBuf>,
}

impl Checkout {
    fn inspect(
        &self,
        entry: &fs::DirEntry,
        policy: &Policy,
        writers: &HashSet<(u64, u64)>,
        min: u64,
    ) -> Result<Option<Entry>, &'static str> {
        let name = entry.file_name();
        if name == ".git" {
            return Err("git_metadata");
        }
        if name.eq_ignore_ascii_case(holds::LEASE) {
            return Err("leased");
        }
        let meta = entry.metadata().map_err(|_| "unreadable")?;
        let path = entry.path();
        if linked(&meta) {
            return Err("symlink");
        }
        if policy.protected(&path) {
            return Err("protected");
        }
        if meta.is_dir() {
            if exists(&path.join(".git")) {
                return Err("nested_git_repo");
            }
            if exists(&path.join(".keep-local")) || exists(&path.join(".obsidian")) {
                return Err("protected");
            }
            return Ok(None);
        }
        if !meta.is_file() {
            return Err("special_file");
        }
        #[cfg(unix)]
        {
            if meta.mode() & 0o6000 != 0 {
                return Err("special_mode");
            }
            if meta.uid() != unsafe { libc::geteuid() } {
                return Err("other_owner");
            }
        }
        let item = Entry {
            path,
            repo: self.root.clone(),
            meta,
        };
        if item.relative().ancestors().any(|p| self.dirty.contains(p)) {
            return Err("dirty");
        }
        if writers.contains(&key(&item.meta)) {
            return Err("open_for_write");
        }
        if item.meta.len() == 0 || item.meta.len() < min {
            return Err("below_min_size");
        }
        Ok(Some(item))
    }
}

impl Totals {
    fn scan(
        &mut self,
        trees: &[Checkout],
        a: &Args,
        policy: &Policy,
        writers: &HashSet<(u64, u64)>,
        mounts: &[(PathBuf, String)],
    ) {
        let mut stack = vec![(PathBuf::new(), (0..trees.len()).collect::<Vec<_>>())];
        let mut matches = BTreeMap::new();
        while let Some((relative, indices)) = stack.pop() {
            let mut children = BTreeMap::<PathBuf, Vec<usize>>::new();
            let mut files = BTreeMap::<PathBuf, Vec<Entry>>::new();
            for index in indices {
                let tree = &trees[index];
                let dir = tree.root.join(&relative);
                let Ok(entries) =
                    fs::read_dir(&dir).and_then(|it| it.collect::<io::Result<Vec<_>>>())
                else {
                    self.skip("unreadable", 1);
                    continue;
                };
                if let Err(reason) = markers(&dir, &entries) {
                    self.skip(reason, 1);
                    continue;
                }
                for entry in entries {
                    match tree.inspect(&entry, policy, writers, a.min_bytes) {
                        Err(reason) => self.skip(reason, 1),
                        Ok(None) => children
                            .entry(relative.join(entry.file_name()))
                            .or_default()
                            .push(index),
                        Ok(Some(item)) => files
                            .entry(relative.join(entry.file_name()))
                            .or_default()
                            .push(item),
                    }
                }
            }
            for (rel, items) in files {
                let first = self.candidates.len();
                self.compare(&items, mounts, policy, a.apply);
                if self.candidates.len() > first {
                    matches.insert(rel, self.candidates.split_off(first));
                }
                if self.abort {
                    break;
                }
            }
            if self.abort {
                break;
            }
            stack.extend(children.into_iter().rev());
        }
        let mut ordered = matches.into_iter().collect::<Vec<_>>();
        ordered.sort_by(|a, b| name_order(a.0.as_os_str(), b.0.as_os_str()));
        self.candidates
            .extend(ordered.into_iter().flat_map(|(_, items)| items));
    }

    fn result(mut self, a: &Args, unsupported_host: Option<&str>) -> Value {
        let linux = self.devices.values().any(|v| *v == LINUX) || a.apply && self.bytes > 0;
        let apfs = self.devices.values().any(|v| *v == APFS);
        let backend = if linux {
            LINUX
        } else if apfs {
            APFS
        } else {
            NO
        };
        let status = if !self.errors.is_empty() {
            "incomplete"
        } else if linux || apfs && !a.apply {
            "ok"
        } else {
            "unsupported"
        };
        if let Some(host) = unsupported_host {
            self.notes.push(format!("{host}: copy-on-write reflinks require Linux Btrfs/XFS (FIDEDUPERANGE); APFS is dry-run report only"));
        } else if linux {
            if self.devices.values().any(|v| *v == NO) {
                self.notes.push("some worktrees are on filesystems without copy-on-write reflink support and were skipped".into());
            }
        } else if self.errors.is_empty() {
            self.notes.push(if apfs{
                format!("{APFS_NOTE}{}",if a.apply{"refusing to overwrite live files via clonefile+replace to avoid concurrent-save races and directory ACL inheritance"}else{"dry-run reports duplicates only and --apply does not overwrite existing files"})
            }else{"filesystem does not support copy-on-write reflinks; no files modified".into()});
        }
        json!({"status":status,"mode":if a.apply{"apply"}else{"dry-run"},"backend":backend,
            "apply_supported":linux,"min_bytes":a.min_bytes,"worktree_groups":self.groups,"worktrees_scanned":self.worktrees,
            "candidate_files":self.candidates.len(),"relinked_files":if a.apply{self.candidates.len()}else{0},
            "reclaimable_bytes":self.bytes,"reclaimed_bytes":if a.apply{self.bytes}else{0},
            "skipped":self.skipped,"candidates":self.candidates,"errors":self.errors,"notes":self.notes})
    }
}

fn roots(raw: &[PathBuf]) -> Vec<(PathBuf, String)> {
    raw.iter()
        .map(|item| {
            let label = path_text(item);
            let path = if let Some(s) = item.to_str() {
                expand(s)
            } else {
                expand_vars(item.clone())
            };
            let real = path
                .canonicalize()
                .unwrap_or_else(|_| std::path::absolute(&path).unwrap_or(path));
            (real, label)
        })
        .collect()
}

fn dedupe(a: &Args, raw: &[PathBuf], protected: Vec<PathBuf>) -> Value {
    let roots = roots(raw);
    let paths = roots.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
    let policy = Policy::new(paths.clone(), protected);
    let discovery = git::discover(&roots, true);
    let mut summary = Totals {
        errors: discovery.errors,
        ..Totals::default()
    };
    let mounts = mount_points().unwrap_or_default();
    if raw.is_empty() {
        summary.notes.push("no roots configured".into());
    }
    for path in &paths {
        if let Ok(m) = path.metadata()
            && m.is_dir()
        {
            summary
                .devices
                .entry(key(&m).0)
                .or_insert_with(|| backend(path, &mounts));
        }
    }
    if summary.devices.is_empty()
        && let Ok(cwd) = std::env::current_dir()
        && let Ok(meta) = cwd.metadata()
    {
        summary.devices.insert(key(&meta).0, backend(&cwd, &mounts));
    }
    let writers = open_writers();
    let sessions = Sessions::collect();
    if !sessions.blocked.is_empty() {
        summary.errors.extend(sessions.blocked);
        return summary.result(a, None);
    }
    let leases = holds::registered().ok();
    for group in discovery.groups.into_values() {
        let mut allowed = Vec::new();
        for wt in group {
            match eligible(&wt, &paths, &policy, &sessions, leases.as_deref()) {
                Ok(()) => allowed.push(wt),
                Err(reason) => summary.skip(reason, 1),
            }
        }
        summary.worktrees += allowed.len() as u64;
        if allowed.len() < 2 {
            continue;
        }
        summary.groups += 1;
        let mut trees = Vec::new();
        for root in allowed {
            match git::dirty_paths(&root) {
                Ok(dirty) => trees.push(Checkout { root, dirty }),
                Err(e) => {
                    summary.errors.push(format!("{}: {e}", path_text(&root)));
                    summary.skip("git_status_failed", 1);
                }
            }
        }
        summary.scan(&trees, a, &policy, &writers, &mounts);
        if summary.abort {
            break;
        }
    }
    summary.result(a, None)
}

fn reply(mut result: Value) -> Reply {
    result["schema_version"] = json!(1);
    Ok((
        u8::from(result["errors"].as_array().is_some_and(|v| !v.is_empty())),
        result,
    ))
}

pub fn positional(a: &Args, file: &Path) -> Reply {
    let mut protected = Vec::new();
    if a.rules.is_some() || exists(file) {
        let cfg = Config::load(file, None)?;
        for (name, host) in cfg.data["hosts"].as_object().unwrap() {
            if host["kind"] == "posix" {
                protected.extend(protected_paths(host, &cfg.data["report_only"][name]));
            }
        }
    }
    reply(dedupe(a, &a.paths, protected))
}

pub fn run(cfg: &Config, a: &Args, names: &[String]) -> Reply {
    if names.iter().any(|n| !cfg.data["hosts"][n]["ssh"].is_null()) {
        return Err((
            1,
            "coldcleaner: standalone reflink requires a local host".into(),
        ));
    }
    let mut results = Vec::new();
    let mut all = Totals::default();
    for name in names {
        let host = &cfg.data["hosts"][name];
        let mut res = if host["kind"] != "posix" {
            Totals::default().result(a, Some(name))
        } else {
            dedupe(
                a,
                &strings(&host["roots"])
                    .map(PathBuf::from)
                    .collect::<Vec<_>>(),
                protected_paths(host, &cfg.data["report_only"][name]),
            )
        };
        if names.len() == 1 {
            res["host"] = json!(name);
            return reply(res);
        }
        let kind = match res["backend"].as_str() {
            Some(LINUX) => LINUX,
            Some(APFS) => APFS,
            _ => NO,
        };
        all.devices.insert(results.len() as u64, kind);
        all.groups += res["worktree_groups"].as_u64().unwrap();
        all.worktrees += res["worktrees_scanned"].as_u64().unwrap();
        all.bytes += res["reclaimable_bytes"].as_u64().unwrap();
        all.notes
            .extend(strings(&res["notes"]).map(|n| format!("{name}: {n}")));
        all.errors
            .extend(strings(&res["errors"]).map(|e| format!("{name}: {e}")));
        for mut item in res["candidates"].as_array().unwrap().clone() {
            item["host"] = json!(name);
            all.candidates.push(item);
        }
        res["name"] = json!(name);
        results.push(res);
    }
    let mut skips = BTreeMap::<&str, u64>::new();
    for res in &results {
        for (k, n) in res["skipped"].as_object().unwrap() {
            *skips.entry(k).or_default() += n.as_u64().unwrap();
        }
    }
    let notes = std::mem::take(&mut all.notes);
    let mut result = all.result(a, None);
    result["notes"] = json!(notes);
    result["skipped"] = json!(skips);
    result["hosts"] = json!(results);
    reply(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(target_os = "linux")]
    fn closest_mount_wins() {
        let mounts = vec![
            ("/".into(), "xfs".to_owned()),
            ("/work".into(), "ext4".to_owned()),
            ("/work/team".into(), "btrfs".to_owned()),
        ];
        assert_eq!(backend(Path::new("/src"), &mounts), LINUX);
        assert_eq!(backend(Path::new("/work/src"), &mounts), NO);
        assert_eq!(backend(Path::new("/work/team/a"), &mounts), LINUX);
        assert_eq!(backend(Path::new("/work"), &[]), NO);
    }
    #[test]
    fn owner_roots_match_prefixes_without_matching_siblings() {
        let p = Policy::new(vec![], vec!["/owned/wave-*".into(), "/owned/one".into()]);
        assert!(p.protected(Path::new("/owned/wave-1/x")));
        assert!(p.protected(Path::new("/owned/one/file")));
        assert!(!p.protected(Path::new("/owned/one2")));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn failed_later_chunk_keeps_progress_and_failure() {
        let entry = |name: &str| Entry {
            path: name.into(),
            repo: PathBuf::new(),
            meta: std::env::current_exe().unwrap().metadata().unwrap(),
        };
        let donor = entry("donor");
        let target = entry("target");
        let args = Args {
            apply: true,
            ..Default::default()
        };
        for failure in [
            Failure::CHANGED,
            Failure::Skip("leased"),
            Failure::Skip("unsupported_filesystem"),
            Failure::Error("disk error".into()),
            Failure::Sessions(vec!["missing inventory".into()]),
        ] {
            let mut totals = Totals::default();
            totals.devices.insert(key(&target.meta).0, LINUX);
            totals.record(&donor, &target, "hash", true, 4096, Err(failure.clone()));
            assert_eq!(totals.abort, matches!(failure, Failure::Sessions(_)));
            let report = totals.result(&args, None);
            assert_eq!(report["reclaimed_bytes"], 4096);
            assert_eq!(report["reclaimable_bytes"], 4096);
            assert_eq!(report["relinked_files"], 1);
            assert_eq!(report["candidate_files"], 1);
            assert_eq!(report["candidates"][0]["bytes"], 4096);
            assert_eq!(report["candidates"][0]["action"], "partially reflinked");
            assert!(!report.to_string().contains("no files modified"));
            match failure {
                Failure::Skip(why) => assert_eq!(report["skipped"][why], 1),
                Failure::Error(_) | Failure::Sessions(_) => {
                    assert_eq!(report["status"], "incomplete");
                    assert_eq!(report["errors"].as_array().unwrap().len(), 1);
                }
            }
        }
    }

    #[test]
    fn unsupported_is_a_safe_noop() {
        let r = Totals::default().result(&Args::default(), None);
        assert_eq!(r["status"], "unsupported");
        assert_eq!(r["apply_supported"], false);
        assert_eq!(r["reclaimed_bytes"], 0);
    }
}
