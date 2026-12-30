use crate::platform::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub fn parallel<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let cursor = AtomicUsize::new(0);
    let mut out: Vec<_> = (0..items.len()).map(|_| None).collect();
    thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut part = Vec::new();
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break };
                        part.push((i, f(item)));
                    }
                    part
                })
            })
            .collect();
        for h in handles {
            for (i, value) in h.join().unwrap() {
                out[i] = Some(value);
            }
        }
    });
    out.into_iter().map(Option::unwrap).collect()
}

#[derive(Debug, Default)]
pub struct Size {
    pub bytes: u64,
    pub complete: bool,
}

impl Size {
    pub fn json(&self) -> Value {
        json!({"bytes":self.bytes,"complete":self.complete})
    }
}

pub fn measure(root: &Path, excluded: &HashSet<PathBuf>, deadline: Instant) -> Size {
    if Instant::now() >= deadline {
        return Size::default();
    }
    let meta = match root.symlink_metadata() {
        Ok(m) => m,
        Err(e) => {
            return Size {
                bytes: 0,
                complete: e.kind() == io::ErrorKind::NotFound,
            };
        }
    };
    let mut result = Size {
        bytes: allocated(&meta),
        complete: true,
    };
    if !meta.is_dir() || linked(&meta) {
        return result;
    }
    let Ok(((device, _), _)) = identity(root, &meta) else {
        result.complete = false;
        return result;
    };
    let mut seen = HashSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            result.complete = false;
            continue;
        };
        for entry in entries {
            if Instant::now() >= deadline {
                result.complete = false;
                return result;
            }
            let Ok(entry) = entry else {
                result.complete = false;
                continue;
            };
            if !excluded.is_empty() && excluded.contains(&entry.path()) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                result.complete = false;
                continue;
            };
            #[cfg(unix)]
            let (id, multiple) = (key(&meta), hardlinked(&meta));
            #[cfg(windows)]
            let Ok((id, links)) = identity(&entry.path(), &meta) else {
                result.complete = false;
                continue;
            };
            #[cfg(windows)]
            let multiple = links > 1;
            if meta.is_dir() {
                if id.0 != device || linked(&meta) {
                    continue;
                }
                pending.push(entry.path());
            } else if multiple && !seen.insert(id) {
                continue;
            }
            result.bytes += allocated(&meta);
        }
    }
    result
}

pub fn package_cache(path: &Path) -> bool {
    let lower = path_text(path).to_lowercase().replace('\\', "/");
    let parts: Vec<_> = lower.split('/').collect();
    if parts.iter().any(|s| {
        matches!(
            *s,
            ".npm"
                | ".cargo"
                | ".bun"
                | "node-compile-cache"
                | "npm-cache"
                | "pip-cache"
                | "uv-cache"
                | "go-build"
        )
    }) {
        return true;
    }
    if !parts.contains(&".cache") {
        return false;
    }
    let cache = home().join(".cache");
    let Ok(rel) = path.strip_prefix(cache) else {
        return true;
    };
    if parts.iter().filter(|s| **s == ".cache").count() != 1 {
        return true;
    }
    ![
        "coldpass/sources/*.tgz",
        "coldpass/scans/*.json",
        "coldpass/github-repos/*/*/*.json",
        "t3-steer/*-nightly.*/t3",
    ]
    .iter()
    .any(|p| {
        glob::Pattern::new(p).unwrap().matches_path_with(
            rel,
            glob::MatchOptions {
                require_literal_separator: true,
                ..glob::MatchOptions::new()
            },
        )
    })
}

fn package_component(name: &str) -> bool {
    name.split('\\').any(|n| {
        matches!(
            n,
            ".cache"
                | ".npm"
                | ".cargo"
                | ".bun"
                | "node-compile-cache"
                | "npm-cache"
                | "pip-cache"
                | "uv-cache"
                | "go-build"
        )
    })
}

#[derive(Eq, PartialEq)]
struct Member(OsString);

impl Ord for Member {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        name_order(&self.0, &other.0)
    }
}
impl PartialOrd for Member {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const LINKED_FILES: usize = 5;

struct Names {
    first: Member,
    blocks: u64,
    seen: u64,
    links: u64,
}

fn linked_outside(names: HashMap<u64, Names>) -> Value {
    let mut kept: Vec<_> = names
        .into_values()
        .filter(|n| n.blocks > 0 && n.seen < n.links)
        .collect();
    kept.sort_by(|a, b| b.blocks.cmp(&a.blocks).then_with(|| a.first.cmp(&b.first)));
    let largest: Vec<_> = kept
        .iter()
        .take(LINKED_FILES)
        .map(|n| json!({"path":path_text(Path::new(&n.first.0)),"bytes":n.blocks,"other_names":n.links - n.seen}))
        .collect();
    json!({"files":kept.len(),"bytes":kept.iter().map(|n| n.blocks).sum::<u64>(),"largest":largest})
}

struct EntryDigest {
    hash: Sha256,
    first: bool,
    text: String,
}

impl EntryDigest {
    fn new() -> Self {
        Self {
            hash: Sha256::new_with_prefix(b"["),
            first: true,
            text: String::new(),
        }
    }
    fn append(&mut self, name: &OsStr, kind: u32, len: u64, modified: i128, changed: i128) {
        self.text.clear();
        if !self.first {
            self.text.push_str(", ");
        }
        self.first = false;
        self.text.push('[');
        python_string(name, &mut self.text);
        write!(self.text, ", {kind}, {len}, {modified}, {changed}]").unwrap();
        self.hash.update(self.text.as_bytes());
    }
    fn finish(mut self) -> String {
        self.hash.update(b"]");
        format!("{:x}", self.hash.finalize())
    }
}

#[derive(Default, Clone, Copy)]
pub struct Options {
    pub checkout: bool,
    pub rebuild: bool,
    pub agent: bool,
    pub hashes: bool,
    pub bridge: bool,
    pub days: Option<f64>,
}

fn missing_target_inside(parent: &Path, relative: &Path, root: &Path) -> bool {
    let mut current = parent.to_owned();
    let mut pending: Vec<_> = relative.iter().rev().map(OsStr::to_owned).collect();
    let mut seen = HashSet::new();
    while let Some(part) = pending.pop() {
        if part == "." {
            continue;
        }
        if part == ".." {
            if current == root || !current.pop() {
                return false;
            }
            continue;
        }
        current.push(part);
        match current.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return false,
            Ok(m) if !linked(&m) => continue,
            Ok(_) => {}
        }
        if !seen.insert(current.clone()) {
            return false;
        }
        let Ok(target) = current.read_link() else {
            return false;
        };
        current.pop();
        let next = if target.is_absolute() {
            let Ok(inside) = target.strip_prefix(root) else {
                return false;
            };
            current = root.to_owned();
            inside
        } else {
            target.as_path()
        };
        pending.extend(next.iter().rev().map(OsStr::to_owned));
    }
    current.starts_with(root)
}

fn internal_link(item: &Path, root: &Path) -> Result<String, String> {
    let target = item.read_link().map_err(|e| e.to_string())?;
    let error = || format!("symlink escapes worktree: {}", path_text(item));
    let parent = item.parent().ok_or_else(error)?;
    let relative = if target.is_absolute() {
        let mut rel = PathBuf::new();
        for _ in parent.strip_prefix(root).map_err(|_| error())?.components() {
            rel.push("..");
        }
        rel.push(target.strip_prefix(root).map_err(|_| error())?);
        rel
    } else {
        target
    };
    let mut here = parent.to_owned();
    for part in relative.components() {
        use std::path::Component::*;
        match part {
            ParentDir if here != root => {
                here.pop();
            }
            CurDir => (),
            Normal(s) => here.push(s),
            _ => return Err(error()),
        }
    }
    match item.canonicalize() {
        Ok(path) if path.starts_with(root) => {}
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && missing_target_inside(parent, &relative, root) => {}
        _ => return Err(error()),
    }
    Ok(path_text(&relative))
}

pub fn tree(root: &Path, opt: Options) -> Result<Value, String> {
    let parent = root.parent().ok_or("invalid cleanup root")?;
    let root_name = root.file_name().ok_or("invalid cleanup root")?;
    if package_cache(root) {
        return Err(format!("package caches are excluded: {}", path_text(root)));
    }
    let meta = root.symlink_metadata().map_err(|e| e.to_string())?;
    let ((device, inode), _) = identity(root, &meta).map_err(|e| e.to_string())?;
    let mut entries = EntryDigest::new();
    let mut content = EntryDigest::new();
    if opt.rebuild {
        entries.append(OsStr::new(""), 0, device, inode.into(), 0);
    }
    let mut allocated_bytes = 0;
    let mut freeable = 0;
    let mut names_seen: HashMap<u64, Names> = HashMap::new();
    let mut logical = 0;
    let mut files = 0;
    let mut newest = mtime(&meta);
    let mut manifest = json!({});
    let mut attributes = json!({});
    let cutoff = opt.days.map(|d| now() - d * 86400.0);
    let mut pending = BinaryHeap::from([Reverse(Member(root_name.to_os_string()))]);
    while let Some(Reverse(Member(relative))) = pending.pop() {
        let item = parent.join(&relative);
        let name = item.file_name().unwrap().to_string_lossy();
        let lower = name.to_lowercase();
        if lower.starts_with(".coldcleaner-quarantine-") {
            return Err(format!("contains local quarantine: {}", path_text(&item)));
        }
        if !opt.rebuild && package_component(&lower) && package_cache(&item) {
            return Err(format!("package caches are excluded: {}", path_text(&item)));
        }
        let m = item.symlink_metadata().map_err(|e| e.to_string())?;
        let ((volume, file), links) = identity(&item, &m).map_err(|e| e.to_string())?;
        if volume != device {
            return Err(format!("filesystem boundary: {}", path_text(&item)));
        }
        #[cfg(unix)]
        if !safe_metadata(&item, &m) {
            return Err(format!(
                "access metadata requires separate preservation: {}",
                path_text(&item)
            ));
        }
        if matches!(
            item.extension()
                .and_then(OsStr::to_str)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("vhd" | "vhdx" | "qcow2" | "vmdk" | "vdi")
        ) {
            return Err(format!(
                "VM disk requires hypervisor dependency proof: {}",
                path_text(&item)
            ));
        }
        if opt.rebuild && matches!(lower.as_str(), ".git" | ".hg" | ".svn") {
            return Err(format!(
                "nested repository in build output: {}",
                path_text(&item)
            ));
        }
        if opt.agent && name == ".git" && (item.parent() != Some(root) || !m.is_file()) {
            return Err(format!(
                "nested repository or unsafe Git pointer: {}",
                path_text(&item)
            ));
        }
        let link = if linked(&m) {
            if item == root || !(opt.rebuild || opt.agent) {
                return Err(format!("symlink or reparse point: {}", path_text(&item)));
            }
            Some(internal_link(&item, root)?)
        } else {
            None
        };
        #[cfg(windows)]
        crate::windows::check(&item, &m)?;
        if name == ".keep-local" {
            return Err(format!(".keep-local: {}", path_text(&item)));
        }
        let git_checked =
            opt.bridge || opt.agent || opt.rebuild || opt.checkout && item.parent() == Some(root);
        if name == ".git" && !git_checked {
            return Err("git metadata requires GitHub safety review".into());
        }
        if lower.starts_with('.') || lower.ends_with(".cold-artifact.json") {
            crate::holds::check_entry(&item, &lower, &m, opt.bridge)?;
        }
        newest = newest.max(mtime(&m));
        if item != root && cutoff.is_some_and(|c| newest > c) {
            return Err(format!("recent activity within {} days", opt.days.unwrap()));
        }
        let blocks = allocated(&m);
        allocated_bytes += blocks;
        if !m.is_dir() && links > 1 {
            let names = names_seen.entry(file).or_insert_with(|| Names {
                first: Member(relative.clone()),
                blocks,
                seen: 0,
                links,
            });
            names.seen += 1;
            names.links = links;
            if names.seen == links {
                freeable += blocks;
            }
        } else {
            freeable += blocks;
        }
        let (modified, changed) = times(&m);
        entries.append(&relative, kind(&m), m.len(), modified, changed);
        if opt.rebuild && item != root {
            content.append(
                item.strip_prefix(root).unwrap().as_os_str(),
                kind(&m),
                m.len(),
                modified,
                changed,
            );
        }
        if relative
            .as_encoded_bytes()
            .iter()
            .any(|&b| b < 32 || b == b'\\')
        {
            return Err(format!(
                "unsupported archive member name: {}",
                repr_string(&relative)
            ));
        }
        let value = if let Some(target) = link {
            json!({"link":target})
        } else if m.is_dir() {
            let mut head = false;
            let mut objects = false;
            for child in fs::read_dir(&item).map_err(|e| e.to_string())? {
                let child = child.map_err(|e| e.to_string())?.file_name();
                if opt.rebuild || opt.agent {
                    head |= child.eq_ignore_ascii_case("head");
                    objects |= child.eq_ignore_ascii_case("objects");
                }
                let mut next = relative.clone();
                next.push("/");
                next.push(child);
                pending.push(Reverse(Member(next)));
            }
            if head && objects {
                return Err(format!(
                    "possible bare repository inside agent worktree: {}",
                    path_text(&item)
                ));
            }
            Value::Null
        } else if m.is_file() {
            logical += m.len();
            files += 1u64;
            if opt.hashes {
                let mut file = regular(&item, false).map_err(|e| e.to_string())?;
                let digest = digest_reader(&mut file).map_err(|e| e.to_string())?;
                if stamp(&file.metadata().map_err(|e| e.to_string())?) != stamp(&m) {
                    return Err("source changed while hashing".into());
                }
                json!(digest)
            } else {
                Value::Null
            }
        } else {
            return Err(format!("special file: {}", path_text(&item)));
        };
        if opt.hashes {
            let path = path_text(Path::new(&relative));
            attributes[&path] = security(&m);
            manifest[&path] = value;
        }
    }
    let mut summary = json!({"bytes":allocated_bytes,"freeable":freeable,"linked_outside":linked_outside(names_seen),"logical_bytes":logical,"files":files,"newest":newest,
        "manifest":manifest,"security":attributes,"digest":entries.finish(),"directory":meta.is_dir()});
    if opt.rebuild {
        summary["identity"] = json!([device, inode]);
        summary["content"] = json!(content.finish());
    }
    Ok(summary)
}

fn descendants_clear(root: &Path, allow_git: bool) -> io::Result<bool> {
    if unlinked(root).is_err() || !root.is_dir() {
        return Ok(false);
    }
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let kind = entry.file_type()?;
            if name == ".keep-local" || !allow_git && name == ".git" || kind.is_symlink() {
                return Ok(false);
            }
            if kind.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(true)
}

pub fn bridge(request: &Value) -> Result<Value, String> {
    let decode = |v: &Value| from_hex(v.as_str().ok_or("invalid path")?);
    let paths = |key: &str| {
        request[key]
            .as_array()
            .ok_or("missing paths")?
            .iter()
            .map(decode)
            .collect::<Result<Vec<_>, String>>()
    };
    let result = match request["op"].as_str() {
        Some("descendants") => {
            let allow_git = request["allow_git"]
                .as_bool()
                .ok_or("expected a Git metadata policy")?;
            json!(parallel(&paths("paths")?, |p| descendants_clear(
                p, allow_git
            )
            .unwrap_or(false)))
        }
        Some("sizes") => {
            let paths = paths("paths")?;
            let skip = request["skip"]
                .as_array()
                .ok_or("missing exclusions")?
                .iter()
                .map(decode)
                .collect::<Result<HashSet<_>, _>>()?;
            let limit =
                Duration::try_from_secs_f64(request["seconds"].as_f64().ok_or("missing deadline")?)
                    .map_err(|e| e.to_string())?;
            let deadline = Instant::now().checked_add(limit).ok_or("bad deadline")?;
            Value::Array(parallel(&paths, |p| measure(p, &skip, deadline).json()))
        }
        Some("tree") => {
            let path = decode(&request["path"])?;
            let opts = Options {
                agent: request["agent"] == true,
                rebuild: request["rebuild"] == true,
                days: request["days"].as_f64(),
                bridge: true,
                ..Options::default()
            };
            match tree(&path, opts) {
                Ok(value) => value,
                Err(_) => Value::Null,
            }
        }
        _ => return Err("invalid scan request".into()),
    };
    Ok(json!({"schema_version":1,"result":result}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order_preserved() {
        let input: Vec<_> = (0..251).collect();
        assert_eq!(parallel(&input, |i| i + 1), (1..252).collect::<Vec<_>>());
        assert!(parallel::<u8, u8>(&[], |_| 0).is_empty());
    }
    #[test]
    fn expired_deadline_does_not_claim_success() {
        assert!(!measure(Path::new("."), &HashSet::new(), Instant::now()).complete);
    }
    #[cfg(unix)]
    #[test]
    fn freeable_blocks_leave_with_their_last_name() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cleaner-links-{}", std::process::id()));
        let root = base.join("target");
        fs::create_dir_all(root.join("deps")).unwrap();
        fs::write(root.join("deps/app-1"), vec![1; 40_000]).unwrap();
        fs::hard_link(root.join("deps/app-1"), root.join("app")).unwrap();
        fs::write(base.join("store"), vec![2; 80_000]).unwrap();
        fs::hard_link(base.join("store"), root.join("shared")).unwrap();
        let size = |name: &str| allocated(&root.join(name).symlink_metadata().unwrap());
        let (app, shared) = (size("app"), size("shared"));
        let once = measure(
            &root,
            &HashSet::new(),
            Instant::now() + Duration::from_secs(60),
        );
        let partial = tree(&root, Options::default());
        fs::remove_file(base.join("store")).unwrap();
        let whole = tree(&root, Options::default());
        fs::remove_dir_all(&base).unwrap();
        let (partial, whole) = (partial.unwrap(), whole.unwrap());
        assert!(once.complete && app > 0 && shared > 0);
        assert_eq!(partial["bytes"], once.bytes + app);
        assert_eq!(partial["freeable"], once.bytes - shared);
        assert_eq!(whole["bytes"], once.bytes + app);
        assert_eq!(
            partial["linked_outside"],
            json!({"files":1,"bytes":shared,"largest":[{"path":"target/shared","bytes":shared,"other_names":1}]})
        );
        assert_eq!(
            whole["linked_outside"],
            json!({"files":0,"bytes":0,"largest":[]})
        );
        assert_eq!(whole["freeable"], once.bytes);
    }
    #[test]
    fn unknown_request_is_not_a_scan() {
        assert!(bridge(&json!({"op":"remove"})).is_err());
        assert!(bridge(&json!({"op":"sizes","paths":[],"seconds":-1,"skip":[]})).is_err());
    }
    #[test]
    fn cache_components_are_exact() {
        assert!(package_cache(Path::new("/project/.NPM/pkg")));
        assert!(!package_cache(Path::new("/project/.npm-test/pkg")));
        assert!(!package_cache(
            &home().join(".cache/coldpass/sources/item.tgz")
        ));
    }
}
