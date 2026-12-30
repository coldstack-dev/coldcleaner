use crate::{
    platform::*,
    rules::{Config, strings},
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub type Result<T> = std::result::Result<T, String>;

pub fn command() -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .stdin(Stdio::null());
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

pub fn output(path: &Path, args: &[&str]) -> Result<Output> {
    command()
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .map_err(|e| e.to_string())
}

fn checked_output(out: Output) -> Result<Vec<u8>> {
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        return Err(if detail.trim().is_empty() {
            "Git check failed".to_string()
        } else {
            detail.trim().to_owned()
        });
    }
    Ok(out.stdout)
}

pub fn raw(path: &Path, args: &[&str]) -> Result<Vec<u8>> {
    checked_output(output(path, args)?)
}
pub fn git(path: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(raw(path, args)?)
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned())
}
pub fn optional(path: &Path, args: &[&str]) -> Result<String> {
    let out = output(path, args)?;
    if !out.status.success() && !matches!(out.status.code(), Some(1 | 2)) {
        return checked_output(out).map(|_| String::new());
    }
    Ok(String::from_utf8(out.stdout)
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned())
}
pub fn pathspec(path: &Path, args: &[&str], file: &OsStr) -> Result<Vec<u8>> {
    checked_output(
        command()
            .arg("-C")
            .arg(path)
            .arg("--literal-pathspecs")
            .args(args)
            .arg("--")
            .arg(file)
            .output()
            .map_err(|e| e.to_string())?,
    )
}

pub fn git_dirs(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let data = raw(
        path,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ],
    )?;
    let mut lines = data.split(|&b| b == b'\n');
    let mut next = || -> Result<PathBuf> {
        let dir = PathBuf::from(os_string(
            lines.next().ok_or("missing Git directory")?.to_vec(),
        )?);
        if !dir.is_absolute() || !dir.is_dir() {
            return Err("invalid Git directory".into());
        }
        unlinked(&dir)?;
        Ok(dir)
    };
    let (admin, common) = (next()?, next()?);
    if lines.any(|s| !s.is_empty()) {
        return Err("ambiguous Git directory".into());
    }
    Ok((admin, common))
}

pub fn listing(path: &Path) -> Result<Vec<PathBuf>> {
    let data = raw(path, &["worktree", "list", "--porcelain", "-z"])?;
    let mut list = Vec::new();
    let mut block = None;
    for item in data.split(|&b| b == 0) {
        if let Some(name) = item.strip_prefix(b"worktree ") {
            block = Some(PathBuf::from(os_string(name.to_vec())?));
        } else if item == b"bare" || item.starts_with(b"prunable") {
            block = None;
        } else if item.is_empty()
            && let Some(path) = block.take()
            && path.is_dir()
        {
            list.push(path);
        }
    }
    Ok(list)
}

pub fn dirty_paths(path: &Path) -> Result<HashSet<PathBuf>> {
    let mut dirty = HashSet::new();
    let raw = raw(
        path,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    let mut fields = raw.split(|&b| b == 0);
    while let Some(item) = fields.next() {
        if item.is_empty() {
            continue;
        }
        if item.get(2) != Some(&b' ') {
            return Err("invalid Git status".into());
        }
        dirty.insert(PathBuf::from(os_string(item[3..].to_vec())?));
        if item[..2].iter().any(|b| matches!(b, b'R' | b'C')) {
            let other = fields
                .next()
                .filter(|s| !s.is_empty())
                .ok_or("missing Git rename source")?;
            dirty.insert(PathBuf::from(os_string(other.to_vec())?));
        }
    }
    Ok(dirty)
}

const PRESETS: &[&str] = &[
    ".t3/worktrees",
    ".codex/worktrees",
    ".claude/worktrees",
    ".cursor/worktrees",
    ".opencode/worktrees",
    ".local/share/opencode/worktree",
    ".antigravity/worktrees",
    ".gemini/antigravity/worktrees",
    ".gemini/antigravity/scratch",
];

pub fn agent_path(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(relative) = parent.strip_prefix(home()) else {
        return false;
    };
    PRESETS
        .iter()
        .copied()
        .chain(["worktrees", ".windsurf/worktrees", "conductor/workspaces"])
        .any(|s| relative.starts_with(s))
        || relative
            .ancestors()
            .any(|p| p.ends_with(".worktrees") || p.ends_with(".claude/worktrees"))
}

pub fn roots(cfg: &Config, name: &str) -> Result<Vec<(PathBuf, String)>> {
    let host = &cfg.data["hosts"][name];
    let mut places: Vec<_> = strings(&host["roots"])
        .map(|s| (expand(s), s.to_owned()))
        .collect();
    if host["kind"] == "posix"
        && cfg.data["agent_presets"] == true
        && crate::rules::has(&cfg.data["agent_worktree_hosts"], name)
    {
        let mut presets: Vec<_> = PRESETS.iter().map(|s| home().join(s)).collect();
        for name in ["projects", "REPOS", "src", "code"] {
            let base = home().join(name);
            if !base.is_dir() || base.is_symlink() {
                continue;
            }
            for item in fs::read_dir(base).map_err(|e| e.to_string())? {
                let project = item.map_err(|e| e.to_string())?.path();
                if !project.is_dir() || project.is_symlink() {
                    continue;
                }
                for sub in [".claude/worktrees", ".worktrees"] {
                    presets.push(project.join(sub));
                }
            }
        }
        for root in presets {
            if root.is_dir() && unlinked(&root).is_ok() && !places.iter().any(|(p, _)| p == &root) {
                let label = path_text(&root);
                places.push((root, label));
            }
        }
    }
    Ok(places)
}

#[derive(Default)]
pub struct Discovery {
    pub worktrees: Vec<PathBuf>,
    pub clones: Vec<PathBuf>,
    pub sources: BTreeMap<PathBuf, String>,
    pub groups: BTreeMap<PathBuf, Vec<PathBuf>>,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

pub fn discover(roots: &[(PathBuf, String)], reflink: bool) -> Discovery {
    let mut result = Discovery::default();
    let mut visited = HashSet::new();
    for (base, configured) in roots {
        if !base.is_dir() {
            if reflink {
                result
                    .errors
                    .push(format!("path is not a directory: {configured}"));
            }
            continue;
        }
        if let Err(err) = unlinked(base) {
            result.errors.push(err);
            continue;
        }
        let mut pending = vec![base.clone()];
        while let Some(path) = pending.pop() {
            if !visited.insert(path.clone()) {
                continue;
            }
            let marker = path.join(".git");
            if exists(&marker) {
                let list = unlinked(&marker)
                    .and_then(|_| git_dirs(&path))
                    .and_then(|(_, common)| listing(&path).map(|v| (common, v)));
                let (common, items) = match list {
                    Ok(data) => data,
                    Err(e)
                        if !reflink
                            && (e.starts_with("fatal: not a git repository")
                                || e.starts_with("fatal: invalid gitfile format")) =>
                    {
                        result.notes.push(format!(
                            "Not a repository, skipped: {}: {e}",
                            path_text(&path)
                        ));
                        continue;
                    }
                    Err(e) => {
                        result.errors.push(format!("{}: {e}", path_text(&path)));
                        continue;
                    }
                };
                if !reflink {
                    result
                        .sources
                        .entry(path.clone())
                        .or_insert_with(|| configured.clone());
                }
                if result.groups.contains_key(&common) {
                    continue;
                }
                let mut group = Vec::new();
                for item in items {
                    if !item.is_absolute()
                        || item
                            .components()
                            .any(|c| c == std::path::Component::ParentDir)
                        || unlinked(&item).is_err()
                    {
                        result
                            .errors
                            .push(format!("unsafe registered worktree: {}", path_text(&item)));
                        continue;
                    }
                    if let Some((_, label)) = roots.iter().find(|(root, _)| item.starts_with(root))
                    {
                        result
                            .sources
                            .entry(item.clone())
                            .or_insert_with(|| label.clone());
                    }
                    visited.insert(item.clone());
                    group.push(item);
                }
                group.sort_by_key(|p| (!p.join(".git").is_dir(), p.to_owned()));
                group.dedup();
                result.groups.insert(common, group);
                continue;
            }
            let entries = match fs::read_dir(&path) {
                Ok(v) => v,
                Err(e) if !reflink && e.kind() == std::io::ErrorKind::PermissionDenied => {
                    result.notes.push(format!(
                        "Unreadable, skipped: {}: Permission denied",
                        path_text(&path)
                    ));
                    continue;
                }
                Err(e) => {
                    result.errors.push(format!("{}: {e}", path_text(&path)));
                    continue;
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(v) => v,
                    Err(e) => {
                        result.errors.push(e.to_string());
                        continue;
                    }
                };
                if matches!(
                    entry.file_name().to_str(),
                    Some("node_modules" | ".venv" | "venv" | ".git" | "__pycache__")
                ) {
                    continue;
                }
                match entry.file_type() {
                    Ok(t) if t.is_dir() => pending.push(entry.path()),
                    Err(e) => result.errors.push(e.to_string()),
                    _ => (),
                }
            }
        }
    }
    for path in result.sources.keys() {
        let git = path.join(".git");
        if git.is_file() {
            result.worktrees.push(path.clone());
        } else if git.is_dir() {
            result.clones.push(path.clone());
        }
    }
    result
}

pub fn active(admin: &Path) -> bool {
    [
        "rebase-merge",
        "rebase-apply",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "sequencer",
        "locked",
    ]
    .iter()
    .any(|s| exists(&admin.join(s)))
}

pub fn check_locks(admin: &Path, common: &Path, seen: &mut BTreeSet<PathBuf>) -> Result<()> {
    if seen.contains(common) && admin.parent() == Some(common.join("worktrees").as_path()) {
        return Ok(());
    }
    let mut pending = vec![(common.to_owned(), true)];
    if !admin.starts_with(common) {
        pending.push((admin.to_owned(), true));
    }
    while let Some((path, root)) = pending.pop() {
        for item in fs::read_dir(&path)
            .map_err(|e| format!("Git transaction lock state unreadable: {e}"))?
        {
            let item = item.map_err(|e| e.to_string())?;
            let name = item.file_name().to_string_lossy().to_lowercase();
            if name.ends_with(".lock") {
                return Err(format!("Git transaction lock: {}", path_text(&item.path())));
            }
            let kind = item.file_type().map_err(|e| e.to_string())?;
            if root
                && !matches!(
                    name.as_str(),
                    "branches"
                        | "fsmonitor--daemon"
                        | "hooks"
                        | "info"
                        | "lfs"
                        | "logs"
                        | "modules"
                        | "objects"
                        | "rebase-apply"
                        | "rebase-merge"
                        | "refs"
                        | "reftable"
                        | "remotes"
                        | "rr-cache"
                        | "sequencer"
                        | "svn"
                        | "worktrees"
                )
            {
                continue;
            }
            if kind.is_symlink() && item.path().is_dir() {
                return Err(format!(
                    "Git transaction lock state unreadable: cannot inspect linked Git directory {}",
                    path_text(&item.path())
                ));
            }
            if kind.is_dir() {
                pending.push((item.path(), path.ends_with("worktrees")));
            }
        }
    }
    seen.insert(common.to_owned());
    Ok(())
}

pub fn idle(admin: &Path, days: f64) -> Result<()> {
    let cutoff = now() - days * 86400.0;
    for sub in ["HEAD", "index", "logs/HEAD"] {
        let path = admin.join(sub);
        if exists(&path) && mtime(&path.symlink_metadata().map_err(|e| e.to_string())?) > cutoff {
            return Err(format!(
                "recent Git activity in checkout within {days} days"
            ));
        }
    }
    Ok(())
}

pub fn valid_oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
