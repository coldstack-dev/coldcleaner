use crate::{
    git::{self, Discovery, Result, git, raw},
    platform::*,
    reclaim::{Safety, skip, skip_inspected},
    report::{self, Preview},
    rules::{self, Config},
    scan,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const NODE_LOCKS: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];
const PYTHON: &[&str] = &[
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "Pipfile",
    "uv.lock",
    "poetry.lock",
];
const NODE_MARKERS: &[&str] = &[
    ".package-lock.json",
    ".yarn-integrity",
    ".modules.yaml",
    ".yarn-state.yml",
    ".pnpm",
];

fn regular_file(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_file() && !linked(&m))
}
fn proof(dir: &Path, checkout: &Path, dehydrate: bool) -> Option<Vec<String>> {
    let (required, choices, upward) = match dir.file_name()?.to_str()? {
        "node_modules" => (Some("package.json"), NODE_LOCKS, true),
        ".next" if dehydrate => (Some("package.json"), NODE_LOCKS, true),
        "target" => (Some("Cargo.toml"), &[][..], false),
        ".venv" | "venv" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" => (None, PYTHON, false),
        "__pycache__" if dehydrate => (None, PYTHON, true),
        "dist" if dehydrate => (None, PYTHON, false),
        _ => return None,
    };
    let parent = dir.parent()?;
    let mut found = Vec::new();
    if let Some(file) = required {
        if !regular_file(&parent.join(file)) {
            return None;
        }
        found.push(file.to_owned());
    }
    if !choices.is_empty() {
        let mut places = parent
            .ancestors()
            .take_while(|p| p.starts_with(checkout) && (*p == parent || upward));
        let lock =
            places.find_map(|place| choices.iter().find(|name| regular_file(&place.join(name))))?;
        found.push((*lock).into());
    }
    Some(found)
}

fn version(s: &str) -> bool {
    s.split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}
fn children(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut entries = BTreeMap::new();
    for item in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let item = item.map_err(|e| e.to_string())?;
        entries.insert(path_text(Path::new(&item.file_name())), item.path());
    }
    Ok(entries)
}

const MAX_ZIP_CD: u64 = 64 * 1024 * 1024;

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn zip_names(file: &mut fs::File) -> Option<BTreeSet<String>> {
    zip_names_capped(file, MAX_ZIP_CD)
}

fn zip_names_capped(file: &mut fs::File, max_cd: u64) -> Option<BTreeSet<String>> {
    let len = file.metadata().ok()?.len();
    if len < 22 {
        return None;
    }
    let tail_len = len.min(22 + 65_535) as usize;
    let tail_start = len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start)).ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;
    let eocd_rel = (0..=tail_len - 22).rev().find(|&pos| {
        tail.get(pos..pos + 4) == Some(b"PK\x05\x06")
            && le16(&tail, pos + 20).is_some_and(|comment| pos + 22 + comment as usize == tail_len)
    })?;
    let eocd_abs = tail_start + eocd_rel as u64;
    let mut entries = u64::from(le16(&tail, eocd_rel + 10)?);
    let mut cd_size = u64::from(le32(&tail, eocd_rel + 12)?);
    let mut cd_offset = u64::from(le32(&tail, eocd_rel + 16)?);
    if entries == u64::from(u16::MAX)
        || cd_size == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX)
    {
        let loc_pos = eocd_abs.checked_sub(20)?;
        file.seek(SeekFrom::Start(loc_pos)).ok()?;
        let mut loc = [0u8; 20];
        file.read_exact(&mut loc).ok()?;
        if &loc[0..4] != b"PK\x06\x07" {
            return None;
        }
        let z64_offset = le64(&loc, 8)?;
        if z64_offset.checked_add(56)? > loc_pos {
            return None;
        }
        file.seek(SeekFrom::Start(z64_offset)).ok()?;
        let mut z64 = [0u8; 56];
        file.read_exact(&mut z64).ok()?;
        if &z64[0..4] != b"PK\x06\x06" {
            return None;
        }
        entries = le64(&z64, 32)?;
        cd_size = le64(&z64, 40)?;
        cd_offset = le64(&z64, 48)?;
    }
    if cd_size > max_cd || cd_offset.checked_add(cd_size)? > eocd_abs {
        return None;
    }
    file.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut cd = vec![0u8; usize::try_from(cd_size).ok()?];
    file.read_exact(&mut cd).ok()?;
    let mut names = BTreeSet::new();
    let mut pos = 0usize;
    for _ in 0..entries {
        if cd.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return None;
        }
        let name_len = usize::from(le16(&cd, pos + 28)?);
        let extra_len = usize::from(le16(&cd, pos + 30)?);
        let comment_len = usize::from(le16(&cd, pos + 32)?);
        let name_start = pos.checked_add(46)?;
        let name_end = name_start.checked_add(name_len)?;
        let next = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
        if next > cd.len() {
            return None;
        }
        names.insert(String::from_utf8_lossy(&cd[name_start..name_end]).into_owned());
        pos = next;
    }
    if pos != cd.len() {
        return None;
    }
    Some(names)
}

fn wheel(path: &Path) -> bool {
    if path.extension().is_none_or(|s| s != "whl") {
        return false;
    }
    let Ok(mut file) = regular(path, false) else {
        return false;
    };
    let Some(names) = zip_names(&mut file) else {
        return false;
    };
    names.iter().any(|name| {
        name.ends_with(".dist-info/WHEEL")
            && names.contains(&format!("{}RECORD", &name[..name.len() - 5]))
    })
}

fn has_header(path: &Path, len: usize, header: &[u8]) -> bool {
    let mut buf = vec![0; len];
    regular(path, false)
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
        && buf.ends_with(header)
}

fn bytecode(dir: &Path, name: &str, file: &Path) -> bool {
    let Some(base) = name.strip_suffix(".pyc") else {
        return false;
    };
    let base = base
        .strip_suffix(".opt-1")
        .or_else(|| base.strip_suffix(".opt-2"))
        .unwrap_or(base);
    let Some((module, digits)) = base.rsplit_once(".cpython-3") else {
        return false;
    };
    let digits = digits.strip_suffix('t').unwrap_or(digits);
    !digits.is_empty()
        && !module.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && regular_file(&dir.parent().unwrap().join(format!("{module}.py")))
        && has_header(file, 4, b"\r\n")
}

fn package_dir(dir: &Path) -> bool {
    dir.is_dir() && regular_file(&dir.join("package.json"))
}

fn tool_cache(dir: &Path, kind: &str) -> Result<bool> {
    if !regular_file(&dir.join("CACHEDIR.TAG")) {
        return Ok(false);
    }
    let mut pending = vec![dir.to_owned()];
    while let Some(folder) = pending.pop() {
        for (name, path) in children(&folder)? {
            let rel = path.strip_prefix(dir).unwrap();
            let depth = rel.components().count();
            let top = rel.iter().next().and_then(|s| s.to_str()).unwrap_or("");
            let directory = path.is_dir() && !path.is_symlink();
            let ok = match kind {
                ".pytest_cache" => matches!(
                    (rel.to_str(), directory),
                    (
                        Some(
                            "README.md"
                                | ".gitignore"
                                | "CACHEDIR.TAG"
                                | "v/cache/nodeids"
                                | "v/cache/lastfailed"
                                | "v/cache/stepwise"
                        ),
                        false
                    ) | (Some("v" | "v/cache"), true)
                ),
                ".mypy_cache" => {
                    (depth == 1
                        && !directory
                        && matches!(
                            top,
                            "CACHEDIR.TAG"
                                | ".gitignore"
                                | "plugins_snapshot.json"
                                | "missing_stubs"
                        ))
                        || (version(top)
                            && (directory
                                || [".meta.json", ".data.json", ".ff"]
                                    .iter()
                                    .any(|s| name.ends_with(s))
                                || depth == 2
                                    && (matches!(
                                        name.as_str(),
                                        "cache.db-wal" | "cache.db-shm" | "cache.db-journal"
                                    ) || name == "cache.db"
                                        && has_header(&path, 16, b"SQLite format 3\0"))))
                }
                _ => {
                    depth == 1
                        && (matches!(top, "CACHEDIR.TAG" | ".gitignore") && !directory
                            || version(top) && directory)
                        || depth == 2
                            && version(top)
                            && !directory
                            && name
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                }
            };
            if !ok {
                return Ok(false);
            }
            if directory {
                pending.push(path);
            }
        }
    }
    Ok(true)
}

fn tool_made(dir: &Path) -> Result<bool> {
    let kind = dir.file_name().unwrap().to_string_lossy();
    let files = children(dir)?;
    if files.is_empty() {
        return Ok(false);
    }
    Ok(match kind.as_ref() {
        "__pycache__" => files.iter().all(|(name, file)| bytecode(dir, name, file)),
        "dist" => files.values().all(|f| wheel(f)),
        ".next" => {
            let package =
                read_bounded(&dir.parent().unwrap().join("package.json"), 4 * 1024 * 1024)
                    .and_then(|text| crate::json::checked(&text))
                    .unwrap_or(Value::Null);
            regular_file(&dir.join("BUILD_ID"))
                && regular_file(&dir.join("build-manifest.json"))
                && ["dependencies", "devDependencies"]
                    .iter()
                    .any(|k| package[k].get("next").is_some())
                && files.keys().all(|name| {
                    matches!(
                        name.as_str(),
                        "BUILD_ID"
                            | "cache"
                            | "server"
                            | "static"
                            | "trace"
                            | "trace-build"
                            | "types"
                            | "diagnostics"
                            | "standalone"
                            | "package.json"
                            | "build"
                            | "turbopack"
                            | "required-server-files.json"
                            | "next-server.js.nft.json"
                            | "next-minimal-server.js.nft.json"
                            | "export-marker.json"
                    ) || name.ends_with("-manifest.json")
                })
        }
        "target" => {
            (files.contains_key("CACHEDIR.TAG") || files.contains_key(".rustc_info.json"))
                && files.iter().all(|(name, item)| {
                    matches!(
                        name.as_str(),
                        "debug"
                            | "release"
                            | "doc"
                            | "package"
                            | "tmp"
                            | "rls"
                            | "CACHEDIR.TAG"
                            | ".rustc_info.json"
                            | ".cargo-lock"
                    ) || item.is_dir()
                        && (name.strip_prefix("flycheck").is_some_and(|n| {
                            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                        }) || item.join("debug").is_dir()
                            || item.join("release").is_dir())
                })
        }
        "node_modules" => {
            NODE_MARKERS.iter().any(|name| files.contains_key(*name))
                && files.iter().all(|(name, item)| {
                    NODE_MARKERS.contains(&name.as_str())
                        || matches!(
                            name.as_str(),
                            ".bin" | ".cache" | ".vite" | ".vite-temp" | ".esbuild" | ".turbo"
                        )
                        || package_dir(item)
                        || name.starts_with('@')
                            && item.is_dir()
                            && !item.is_symlink()
                            && children(item)
                                .is_ok_and(|items| items.values().all(|d| package_dir(d)))
                })
        }
        ".venv" | "venv" => {
            if !regular_file(&dir.join("pyvenv.cfg")) {
                return Ok(false);
            }
            for (name, item) in files {
                match name.as_str() {
                    "Lib" => {
                        if !children(&item)?
                            .iter()
                            .all(|(n, d)| n == "site-packages" && d.is_dir())
                        {
                            return Ok(false);
                        }
                    }
                    "lib" | "lib64" => {
                        if !item.canonicalize().is_ok_and(|p| p.starts_with(dir)) {
                            return Ok(false);
                        }
                        for (version_dir, child) in children(&item)? {
                            let Some(tag) = version_dir.strip_prefix("python") else {
                                return Ok(false);
                            };
                            if !version(tag.strip_suffix('t').unwrap_or(tag))
                                || !child.is_dir()
                                || child.is_symlink()
                                || !children(&child)?.iter().all(|(n, d)| {
                                    matches!(
                                        n.as_str(),
                                        "site-packages" | "dist-packages" | "lib-dynload"
                                    ) && d.is_dir()
                                })
                            {
                                return Ok(false);
                            }
                        }
                    }
                    "bin" | "include" | "share" | "etc" | "Scripts" | "Include" | "pyvenv.cfg"
                    | ".gitignore" | "CACHEDIR.TAG" | ".lock" => (),
                    _ => return Ok(false),
                }
            }
            true
        }
        _ => tool_cache(dir, &kind)?,
    })
}

fn snapshot(checkout: &Path, days: f64, seen: &mut BTreeSet<PathBuf>) -> Result<String> {
    if checkout.canonicalize().map_err(|e| e.to_string())? != checkout
        || checkout.iter().any(|s| s == ".git")
        || git(checkout, &["rev-parse", "--show-toplevel"])? != path_text(checkout)
    {
        return Err("dehydrate requires a real Git checkout root".into());
    }
    let (admin, common) = git::git_dirs(checkout)?;
    if git::active(&admin) {
        return Err("Git worktree locked or operation in progress".into());
    }
    git::check_locks(&admin, &common, seen)?;
    git::idle(&admin, days)?;
    let root = checkout.symlink_metadata().map_err(|e| e.to_string())?;
    let mut digest = Sha256::new_with_prefix(raw(checkout, &["ls-files", "--stage", "-z"])?);
    digest.update(git(checkout, &["rev-parse", "--verify", "HEAD"])?);
    let (device, inode) = key(&root);
    digest.update(format!("[{device}, {inode}]"));
    let cutoff = now() - days * 86400.0;
    let listing = raw(
        checkout,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?;
    for name in listing.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let item = checkout.join(os_string(name.to_vec())?);
        if !item.starts_with(checkout)
            || item
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err("invalid checkout path".into());
        }
        let m = match item.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                digest.update(b"missing\0");
                digest.update(name);
                digest.update([0]);
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        if mtime(&m) > cutoff {
            return Err(format!(
                "recent checkout activity within {days} days: {}",
                path_text(&item)
            ));
        }
        let (modified, changed) = times(&m);
        digest.update(name);
        digest.update([0]);
        digest.update(format!(
            "[{}, {}, {modified}, {changed}]",
            key(&m).1,
            m.len()
        ));
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn ignored(checkout: &Path, dehydrate: bool) -> Result<Vec<(PathBuf, Vec<String>)>> {
    let listing = raw(
        checkout,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ],
    )?;
    let mut candidates = Vec::new();
    for name in listing.split(|&b| b == 0).filter(|s| s.ends_with(b"/")) {
        let file = os_string(name.to_vec())?;
        let folder = checkout.join(os_string(name[..name.len() - 1].to_vec())?);
        if !folder.starts_with(checkout)
            || folder
                .components()
                .any(|p| p == std::path::Component::ParentDir)
            || !folder.is_dir()
            || unlinked(&folder).is_err()
            || scan::package_cache(&folder)
        {
            continue;
        }
        let Some(proof) = proof(&folder, checkout, dehydrate) else {
            continue;
        };
        if !git::pathspec(checkout, &["ls-files", "-z"], &file)?.is_empty() || !tool_made(&folder)?
        {
            continue;
        }
        if dehydrate {
            if !git::pathspec(checkout, &["ls-tree", "-r", "HEAD"], &file)?.is_empty()
                || !git::pathspec(
                    checkout,
                    &["ls-files", "--others", "--exclude-standard"],
                    &file,
                )?
                .is_empty()
            {
                continue;
            }
            let ok = git::command()
                .arg("-C")
                .arg(checkout)
                .args(["check-ignore", "-q", "--"])
                .arg(&file)
                .output()
                .map_err(|e| e.to_string())?;
            if !ok.status.success() {
                continue;
            }
        }
        candidates.push((folder, proof));
    }
    Ok(candidates)
}

pub fn plan(
    cfg: &Config,
    p: &mut Preview,
    safe: &Safety,
    discovery: &Discovery,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let dehydrate = cfg.agent(&p.name, "dehydrate");
    let configured = &cfg.data["hosts"][&p.name];
    if !dehydrate && !rules::has(&cfg.data["live"], "rebuild") {
        return Ok(());
    }
    if configured["kind"] != "posix" {
        p.notes
            .push("Rebuildable cache pass skipped: POSIX hosts only".into());
        return Ok(());
    }
    let mut idle = cfg
        .data
        .get("wait_period_days")
        .unwrap_or(&cfg.data["worktree_idle_days"])
        .clone();
    if dehydrate && idle.as_f64().unwrap() <= 3.0 {
        idle = json!(3);
    }
    let days = idle.as_f64().unwrap();
    let tier = if dehydrate { "dehydrate" } else { "rebuild" };
    let mut reason = String::new();
    if dehydrate {
        reason = match &safe.running {
            Err(e) => e.clone(),
            _ => safe.sessions.blocked.join("; "),
        };
        if !reason.is_empty() {
            if !cfg.preview {
                p.errors.push(format!(
                    "Dehydration skipped because activity checks failed: {reason}"
                ));
                return Ok(());
            }
            p.notes.push(format!(
                "Build inventory only. Activity checks incomplete: {reason}"
            ));
        }
    }
    let exclude = crate::reclaim::exclusions(rules::strings(&configured["exclude"]))?;
    let mut candidates = Vec::new();
    let mut held = 0;
    for path in discovery.worktrees.iter().chain(&discovery.clones) {
        if dehydrate && reason.is_empty() && safe.busy(path, days).is_err() {
            held += 1;
            continue;
        }
        candidates.push(path);
    }
    if held > 0 {
        p.notes
            .push(format!("Dehydrate skipped {held} active checkouts"));
    }
    for checkout in candidates {
        let mut scan = || -> Result<_> {
            let outputs = ignored(checkout, dehydrate)?;
            let snap = if dehydrate && !outputs.is_empty() {
                safe.registered(checkout)?;
                Some(snapshot(checkout, days, seen)?)
            } else {
                None
            };
            Ok((outputs, snap))
        };
        let (outputs, snap) = match scan() {
            Ok(result) => result,
            Err(e) => {
                p.notes.push(format!(
                    "Rebuildable cache scan skipped {}: {e}",
                    path_text(checkout)
                ));
                continue;
            }
        };
        if outputs.is_empty() {
            continue;
        }
        let mut inventory = reason.clone();
        if dehydrate
            && inventory.is_empty()
            && let Err(e) = safe.schedule(checkout)
        {
            inventory = e;
        }
        if !inventory.is_empty() && !cfg.preview {
            p.notes.push(format!(
                "Rebuildable cache scan skipped {}: {inventory}",
                path_text(checkout)
            ));
            continue;
        }
        let rule = format!("{}.roots:{}", p.name, discovery.sources[checkout]);
        let mut identity = String::new();
        python_string(checkout.as_os_str(), &mut identity);
        if let Some(snap) = snap {
            identity = format!("[{identity}, {}, {}]", quoted(&snap), quoted(&cfg.sha));
        }
        for (folder, proof) in outputs {
            if !inventory.is_empty() {
                let mut row = skip(tier, &folder, inventory.clone());
                row["action"] = json!("report only");
                row["rule"] = json!(rule);
                row["idle_days"] = idle.clone();
                row.as_object_mut().unwrap().remove("complete");
                p.rows.push(row);
                continue;
            }
            let checked = || -> Result<Value> {
                if exclude.iter().any(|p| overlap(&folder, p)) {
                    return Err("excluded by rules".into());
                }
                let (admin, _) = git::git_dirs(checkout)?;
                git::idle(&admin, days)?;
                safe.busy(checkout, days)?;
                let info = safe.inspect(
                    &folder,
                    days,
                    scan::Options {
                        rebuild: true,
                        ..Default::default()
                    },
                )?;
                if !dehydrate {
                    match safe.check_schedule(&folder, tier, &rule, &idle) {
                        Ok(None) => (),
                        Ok(Some(mut row)) => {
                            row["bytes"] = info["bytes"].clone();
                            return Ok(row);
                        }
                        Err(hold) => return Ok(skip_inspected(tier, &folder, hold, &info)),
                    }
                }
                let suffix = if dehydrate {
                    "; approval and a verified archive required"
                } else {
                    "; idle, not in use; deleted without a NAS copy"
                };
                let why = format!(
                    "REBUILDABLE: ignored by Git and rebuilt from {}{suffix}",
                    proof.join(", ")
                );
                Ok(report::with_links(
                    json!({"tier":tier,"path":path_text(&folder),"action":if dehydrate{"would dehydrate"}else{"would delete rebuildable cache"},
                    "bytes":info["freeable"],"allocated_bytes":info["bytes"],"reason":why,"rule":rule,"idle_days":idle,
                    "id":report::item_id(&p.name,tier,&folder,&identity,&info),"approval":true}),
                    &info,
                ))
            };
            p.rows
                .push(checked().unwrap_or_else(|e| skip(tier, &folder, e)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_cache_versions() {
        for name in ["1", "3.14", "0.11.0"] {
            assert!(version(name));
        }
        for name in ["..", "v1", "1.", "1/dev", ""] {
            assert!(!version(name));
        }
    }
    #[test]
    fn do_not_infer_build_from_name() {
        assert!(
            proof(
                Path::new("no-package/node_modules"),
                Path::new("no-package"),
                true
            )
            .is_none()
        );
        assert!(proof(Path::new("no-package/dist"), Path::new("no-package"), false).is_none());
    }
    #[test]
    fn wheel_checks_zip_central_directory() {
        fn build_cd(names: &[&[u8]]) -> (Vec<u8>, Vec<u8>) {
            let mut local = Vec::new();
            let mut cd = Vec::new();
            for &b in names {
                let local_offset = local.len() as u32;
                local.extend_from_slice(b"PK\x03\x04");
                local.extend_from_slice(&[0u8; 22]);
                local.extend_from_slice(&(b.len() as u16).to_le_bytes());
                local.extend_from_slice(&0u16.to_le_bytes());
                local.extend_from_slice(b);
                cd.extend_from_slice(b"PK\x01\x02");
                cd.extend_from_slice(&[0u8; 24]);
                cd.extend_from_slice(&(b.len() as u16).to_le_bytes());
                cd.extend_from_slice(&[0u8; 12]);
                cd.extend_from_slice(&local_offset.to_le_bytes());
                cd.extend_from_slice(b);
            }
            (local, cd)
        }
        fn build_zip(names: &[&[u8]], comment: &[u8]) -> Vec<u8> {
            let (mut out, cd) = build_cd(names);
            let cd_offset = out.len() as u32;
            let cd_size = cd.len() as u32;
            out.extend_from_slice(&cd);
            out.extend_from_slice(b"PK\x05\x06");
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&(names.len() as u16).to_le_bytes());
            out.extend_from_slice(&(names.len() as u16).to_le_bytes());
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());
            out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
            out.extend_from_slice(comment);
            out
        }
        fn build_zip64(names: &[&[u8]]) -> Vec<u8> {
            let (mut out, cd) = build_cd(names);
            let cd_offset = out.len() as u64;
            let cd_size = cd.len() as u64;
            out.extend_from_slice(&cd);
            let z64_offset = out.len() as u64;
            out.extend_from_slice(b"PK\x06\x06");
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&[0u8; 12]);
            let count = names.len() as u64;
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&cd_size.to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());
            out.extend_from_slice(b"PK\x06\x07");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&z64_offset.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(b"PK\x05\x06");
            out.extend_from_slice(&[0u8; 4]);
            out.extend_from_slice(&u16::MAX.to_le_bytes());
            out.extend_from_slice(&u16::MAX.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        let dir =
            std::env::temp_dir().join(format!("coldcleaner-wheel-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let write_whl = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            fs::write(&p, bytes).unwrap();
            p
        };

        let valid = write_whl(
            "pkg-1.0-py3-none-any.whl",
            &build_zip(
                &[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"],
                b"ok",
            ),
        );
        assert!(wheel(&valid));

        let missing = write_whl(
            "missing-1.0-py3-none-any.whl",
            &build_zip(&[b"missing-1.0.dist-info/WHEEL"], b""),
        );
        assert!(!wheel(&missing));

        let corrupt = write_whl("bad-1.0-py3-none-any.whl", b"not a zip archive at all");
        assert!(!wheel(&corrupt));

        let z64 = write_whl(
            "z64-1.0-py3-none-any.whl",
            &build_zip64(&[b"z64-1.0.dist-info/WHEEL", b"z64-1.0.dist-info/RECORD"]),
        );
        assert!(wheel(&z64));

        let fake_eocd_in_comment = write_whl(
            "comment-eocd-1.0-py3-none-any.whl",
            &build_zip(
                &[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"],
                b"trailing PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00 fake",
            ),
        );
        assert!(wheel(&fake_eocd_in_comment));

        let mut truncated_cd = build_zip(
            &[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"],
            b"",
        );
        let eocd_start = truncated_cd.len() - 22;
        let orig_cd_size = u32::from_le_bytes(
            truncated_cd[eocd_start + 12..eocd_start + 16]
                .try_into()
                .unwrap(),
        );
        truncated_cd[eocd_start + 12..eocd_start + 16]
            .copy_from_slice(&(orig_cd_size - 4).to_le_bytes());
        assert!(!wheel(&write_whl(
            "trunc-cd-1.0-py3-none-any.whl",
            &truncated_cd
        )));

        let mut bogus_offset = build_zip(
            &[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"],
            b"",
        );
        let eocd_start = bogus_offset.len() - 22;
        bogus_offset[eocd_start + 16..eocd_start + 20].copy_from_slice(&999_999u32.to_le_bytes());
        assert!(!wheel(&write_whl(
            "bogus-off-1.0-py3-none-any.whl",
            &bogus_offset
        )));

        let mut bogus_size = build_zip(
            &[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"],
            b"",
        );
        let eocd_start = bogus_size.len() - 22;
        bogus_size[eocd_start + 12..eocd_start + 16].copy_from_slice(&999_999u32.to_le_bytes());
        assert!(!wheel(&write_whl(
            "bogus-size-1.0-py3-none-any.whl",
            &bogus_size
        )));

        let mut bogus_count = build_zip(
            &[
                b"pkg-1.0.dist-info/WHEEL",
                b"pkg-1.0.dist-info/RECORD",
                b"pkg/extra.py",
            ],
            b"",
        );
        let eocd_start = bogus_count.len() - 22;
        bogus_count[eocd_start + 10..eocd_start + 12].copy_from_slice(&2u16.to_le_bytes());
        assert!(!wheel(&write_whl(
            "bogus-cnt-1.0-py3-none-any.whl",
            &bogus_count
        )));

        let non_utf8_extra = write_whl(
            "nonutf8-extra-1.0-py3-none-any.whl",
            &build_zip(
                &[
                    b"pkg-1.0.dist-info/WHEEL",
                    b"pkg-1.0.dist-info/RECORD",
                    b"data/\xff\xfe.bin",
                ],
                b"",
            ),
        );
        assert!(wheel(&non_utf8_extra));

        let (_, valid_cd) = build_cd(&[b"pkg-1.0.dist-info/WHEEL", b"pkg-1.0.dist-info/RECORD"]);
        let cd_len = valid_cd.len() as u64;
        assert!(zip_names_capped(&mut fs::File::open(&valid).unwrap(), cd_len).is_some());
        assert!(zip_names_capped(&mut fs::File::open(&valid).unwrap(), cd_len - 1).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
