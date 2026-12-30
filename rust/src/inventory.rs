use crate::{
    platform::*,
    report::Preview,
    rules::{self, strings},
    scan,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn by_size(row: &Value) -> std::cmp::Reverse<u64> {
    std::cmp::Reverse(row["bytes"].as_u64().unwrap())
}

pub fn report_only(preview: &mut Preview, patterns: &Value) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut complete = true;
    let mut paths = BTreeMap::new();
    for pattern in strings(patterns) {
        let target = expand(pattern);
        let parent = target.parent().unwrap();
        if unlinked(parent).is_err() {
            complete = false;
            continue;
        }
        let entries = match fs::read_dir(parent) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                complete = false;
                continue;
            }
            Ok(entries) => entries,
        };
        let name = target.file_name().unwrap().to_string_lossy();
        for entry in entries {
            if Instant::now() >= deadline {
                complete = false;
                break;
            }
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            if !rules::matches(&name, &glob_text(&entry.file_name())) {
                continue;
            }
            match entry.metadata() {
                Ok(m) if linked(&m) => complete = false,
                Ok(m) if m.is_dir() => {
                    paths.insert(entry.path(), pattern);
                }
                Err(_) => complete = false,
                _ => (),
            }
        }
    }
    let mut items: Vec<_> = paths.into_iter().collect();
    items.sort_by(|a, b| name_order(a.0.as_os_str(), b.0.as_os_str()));
    let excluded = HashSet::new();
    let mut results = scan::parallel(&items, |(path, pat)| {
        let size = scan::measure(path, &excluded, deadline);
        json!({"tier":"inventory","action":"report only","path":path_text(path),"bytes":size.bytes,"complete":size.complete,
            "reason":"Owner-managed state. Review with its owner.","rule":format!("{}.report_only:{pat}",preview.name),"idle_days":null})
    });
    if !complete || results.iter().any(|r| r["complete"] != true) {
        preview.errors.push("Report-only inventory incomplete. Check links, permissions and time limits. Sizes are lower bounds.".into());
    }
    results.sort_by_key(by_size);
    preview.rows.extend(results);
}

fn hint(path: &Path) -> &'static str {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let plain = name.strip_prefix('.').unwrap_or(&name);
    let has = |list: &[&str]| list.iter().any(|pat| name.contains(pat));
    if matches!(
        plain,
        "claude"
            | "codex"
            | "t3"
            | "cursor"
            | "gemini"
            | "aider"
            | "opencode"
            | "windsurf"
            | "antigravity"
    ) || has(&["transcript", "session"])
    {
        "agent transcripts"
    } else if has(&["bench", "perf", "profil"])
        || ["result", "results", "runs", "output", "outputs"]
            .iter()
            .any(|s| name.ends_with(s))
    {
        "benchmark output"
    } else if has(&["scratch", "spike", "playground", "sandbox"])
        || plain.starts_with("trash")
        || plain.ends_with("tmp")
        || matches!(
            plain
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next(),
            Some("tmp" | "temp")
        )
    {
        "looks like scratch"
    } else {
        ""
    }
}

fn prior_sizes(p: &mut Preview) -> Value {
    let cache = expand("~/.cache/coldcleaner/unlisted.json");
    if !exists(&cache) {
        return json!({});
    }
    match unlinked(&cache)
        .and_then(|_| read_bounded(&cache, 64 * 1024 * 1024))
        .and_then(|s| crate::json::checked(&s))
    {
        Ok(rows) if rows.is_object() => rows,
        _ => {
            p.notes.push(format!(
                "Unreadable unlisted size cache: {}",
                path_text(&cache)
            ));
            json!({})
        }
    }
}

pub fn unlisted(
    p: &mut Preview,
    host: &Value,
    report_only: &Value,
    mut excluded: HashSet<PathBuf>,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let previous = prior_sizes(p);
    for pattern in rules::patterns(host)
        .map(|(pat, _)| pat)
        .chain(strings(report_only))
    {
        excluded.extend(rules::expand_glob(pattern)?);
    }
    let mut roots = Vec::new();
    for pattern in strings(&host["roots"]).chain(["~"]) {
        for root in rules::expand_glob(pattern)? {
            if !root.is_dir()
                || root.is_symlink()
                || roots.contains(&root)
                || root.ancestors().any(|a| excluded.contains(a))
            {
                continue;
            }
            roots.push(root);
        }
    }
    excluded.extend(roots.iter().cloned());
    let mut dirs = Vec::new();
    for root in roots {
        let Ok(m) = root.symlink_metadata() else {
            p.complete = false;
            continue;
        };
        let device = key(&m).0;
        let Ok(entries) = fs::read_dir(&root) else {
            p.complete = false;
            continue;
        };
        let mut found = Vec::new();
        for entry in entries {
            if Instant::now() >= deadline {
                p.complete = false;
                break;
            }
            let Ok(entry) = entry else {
                p.complete = false;
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                p.complete = false;
                continue;
            };
            if meta.is_dir()
                && !linked(&meta)
                && key(&meta).0 == device
                && !excluded.contains(&entry.path())
            {
                found.push(entry.path());
            }
        }
        found.sort();
        dirs.extend(found);
    }
    let sizes = scan::parallel(&dirs, |dir| scan::measure(dir, &excluded, deadline));
    for (dir, size) in dirs.into_iter().zip(sizes) {
        let path = path_text(&dir);
        let old = &previous[&path];
        let mut row =
            json!({"path":path,"bytes":size.bytes,"complete":size.complete,"hint":hint(&dir)});
        if !size.complete {
            p.complete = false;
            if old["bytes"].is_u64() && old["at"].is_string() {
                row["bytes"] = old["bytes"].clone();
                row["complete"] = json!(true);
                row["measured"] = old["at"].clone();
            }
        } else if old["bytes"].as_u64().is_some_and(|n| n < size.bytes) && old["at"].is_string() {
            p.grew.push(
                json!({"path":path,"bytes":size.bytes,"before":old["bytes"],"since":old["at"]}),
            );
        }
        p.unlisted.push(row);
    }
    p.unlisted.sort_by_key(by_size);
    p.unlisted.truncate(20);
    p.grew.sort_by_key(|r| {
        std::cmp::Reverse(r["bytes"].as_u64().unwrap() - r["before"].as_u64().unwrap())
    });
    p.grew.truncate(20);
    Ok(())
}

pub struct Policy {
    roots: Vec<PathBuf>,
    archive: HashSet<PathBuf>,
}

impl Policy {
    pub fn load() -> Option<Self> {
        let file = expand("~/.config/coldcleaner/local.json");
        unlinked(&file).ok()?;
        let data = crate::json::checked(&read_bounded(&file, 1024 * 1024).ok()?).ok()?;
        for (key, values) in data.as_object()? {
            if !matches!(key.as_str(), "archive" | "roots") {
                return None;
            }
            for raw in values.as_array()? {
                if !expand(raw.as_str()?).is_absolute() {
                    return None;
                }
            }
        }
        let mut archive = HashSet::new();
        for pat in strings(&data["archive"]) {
            archive.extend(rules::expand_glob(pat).ok()?);
        }
        Some(Self {
            roots: strings(&data["roots"]).map(expand).collect(),
            archive,
        })
    }
    pub fn check(&self, path: &Path, archive: bool) -> &'static str {
        let ok = if archive {
            self.archive.contains(path)
        } else {
            self.roots.iter().any(|p| path.starts_with(p))
        };
        if ok { "matched" } else { "outside" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn useful_hints() {
        assert_eq!(hint(Path::new("x/.t3")), "agent transcripts");
        assert_eq!(hint(Path::new("perf-results")), "benchmark output");
        assert_eq!(hint(Path::new("scratch1")), "looks like scratch");
        assert_eq!(hint(Path::new("assets")), "");
    }
    #[test]
    fn policy_matches_archive_exactly() {
        let policy = Policy {
            archive: HashSet::from([PathBuf::from("/x/one")]),
            roots: vec![PathBuf::from("/x")],
        };
        assert_eq!(policy.check(Path::new("/x/one/two"), true), "outside");
        assert_eq!(policy.check(Path::new("/x/one/two"), false), "matched");
    }
}
