use crate::{json::checked, platform::*};
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const LEASES: &str = "~/.local/state/coldcleaner/leases.json";
pub const LEASE: &str = ".coldcleaner-lease";
const ARTIFACT: &str = ".cold-artifact.json";
const AGENTS: &[(&str, &str)] = &[
    (".cursor", "Cursor"),
    (".opencode", "OpenCode"),
    (".antigravity", "Antigravity"),
    (".windsurf", "Windsurf"),
    (".t3", "T3"),
    (".claude", "Claude Code"),
    (".codex", "Codex"),
];

pub fn timestamp(s: &str) -> Result<i64, String> {
    if s.len() != 20
        || s.starts_with("0000")
        || s.as_bytes()[10] != b'T'
        || !s.ends_with('Z')
        || s.as_bytes()[17] >= b'6'
    {
        return Err("invalid UTC timestamp".into());
    }
    OffsetDateTime::parse(s, &Rfc3339)
        .map(|dt| dt.unix_timestamp())
        .map_err(|e| e.to_string())
}

pub fn lease(path: &Path) -> Result<(), String> {
    let invalid = || {
        format!(
            "unreadable .coldcleaner-lease, protecting: {}",
            path_text(path)
        )
    };
    let text = read_bounded(path, 1024 * 1024).map_err(|_| invalid())?;
    let expiry = timestamp(text.trim()).map_err(|_| invalid())?;
    if expiry as f64 > now() {
        return Err(format!("leased until {}: {}", text.trim(), path_text(path)));
    }
    Ok(())
}

pub fn registered() -> Result<Vec<(PathBuf, String)>, String> {
    let path = expand(LEASES);
    unlinked(&path)?;
    if !exists(&path) {
        return Ok(Vec::new());
    }
    let invalid = || {
        format!(
            "unreadable lease registry, protecting: {}",
            path_text(&path)
        )
    };
    let data = checked(&read_bounded(&path, 128 * 1024 * 1024).map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    if data["schema_version"] != 1 {
        return Err(invalid());
    }
    let mut leases = Vec::new();
    for (name, row) in data["leases"].as_object().ok_or_else(invalid)? {
        let key = Path::new(name);
        let expires = row["expires_at"].as_str().ok_or_else(invalid)?;
        if !key.is_absolute()
            || name.split(['/', '\\']).any(|part| part == "..")
            || row["path"] != *name
            || row.get("reason").is_some_and(|s| !s.is_string())
            || row
                .get("ttl_seconds")
                .is_some_and(|s| s.as_u64().unwrap_or(0) == 0)
        {
            return Err(invalid());
        }
        for field in ["created_at", "updated_at"] {
            if let Some(s) = row.get(field) {
                timestamp(s.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
            }
        }
        if timestamp(expires).map_err(|_| invalid())? as f64 > now() {
            let suffix = row["reason"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            leases.push((
                key.canonicalize().unwrap_or_else(|_| key.to_owned()),
                format!("leased until {expires}: {name}{suffix}"),
            ));
        }
    }
    Ok(leases)
}

pub fn is_agent(name: &str) -> bool {
    AGENTS.iter().any(|(p, _)| *p == name)
}

pub fn agent_dir(path: &Path, name: &str, meta: &Metadata) -> Result<(), String> {
    let Some((_, agent)) = AGENTS.iter().find(|(p, _)| *p == name) else {
        return Ok(());
    };
    if linked(meta) {
        return Err(format!(
            "unsafe symlink or reparse point in {agent} session marker directory, protecting: {}",
            path_text(path)
        ));
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for child in fs::read_dir(path).map_err(|e| e.to_string())? {
        let entry = child.map_err(|e| e.to_string())?;
        let marker = entry.path();
        match entry
            .file_name()
            .to_string_lossy()
            .to_ascii_lowercase()
            .as_str()
        {
            "session.lock" | "agent.lock" | "active.lock" => {
                return Err(format!(
                    "{agent} active session lock: {}",
                    path_text(&marker)
                ));
            }
            "active-session.json" => {
                let msg = || {
                    format!(
                        "unreadable {agent} session marker, protecting: {}",
                        path_text(&marker)
                    )
                };
                let data = checked(&read_bounded(&marker, 1024 * 1024).map_err(|_| msg())?)
                    .map_err(|_| msg())?;
                if !data.is_object() {
                    return Err(msg());
                }
                if let Some(exp) = data.get("expires_at")
                    && timestamp(exp.as_str().ok_or_else(msg)?).map_err(|_| msg())? as f64 <= now()
                {
                    continue;
                }
                return Err(format!(
                    "{agent} active session marker: {}",
                    path_text(&marker)
                ));
            }
            _ => (),
        }
    }
    Ok(())
}

fn artifact(path: &Path) -> Result<(), String> {
    let invalid = || format!("invalid artifact marker, protecting: {}", path_text(path));
    let data =
        checked(&read_bounded(path, 1024 * 1024).map_err(|_| invalid())?).map_err(|_| invalid())?;
    let fields = |row: &serde_json::Value, allowed: &[&str]| {
        row.as_object()
            .is_some_and(|obj| obj.keys().all(|k| allowed.contains(&k.as_str())))
    };
    let nonempty = |v: &serde_json::Value| v.as_str().is_some_and(|s| !s.is_empty());
    let date = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|s| timestamp(s).ok())
            .ok_or_else(invalid)
    };
    let policy = &data["retention"];
    let source = &data["provenance"];
    if data["schema_version"] != 1
        || !fields(&data, &["schema_version", "retention", "provenance"])
        || !fields(policy, &["owner", "policy", "expires", "preserved_at"])
        || !fields(source, &["producer", "created_at", "run_id", "repo"])
        || !nonempty(&source["producer"])
        || policy.get("preserved_at").is_some_and(|v| !nonempty(v))
        || source.get("run_id").is_some_and(|v| !nonempty(v))
    {
        return Err(invalid());
    }
    let created = date(&source["created_at"])?;
    if let Some(repo) = source.get("repo") {
        let component = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        };
        let hash = |v: &serde_json::Value, n| {
            v.as_str().is_some_and(|s| {
                s.len() == n
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        };
        if !fields(repo, &["name", "commit", "snapshot_tree"])
            || !repo["name"]
                .as_str()
                .and_then(|s| s.split_once('/'))
                .is_some_and(|(a, b)| component(a) && component(b))
            || !hash(&repo["commit"], 40)
            || !repo["snapshot_tree"].is_null() && !hash(&repo["snapshot_tree"], 64)
        {
            return Err(invalid());
        }
    }
    let owner = policy["owner"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    if policy["policy"] == "keep" && policy.get("expires").is_none() {
        return Err(format!(
            "artifact marker says keep (owner {owner}): {}",
            path_text(path)
        ));
    }
    let expires = policy["expires"].as_str().ok_or_else(invalid)?;
    let end = date(&policy["expires"])?;
    if policy["policy"] != "temporary" || end <= created {
        return Err(invalid());
    }
    if end as f64 > now() {
        return Err(format!(
            "artifact marker owned by {owner} until {expires}: {}",
            path_text(path)
        ));
    }
    if crate::activity::owner_running(owner)
        .map_err(|e| format!("artifact marker owner check incomplete, protecting: {e}"))?
    {
        return Err(format!(
            "artifact marker owner {owner} is running: {}",
            path_text(path)
        ));
    }
    Ok(())
}

pub fn check_entry(path: &Path, name: &str, m: &Metadata, bridge: bool) -> Result<(), String> {
    let agent = AGENTS.iter().any(|(folder, _)| *folder == name);
    if bridge && (agent || name == LEASE || name == ".obsidian" || name.ends_with(ARTIFACT)) {
        return Err("requires controller marker checks".into());
    }
    if name == LEASE {
        lease(path)?;
    }
    if name.ends_with(ARTIFACT) {
        artifact(path)?;
    }
    if name == ".obsidian" {
        return Err(format!("protected location: {}", path_text(path)));
    }
    if agent {
        agent_dir(path, name, m)?;
    }
    Ok(())
}

pub fn ancestors(path: &Path, leases: &[(PathBuf, String)]) -> Result<(), String> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path == home()
        || path
            .components()
            .any(|p| p == std::path::Component::ParentDir)
    {
        return Err("invalid cleanup root".into());
    }
    if let Some((_, why)) = leases.iter().find(|(p, _)| overlap(path, p)) {
        return Err(why.clone());
    }
    for part in path.ancestors() {
        let meta = part.symlink_metadata().map_err(|e| e.to_string())?;
        if linked(&meta) || exists(&part.join(".keep-local")) {
            return Err(format!(
                ".keep-local or symlink ancestor: {}",
                path_text(part)
            ));
        }
        if !meta.is_dir() {
            continue;
        }
        let file_marker = path
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase() + ARTIFACT);
        for entry in fs::read_dir(part).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().to_lowercase();
            let sibling = path.parent() == Some(part) && file_marker.as_deref() == Some(&name);
            if !sibling && (!name.starts_with('.') || name.ends_with(ARTIFACT) && name != ARTIFACT)
            {
                continue;
            }
            if (part == home() || part.parent().is_none()) && AGENTS.iter().any(|(s, _)| *s == name)
            {
                continue;
            }
            check_entry(
                &entry.path(),
                &name,
                &entry.metadata().map_err(|e| e.to_string())?,
                false,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_utc() {
        assert!(timestamp("2024-02-29T23:59:59Z").is_ok());
        for s in [
            "0000-01-01T00:00:00Z",
            "2023-02-29T23:59:59Z",
            "2025-12-25T00:00:60Z",
            "2025-12-25T01:02:03+00:00",
            "",
        ] {
            assert!(timestamp(s).is_err());
        }
    }
}
