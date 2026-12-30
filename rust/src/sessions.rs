use crate::{json::checked, platform::*};
use rusqlite::{Connection, OpenFlags, OptionalExtension, types::ValueRef};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

mod workspace;

type Result<T> = std::result::Result<T, String>;

struct Reference {
    agent: &'static str,
    path: PathBuf,
    updated: Option<f64>,
}

#[derive(Default)]
pub struct Sessions {
    pub notes: Vec<String>,
    pub blocked: Vec<String>,
    entries: BTreeMap<PathBuf, Vec<Reference>>,
}

fn date(value: &Value) -> Result<Option<f64>> {
    if value.is_null() || value == "" {
        return Ok(None);
    }
    if let Some(n) = value.as_f64().filter(|n| n.is_finite() && *n >= 0.0) {
        return Ok(Some(if n >= 1e11 { n / 1000.0 } else { n }));
    }
    let mut s = value
        .as_str()
        .ok_or("invalid timestamp")?
        .trim()
        .replace(' ', "T");
    if s.starts_with("0001-01-01T00:00:00") {
        return Ok(Some(0.0));
    }
    if !s.is_ascii() || s.len() < 19 {
        return Err("invalid timestamp".into());
    }
    if !s[19..].contains(['Z', '+', '-']) {
        s.push('Z');
    }
    if s.len() >= 24 && matches!(s.as_bytes()[s.len() - 5], b'+' | b'-') {
        s.insert(s.len() - 2, ':');
    }
    OffsetDateTime::parse(&s, &Rfc3339)
        .map(|dt| Some(dt.unix_timestamp() as f64))
        .map_err(|e| e.to_string())
}

fn decode_path(raw: &str) -> Result<Option<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("file://"))
    {
        let mut uri = trimmed[7..].split(['?', '#']).next().unwrap();
        if uri
            .get(..10)
            .is_some_and(|s| s.eq_ignore_ascii_case("localhost/"))
        {
            uri = &uri[9..];
        }
        if !uri.starts_with('/') {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        let mut tail = uri.as_bytes();
        while let Some((&ch, next)) = tail.split_first() {
            if ch == b'%' {
                let code = next
                    .get(..2)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .ok_or("invalid file URI")?;
                bytes.push(u8::from_str_radix(code, 16).map_err(|e| e.to_string())?);
                tail = &next[2..];
            } else {
                bytes.push(ch);
                tail = next;
            }
        }
        if cfg!(windows) && bytes.get(2) == Some(&b':') {
            bytes.remove(0);
        }
        let path = PathBuf::from(os_string(bytes)?);
        if !path.is_absolute() {
            return Err("unexpected relative workspace path".into());
        }
        return Ok(Some(path));
    }
    if raw.contains("://") {
        return Ok(None);
    }
    if !Path::new(raw).is_absolute() {
        return Err(format!(
            "non-absolute workspace path: {}",
            repr_string(raw.as_ref())
        ));
    }
    Ok(Some(PathBuf::from(raw)))
}

fn database(path: &Path, read: impl FnOnce(&Connection) -> Result<()>) -> Result<()> {
    unlinked(path)?;
    let info = path.symlink_metadata().map_err(|e| e.to_string())?;
    if !info.is_file() || hardlinked(&info) {
        return Err("agent database is not a regular unlinked file".into());
    }
    let suffix = |s: &str| {
        let mut p = path.as_os_str().to_os_string();
        p.push(s);
        PathBuf::from(p)
    };
    let wal = suffix("-wal");
    let shm = suffix("-shm");
    let journal = suffix("-journal");
    let idle = !exists(&wal);
    if exists(&journal) {
        return Err("agent database has a rollback journal".into());
    }
    if !idle {
        for p in [&wal, &shm] {
            let m = p
                .symlink_metadata()
                .map_err(|_| "agent database WAL has no shared memory file")?;
            if linked(&m) || hardlinked(&m) || !m.is_file() {
                return Err("unsafe agent database sidecar".into());
            }
        }
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let encoded = path
        .to_str()
        .ok_or("invalid SQLite filename")?
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    let uri = format!(
        "file:{encoded}?mode=ro{}",
        if idle { "&immutable=1" } else { "" }
    );
    let db = Connection::open_with_flags(uri, flags).map_err(|e| e.to_string())?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|e| e.to_string())?;
    read(&db)?;
    drop(db);
    if idle
        && (exists(&wal)
            || exists(&journal)
            || stamp(&info) != stamp(&path.symlink_metadata().map_err(|e| e.to_string())?))
    {
        return Err("agent database changed during inventory".into());
    }
    Ok(())
}

fn active(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "running"
            | "active"
            | "waiting"
            | "in_progress"
            | "busy"
            | "working"
            | "streaming"
            | "cascade_run_status_running"
            | "cascade_run_status_waiting_for_user"
            | "cascade_run_status_pending"
    )
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(items) => !items.is_empty(),
    }
}

impl Sessions {
    fn add(&mut self, agent: &'static str, raw: &str, updated: Option<f64>) -> Result<()> {
        if let Some(path) = decode_path(raw)? {
            self.remember(agent, path, updated);
        }
        Ok(())
    }

    fn remember(&mut self, agent: &'static str, path: PathBuf, updated: Option<f64>) {
        let key = path.canonicalize().unwrap_or_else(|_| path.clone());
        #[cfg(windows)]
        let key = windows_key(&key);
        if key == home() || key.parent().is_none() {
            return;
        }
        let refs = self.entries.entry(key).or_default();
        if let Some(item) = refs.iter_mut().find(|r| r.agent == agent && r.path == path) {
            item.updated = item.updated.zip(updated).map(|(a, b)| a.max(b));
        } else {
            refs.push(Reference {
                agent,
                path,
                updated,
            });
        }
    }

    pub fn check(&self, path: &Path, days: f64, broad: &[PathBuf]) -> Result<()> {
        if !self.blocked.is_empty() {
            return Err(self.blocked.join("; "));
        }
        let cutoff = now() - days * 86400.0;
        #[cfg(windows)]
        let path = windows_key(path);
        #[cfg(windows)]
        let path = path.as_path();
        let ancestors = path
            .ancestors()
            .filter_map(|key| self.entries.get_key_value(key));
        let descendants = self
            .entries
            .range::<Path, _>((std::ops::Bound::Excluded(path), std::ops::Bound::Unbounded))
            .take_while(|(key, _)| key.starts_with(path));
        for (key, refs) in ancestors.chain(descendants) {
            for item in refs {
                if item.updated.is_some_and(|t| {
                    t <= cutoff || key != path && path.starts_with(key) && broad.contains(key)
                }) {
                    continue;
                }
                return Err(format!(
                    "{} thread uses {}",
                    item.agent,
                    path_text(&item.path)
                ));
            }
        }
        Ok(())
    }

    fn t3(&mut self) -> Result<bool> {
        let root = home().join(".t3/userdata");
        if !exists(&root) {
            return Ok(false);
        }
        database(&root.join("statev2.sqlite"), |db| {
            let mut stmt=db.prepare("SELECT t.payload_json, t.archived_at, EXISTS (SELECT 1 FROM orchestration_v2_projection_runs r WHERE r.thread_id=t.thread_id AND r.status IN ('running','waiting')) FROM orchestration_v2_projection_threads t WHERE t.deleted_at IS NULL").map_err(|e|e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        !matches!(r.get_ref(1)?, ValueRef::Null),
                        r.get::<_, bool>(2)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (raw, archived, running) = r.map_err(|e| e.to_string())?;
                let row = checked(&raw)?;
                if !row.is_object() {
                    return Err("invalid thread payload".into());
                }
                let settled = row["settledOverride"] == "settled"
                    || (row["settledOverride"].is_null()
                        && row["settledAt"].as_str().unwrap_or("")
                            > row["unsettledAt"].as_str().unwrap_or(""));
                let path = row["worktreePath"].as_str().unwrap_or("");
                let agent = Path::new(path).starts_with(home())
                    && Path::new(path).components().any(|c| {
                        matches!(
                            c.as_os_str().to_str(),
                            Some(
                                "worktrees" | ".worktrees" | "workspaces" | "worktree" | "scratch"
                            )
                        )
                    });
                if running
                    || !row["pinnedAt"].is_null()
                    || !row["pinOrderKey"].is_null()
                    || !settled && (row["archivedAt"].is_null() && !archived || agent)
                {
                    if !path.is_empty(){self.add("T3",path,None)?;}
                    else if let Some(id)=row["projectId"].as_str()
                        && let Some(p)=db.query_row("SELECT workspace_root FROM projection_projects WHERE project_id=?1",[id],|r|r.get::<_,String>(0)).optional().map_err(|e|e.to_string())? {
                            self.add("T3",&p,None)?;
                        }
                }
            }
            Ok(())
        })?;
        Ok(true)
    }

    fn codex(&mut self) -> Result<bool> {
        let dir = home().join(".codex");
        if !exists(&dir) {
            return Ok(false);
        }
        unlinked(&dir)?;
        let mut databases = BTreeMap::new();
        for item in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = item.map_err(|e| e.to_string())?.path();
            if let Some(n) = path
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_prefix("state_"))
                .and_then(|s| s.strip_suffix(".sqlite"))
            {
                databases.insert(n.parse::<u64>().map_err(|e| e.to_string())?, path);
            }
        }
        let db = databases
            .last_key_value()
            .ok_or_else(|| format!("no state_*.sqlite in {}", path_text(&dir)))?
            .1;
        database(db, |db| {
            let mut stmt = db
                .prepare("SELECT cwd,MAX(updated_at) FROM threads WHERE archived=0 GROUP BY cwd")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| e.to_string())?;
            for row in rows {
                let (cwd, updated) = row.map_err(|e| e.to_string())?;
                self.add("Codex", &cwd, Some(updated as f64))?;
            }
            Ok(())
        })?;
        Ok(true)
    }

    fn claude_record(&mut self, value: &Value, updated: f64) -> Result<()> {
        if let Some(map) = value.as_object() {
            for (key, item) in map {
                if key == "cwd" {
                    if let Some(path) = item.as_str() {
                        self.add("Claude Code", path, Some(updated))?;
                    } else if !item.is_object() {
                        return Err("unexpected cwd".into());
                    }
                } else {
                    self.claude_record(item, updated)?;
                }
            }
        }
        for child in value.as_array().into_iter().flatten() {
            self.claude_record(child, updated)?;
        }
        Ok(())
    }

    fn record(&mut self, name: &'static str, row: &Value, default: Option<f64>) -> Result<()> {
        if let Some(rows) = row.as_array() {
            for item in rows.iter().filter(|v| v.is_object()) {
                self.record(name, item, default)?;
            }
            return Ok(());
        }
        if !row.is_object() {
            return Err("expected JSON object or list".into());
        }
        if truthy(&row["killed"])
            || row["archived"] == true
            || truthy(&row["time_archived"])
            || truthy(&row["time"]["archived"])
        {
            return Ok(());
        }
        let status = row["status"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| row["state"].as_str())
            .unwrap_or("");
        let busy = active(status)
            || ["active", "running", "not_fully_idle"]
                .iter()
                .any(|key| truthy(&row[key]));
        let updated = if busy || default.is_none() {
            None
        } else {
            let ts = [
                "updated_at",
                "updatedAt",
                "last_modified_time",
                "lastModifiedTime",
                "time_updated",
            ]
            .iter()
            .map(|key| &row[key])
            .find(|v| !v.is_null())
            .unwrap_or(&Value::Null);
            match date(ts)? {
                Some(t) => Some(t),
                None => date(&row["time"]["updated"])?.or(default),
            }
        };
        for k in [
            "cwd",
            "workspace",
            "workspacePath",
            "workspace_path",
            "folder",
            "folderUri",
            "directory",
            "projectPath",
            "project_path",
            "worktree",
            "worktreePath",
            "configURIPath",
        ] {
            if !row[k].is_null() {
                self.add(
                    name,
                    row[k]
                        .as_str()
                        .ok_or_else(|| format!("unexpected {k} type"))?,
                    updated,
                )?;
            }
        }
        for k in ["workspace_uris", "workspaceUris", "workspaces"] {
            let mut value = &row[k];
            if value.is_null() {
                continue;
            }
            let parsed;
            if let Some(raw) = value.as_str().filter(|s| !s.trim().is_empty()) {
                if raw.trim_start().starts_with('[') {
                    parsed = checked(raw)?;
                    value = &parsed;
                } else {
                    self.add(name, raw, updated)?;
                    continue;
                }
            }
            for item in value
                .as_array()
                .ok_or_else(|| format!("unexpected {k} type"))?
            {
                if let Some(raw) = item.as_str() {
                    self.add(name, raw, updated)?;
                } else {
                    for key in ["folder", "path", "uri", "workspace"] {
                        if let Some(raw) = item[key].as_str() {
                            self.add(name, raw, updated)?;
                        }
                    }
                }
            }
        }
        if row["sessions"].is_array() {
            self.record(name, &row["sessions"], default)?;
        }
        Ok(())
    }

    fn files(&mut self, name: &'static str, root: &Path) -> Result<bool> {
        if !exists(root) {
            return Ok(false);
        }
        unlinked(root)?;
        let projects = name == "Cursor" && root.ends_with("projects");
        let mut pending = vec![root.to_owned()];
        while let Some(path) = pending.pop() {
            let m = path.symlink_metadata().map_err(|e| e.to_string())?;
            if linked(&m) {
                return Err(format!("symlink in {name} sessions: {}", path_text(&path)));
            }
            if m.is_dir() {
                for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
                    pending.push(entry.map_err(|e| e.to_string())?.path());
                }
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if projects
                && ext == "json"
                && !matches!(
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .as_str(),
                    "project.json" | "session.json" | "active-session.json"
                )
            {
                continue;
            }
            if ext == "jsonl" {
                let file = regular(&path, false).map_err(|e| e.to_string())?;
                for line in BufReader::new(file).lines() {
                    let line = line.map_err(|e| e.to_string())?;
                    if line.trim().trim_matches('\0').is_empty() {
                        continue;
                    }
                    let data = checked(&line)?;
                    if name == "Claude Code" {
                        self.claude_record(&data, mtime(&m))?;
                    } else {
                        self.record(name, &data, Some(mtime(&m)))?;
                    }
                }
            } else if name != "Claude Code" && matches!(ext.as_str(), "json" | "lock") {
                let raw = read_bounded(&path, 128 * 1024 * 1024)?;
                if ext == "lock" && !raw.trim().starts_with(['{', '[']) {
                    for line in raw.lines().map(str::trim).filter(|s| {
                        Path::new(s).is_absolute()
                            || s.get(..7)
                                .is_some_and(|v| v.eq_ignore_ascii_case("file://"))
                    }) {
                        self.add(name, line, None)?;
                    }
                } else {
                    self.record(name, &checked(&raw)?, (ext != "lock").then(|| mtime(&m)))?;
                }
            }
        }
        Ok(true)
    }

    fn agent_db(&mut self, name: &'static str, path: &Path) -> Result<()> {
        database(path, |db| {
            let tables = if name == "OpenCode" {
                &[
                    "session",
                    "session_v2",
                    "workspace",
                    "project",
                    "project_directory",
                ][..]
            } else {
                &["conversation_summaries"][..]
            };
            let mut queried = false;
            for &table in tables {
                let mut schema=db.prepare("SELECT name FROM pragma_table_info(?1) WHERE EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)").map_err(|e|e.to_string())?;
                let columns = schema
                    .query_map([table], |row| row.get::<_, String>(0))
                    .map_err(|e| e.to_string())?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(|e| e.to_string())?;
                if columns.is_empty() {
                    continue;
                }
                let has = |key: &str| columns.iter().any(|c| c == key);
                let candidates: &[&str] = match table {
                    "session" | "session_v2" => &["directory", "cwd", "worktree"],
                    "workspace" => &["directory", "worktree", "root"],
                    "project" => &["worktree", "directory"],
                    "project_directory" => &["directory"],
                    _ => &["workspace_uris"],
                };
                let mut paths: Vec<_> = candidates.iter().copied().filter(|k| has(k)).collect();
                if name == "OpenCode" && paths.is_empty() && has("path") {
                    paths.push("path");
                }
                if paths.is_empty() && table.starts_with("session") {
                    return Err(format!(
                        "unexpected OpenCode {table} schema: missing path column"
                    ));
                }
                if paths.is_empty() && !(table == "project" && has("sandboxes")) {
                    continue;
                }
                let mut selected = paths.clone();
                if name == "Antigravity" {
                    selected.extend(["last_modified_time", "status", "not_fully_idle", "killed"]);
                    if selected.iter().any(|k| !has(k)) {
                        return Err("unexpected Antigravity database schema".into());
                    }
                } else {
                    if table == "project" && has("sandboxes") {
                        selected.push("sandboxes");
                    }
                    if table == "workspace" && has("time_used") {
                        selected.push("time_used");
                    }
                    selected.extend(
                        ["time_updated", "updated_at", "time_created", "created_at"]
                            .into_iter()
                            .filter(|k| has(k)),
                    );
                    if table != "project_directory" {
                        selected.extend(
                            ["time_archived", "archived_at", "archived"]
                                .into_iter()
                                .filter(|k| has(k)),
                        );
                    }
                    if table.starts_with("session") {
                        selected.extend(["status", "state"].into_iter().filter(|k| has(k)));
                    }
                }
                let fields = selected
                    .iter()
                    .map(|key| format!("\"{key}\""))
                    .collect::<Vec<_>>()
                    .join(",");
                let mut stmt = db
                    .prepare(&format!("SELECT {fields} FROM \"{table}\""))
                    .map_err(|e| e.to_string())?;
                queried = true;
                let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
                while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                    let mut row = json!({});
                    for (i, &key) in selected.iter().enumerate() {
                        row[key] = match r.get_ref(i).map_err(|e| e.to_string())? {
                            ValueRef::Null => Value::Null,
                            ValueRef::Integer(n) => json!(n),
                            ValueRef::Real(n) if n.is_finite() => json!(n),
                            ValueRef::Text(b) => {
                                json!(std::str::from_utf8(b).map_err(|e| e.to_string())?)
                            }
                            _ => return Err(format!("unexpected {name} {table}.{key} type")),
                        };
                    }
                    if name == "Antigravity" {
                        self.antigravity(&row)?;
                    } else {
                        self.opencode(table, &paths, &row)?;
                    }
                }
            }
            if !queried {
                return Err(if name == "OpenCode" {
                    "unexpected OpenCode database schema: no readable session or workspace tables"
                        .into()
                } else {
                    "unexpected Antigravity database schema".into()
                });
            }
            Ok(())
        })
    }

    fn opencode(&mut self, table: &str, paths: &[&str], row: &Value) -> Result<()> {
        if ["time_archived", "archived_at", "archived"]
            .iter()
            .any(|key| truthy(&row[key]))
        {
            return Ok(());
        }
        let busy = ["status", "state"]
            .iter()
            .any(|key| row[key].as_str().is_some_and(active));
        let updated = if busy {
            None
        } else {
            let timestamp = [
                "time_used",
                "time_updated",
                "updated_at",
                "time_created",
                "created_at",
            ]
            .iter()
            .map(|key| &row[key])
            .find(|v| !v.is_null())
            .unwrap_or(&Value::Null);
            date(timestamp)?
        };
        for &key in paths {
            if !row[key].is_null() {
                let path = row[key]
                    .as_str()
                    .ok_or_else(|| format!("unexpected OpenCode {table}.{key} type"))?;
                self.add("OpenCode", path, updated)?;
            }
        }
        if !row["sandboxes"].is_null() {
            let raw = row["sandboxes"]
                .as_str()
                .ok_or("unexpected OpenCode project.sandboxes type")?
                .trim();
            if !raw.is_empty() {
                let list = checked(raw)
                    .map_err(|e| format!("invalid OpenCode project.sandboxes JSON: {e}"))?;
                self.add_paths(
                    "OpenCode",
                    &list,
                    updated,
                    "unexpected OpenCode project.sandboxes value",
                )?;
            }
        }
        Ok(())
    }

    fn add_paths(
        &mut self,
        name: &'static str,
        paths: &Value,
        updated: Option<f64>,
        error: &str,
    ) -> Result<()> {
        for item in paths.as_array().ok_or(error)? {
            self.add(name, item.as_str().ok_or(error)?, updated)?;
        }
        Ok(())
    }

    fn antigravity(&mut self, row: &Value) -> Result<()> {
        if truthy(&row["killed"]) {
            return Ok(());
        }
        let paths = row["workspace_uris"]
            .as_str()
            .ok_or("unexpected Antigravity workspace_uris type")?
            .trim();
        if paths.is_empty() {
            return Ok(());
        }
        let status = match &row["status"] {
            Value::String(s) => s.trim().to_ascii_lowercase(),
            v if !truthy(v) => String::new(),
            v => v.to_string(),
        };
        let idle = matches!(
            status.as_str(),
            "" | "idle"
                | "done"
                | "completed"
                | "cancelled"
                | "canceled"
                | "error"
                | "failed"
                | "stopped"
                | "archived"
                | "cascade_run_status_idle"
                | "cascade_run_status_done"
                | "cascade_run_status_completed"
                | "cascade_run_status_cancelled"
                | "cascade_run_status_error"
        );
        let updated = if idle && !truthy(&row["not_fully_idle"]) {
            date(&row["last_modified_time"])?
        } else {
            None
        };
        let list = if paths.starts_with('[') {
            checked(paths)?
        } else {
            json!([paths])
        };
        if updated == Some(0.0)
            && list
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
        {
            return Ok(());
        }
        self.add_paths(
            "Antigravity",
            &list,
            updated,
            "unexpected Antigravity workspace_uris value",
        )
    }

    fn ide(&mut self, name: &'static str) -> Result<bool> {
        let mut roots = match name {
            "Cursor" => vec![home().join(".cursor")],
            "OpenCode" => vec![
                home().join(".local/share/opencode"),
                home().join(".opencode"),
            ],
            "Antigravity" => vec![
                home().join(".gemini/antigravity"),
                home().join(".antigravity"),
                home().join(".config/antigravity"),
            ],
            _ => vec![home().join(".codeium/windsurf"), home().join(".windsurf")],
        };
        let mut installed = false;
        if name == "OpenCode" {
            for key in ["XDG_DATA_HOME", "LOCALAPPDATA"] {
                if key == "LOCALAPPDATA" && !cfg!(windows) {
                    continue;
                }
                if let Some(p) = std::env::var_os(key)
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    && !roots.contains(&p.join("opencode"))
                {
                    roots.push(p.join("opencode"));
                }
            }
        } else {
            let mut config = if cfg!(windows) {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .into_iter()
                    .collect()
            } else if cfg!(target_os = "macos") {
                vec![home().join("Library/Application Support")]
            } else {
                vec![home().join(".config")]
            };
            if let Some(p) = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                if cfg!(target_os = "linux") && !config.contains(&p) {
                    config.push(p.clone());
                }
                if name == "Antigravity" && !roots.contains(&p.join("antigravity")) {
                    roots.push(p.join("antigravity"));
                }
            }
            for base in config {
                let user = base.join(name).join("User");
                installed |= self.editor(name, &user)?;
            }
        }
        if name == "Antigravity" {
            let providers = home().join(".t3/userdata/providers/antigravity");
            if exists(&providers) {
                unlinked(&providers)?;
                for item in fs::read_dir(providers).map_err(|e| e.to_string())? {
                    roots.push(
                        item.map_err(|e| e.to_string())?
                            .path()
                            .join("antigravity-acp"),
                    );
                }
            }
        }
        for root in roots {
            if !exists(&root) {
                continue;
            }
            unlinked(&root)?;
            installed = true;
            let files: &[&str] = match name {
                "Cursor" => &[
                    "ide_state.json",
                    "agent-state.json",
                    "sessions",
                    "chats",
                    "projects",
                ],
                "OpenCode" => &["sessions", "storage/session"],
                "Antigravity" => &["sessions"],
                _ => &["sessions", "cascade"],
            };
            for sub in files {
                self.files(name, &root.join(sub))?;
            }
            for item in fs::read_dir(&root).map_err(|e| e.to_string())? {
                let path = item.map_err(|e| e.to_string())?.path();
                if path
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("lock"))
                {
                    self.files(name, &path)?;
                }
            }
            let db = match name {
                "OpenCode" => Some("opencode.db"),
                "Antigravity" => Some("conversation_summaries.db"),
                _ => None,
            };
            if let Some(file) = db.map(|f| root.join(f)).filter(|p| exists(p)) {
                self.agent_db(name, &file)?;
            }
        }
        Ok(installed)
    }

    pub fn collect() -> Self {
        let mut state = Self::default();
        for name in [
            "T3",
            "Codex",
            "Claude Code",
            "Cursor",
            "OpenCode",
            "Antigravity",
            "Windsurf",
        ] {
            let result = match name {
                "T3" => state.t3(),
                "Codex" => state.codex(),
                "Claude Code" => state.files(name, &home().join(".claude/projects")),
                _ => state.ide(name),
            };
            match result {
                Ok(false) => state.notes.push(format!("{name} not installed")),
                Err(e) => state.blocked.push(format!(
                    "IN USE: {name} state unreadable, protecting every candidate: ValueError: {e}"
                )),
                _ => (),
            }
        }
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_session_holds_owner_and_children() {
        let mut s = Sessions::default();
        s.record(
            "Cursor",
            &json!({"active":true,"folder":"file:///work/a%20b"}),
            Some(0.0),
        )
        .unwrap();
        assert!(s.check(Path::new("/work/a b/src"), 0.0, &[]).is_err());
        assert!(s.check(Path::new("/work/a b2"), 0.0, &[]).is_ok());
    }
    #[test]
    fn archived_and_stale_sessions_expire() {
        let mut s = Sessions::default();
        s.record(
            "Cursor",
            &json!([{"cwd":"/old","updated_at":1},{"cwd":"/new","archived":true}]),
            Some(now()),
        )
        .unwrap();
        assert!(s.check(Path::new("/old"), 1.0, &[]).is_ok());
        assert!(s.check(Path::new("/new"), 1.0, &[]).is_ok());
    }
    #[test]
    fn more_specific_references_and_first_registered_agent_win() {
        let mut s = Sessions::default();
        s.add("Cursor", "/workspace/parent", None).unwrap();
        s.add("OpenCode", "/workspace/parent/a", None).unwrap();
        s.add("Antigravity", "/workspace/parent/a", Some(0.0))
            .unwrap();
        s.add("Antigravity", "/workspace/parent/a", None).unwrap();
        assert_eq!(
            s.check(Path::new("/workspace/parent/a"), 7.0, &[]),
            Err("OpenCode thread uses /workspace/parent/a".into())
        );
        assert_eq!(
            s.check(Path::new("/workspace"), 7.0, &[]),
            Err("Cursor thread uses /workspace/parent".into())
        );
        assert!(s.check(Path::new("/workspace2"), 7.0, &[]).is_ok());
    }
    #[test]
    fn suspicious_uri_and_time_fail_closed() {
        assert!(decode_path("file:///app/%00").is_err());
        assert!(date(&json!(true)).is_err());
        assert_eq!(date(&json!(1620000000000u64)).unwrap(), Some(1620000000.0));
    }
}
