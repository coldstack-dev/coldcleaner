use super::*;
use std::io::ErrorKind;

fn state(path: &Path, name: &str) -> Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(m) if linked(&m) => Err(format!("symlink in {name} state: {}", path_text(path))),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn items(dir: &Path) -> Result<impl Iterator<Item = Result<PathBuf>>> {
    Ok(fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.path()).map_err(|e| e.to_string())))
}

fn jsonc(raw: &str) -> Result<Value> {
    let mut text = String::with_capacity(raw.len());
    let mut chars = raw.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                text.push(c);
                loop {
                    let next = chars.next().ok_or("unterminated string in JSONC")?;
                    text.push(next);
                    if next == '"' {
                        break;
                    }
                    if next == '\\' {
                        text.push(chars.next().ok_or("unterminated string in JSONC")?);
                    }
                }
            }
            '/' if chars.next_if_eq(&'/').is_some() => {
                for ch in chars.by_ref() {
                    if matches!(ch, '\r' | '\n') {
                        text.push(ch);
                        break;
                    }
                }
            }
            '/' if chars.next_if_eq(&'*').is_some() => {
                loop {
                    let ch = chars.next().ok_or("unterminated block comment in JSONC")?;
                    if ch == '*' && chars.next_if_eq(&'/').is_some() {
                        break;
                    }
                }
                text.push(' ');
            }
            ']' | '}' => {
                if let Some(before) = text.trim_end().strip_suffix(',')
                    && !before.trim_end().ends_with(['[', '{', ','])
                {
                    text.truncate(before.len());
                }
                text.push(c);
            }
            _ => text.push(c),
        }
    }
    checked(&text)
}

fn value<'a>(data: &'a Value, key: &str) -> Option<&'a Value> {
    data.get(key).filter(|v| !v.is_null())
}

fn field<'a>(data: &'a Value, error: &str) -> Result<&'a str> {
    data.as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| error.to_owned())
}

impl Sessions {
    fn workspace_ref(
        &mut self,
        name: &'static str,
        raw: &str,
        updated: Option<f64>,
    ) -> Result<bool> {
        let Some(path) = decode_path(raw)? else {
            return Ok(false);
        };
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("code-workspace"))
        {
            self.workspace_members(name, &path, updated)?;
        }
        self.remember(name, path, updated);
        Ok(true)
    }

    fn workspace_members(
        &mut self,
        name: &'static str,
        file: &Path,
        updated: Option<f64>,
    ) -> Result<()> {
        let label = format!("{name} workspace file {}", path_text(file));
        let Some(meta) = state(file, name)? else {
            if updated.is_some() {
                return Ok(());
            }
            return Err(format!(
                "unreadable {label}: [Errno 2] No such file or directory: {}",
                repr_string(file.as_os_str())
            ));
        };
        if !meta.is_file() {
            return Err(format!("unreadable {label}: not a regular file"));
        }
        let data = read_bounded(file, 128 * 1024 * 1024)
            .and_then(|raw| jsonc(&raw))
            .map_err(|e| format!("unreadable {label}: {e}"))?;
        if !data.is_object() {
            return Err(format!("malformed {label}: expected JSON object"));
        }
        let folders = data["folders"]
            .as_array()
            .ok_or_else(|| format!("malformed {label}: missing folders list"))?;
        for folder in folders {
            if let Some(uri) = value(folder, "uri") {
                self.add(
                    name,
                    uri.as_str()
                        .ok_or_else(|| format!("malformed folder uri in {label}"))?,
                    updated,
                )?;
            } else if let Some(member) = value(folder, "path") {
                let member = member
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("malformed folder path in {label}"))?;
                if member.contains("://") {
                    self.add(name, member, updated)?;
                } else {
                    let joined = file
                        .parent()
                        .ok_or("missing workspace parent")?
                        .join(member);
                    let mut normalized = PathBuf::new();
                    for part in joined.components() {
                        if part == std::path::Component::ParentDir {
                            normalized.pop();
                        } else {
                            normalized.push(part);
                        }
                    }
                    self.remember(name, normalized, updated);
                }
            } else {
                return Err(format!("malformed folder entry in {label}"));
            }
        }
        Ok(())
    }

    fn window(&mut self, name: &'static str, window: &Value, updated: Option<f64>) -> Result<()> {
        for key in [
            "folder",
            "folderUri",
            "workspace",
            "workspaceUri",
            "configURIPath",
            "workspaceIdentifier",
        ] {
            let Some(v) = value(window, key) else {
                continue;
            };
            let error = format!("malformed {name} window field {key}");
            if key == "workspaceIdentifier" || key == "workspace" && v.is_object() {
                if !v.is_object() {
                    return Err(format!("{error}: expected object"));
                }
                let mut seen = false;
                for k in ["configURIPath", "configPath"] {
                    if let Some(item) = value(v, k) {
                        self.workspace_ref(name, field(item, &format!("{error}.{k}"))?, updated)?;
                        seen = true;
                    }
                }
                if !seen {
                    return Err(format!("{error}: missing configPath"));
                }
            } else {
                self.workspace_ref(name, field(v, &format!("{error}: empty string"))?, updated)?;
            }
        }
        Ok(())
    }

    fn windows(&mut self, name: &'static str, file: &Path, updated: f64) -> Result<()> {
        let err = format!("malformed {name} storage.json");
        let data = read_bounded(file, 128 * 1024 * 1024)
            .and_then(|raw| checked(&raw))
            .map_err(|e| format!("unreadable {name} storage.json: {e}"))?;
        if !data.is_object() {
            return Err(err);
        }
        let Some(windows) = value(&data, "windowsState") else {
            return Ok(());
        };
        if !windows.is_object() {
            return Err(format!("{err}: windowsState must be an object"));
        }
        if let Some(open) = value(windows, "openedWindows") {
            for row in open
                .as_array()
                .ok_or_else(|| format!("{err}: openedWindows must be a list"))?
            {
                if !row.is_object() {
                    return Err(format!("{err}: openedWindows entry must be an object"));
                }
                self.window(name, row, None)?;
            }
        }
        if let Some(last) = value(windows, "lastActiveWindow") {
            if !last.is_object() {
                return Err(format!("{err}: lastActiveWindow must be an object"));
            }
            self.window(name, last, Some(updated))?;
        }
        Ok(())
    }

    fn workspace_entry(&mut self, name: &'static str, entry: &Path) -> Result<()> {
        let file = entry.join("workspace.json");
        let info = state(&file, name)?;
        let mut newest = info.as_ref().map_or(0.0, mtime);
        let mut locked = false;
        for item in items(entry)? {
            let path = item?;
            let base = path.file_name().unwrap();
            if base.as_encoded_bytes().ends_with(b".lock") {
                locked = true;
            } else if base == "state.vscdb" || base == "state.vscdb-wal" {
                match path.symlink_metadata() {
                    Ok(m) => newest = newest.max(mtime(&m)),
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        let place = path_text(entry);
        let Some(info) = info else {
            if locked {
                return Err(format!(
                    "locked {name} workspaceStorage entry missing workspace.json: {place}"
                ));
            }
            return Ok(());
        };
        if !info.is_file() {
            return Err(format!(
                "{name} workspace.json is not a regular file: {}",
                path_text(&file)
            ));
        }
        let data = read_bounded(&file, 128 * 1024 * 1024)
            .and_then(|raw| checked(&raw))
            .map_err(|e| format!("unreadable {name} workspace.json in {place}: {e}"))?;
        if !data.is_object() {
            return Err(format!("malformed {name} workspace.json in {place}"));
        }
        let mut found = false;
        let updated = (!locked).then_some(newest);
        for k in ["folder", "workspace", "configuration"] {
            let Some(v) = value(&data, k) else { continue };
            let error = format!("malformed {name} workspace.json field {k}");
            if v.is_object() {
                let mut seen = false;
                for sub in ["configURIPath", "configPath", "fsPath"] {
                    if let Some(item) = value(v, sub) {
                        found |= self.workspace_ref(
                            name,
                            field(item, &format!("{error}.{sub} in {place}"))?,
                            updated,
                        )?;
                        seen = true;
                    }
                }
                if !seen {
                    return Err(format!("{error} in {place}"));
                }
            } else {
                found |=
                    self.workspace_ref(name, field(v, &format!("{error} in {place}"))?, updated)?;
            }
        }
        if locked && !found {
            return Err(format!(
                "locked {name} workspace.json has no resolvable workspace reference in {place}"
            ));
        }
        Ok(())
    }

    pub(super) fn editor(&mut self, name: &'static str, user: &Path) -> Result<bool> {
        let Some(meta) = state(user, name)? else {
            return Ok(false);
        };
        if !meta.is_dir() {
            return Err(format!(
                "{name} user directory is not a directory: {}",
                path_text(user)
            ));
        }
        for sub in ["globalStorage", "workspaceStorage"] {
            let root = user.join(sub);
            let Some(m) = state(&root, name)? else {
                continue;
            };
            if !m.is_dir() {
                return Err(format!(
                    "{name} {sub} is not a directory: {}",
                    path_text(&root)
                ));
            }
            if sub == "globalStorage" {
                let file = root.join("storage.json");
                if let Some(info) = state(&file, name)? {
                    if !info.is_file() {
                        return Err(format!(
                            "{name} storage.json is not a regular file: {}",
                            path_text(&file)
                        ));
                    }
                    self.windows(name, &file, mtime(&info))?;
                }
            } else {
                for p in items(&root)? {
                    let entry = p?;
                    if state(&entry, name)?.is_some_and(|m| m.is_dir()) {
                        self.workspace_entry(name, &entry)?;
                    }
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_retains_quoted_comments_and_refuses_broken_lists() {
        assert_eq!(
            jsonc(
                r#"{ "folders": [ { "uri": "file:///a\"/*b*/", }, // member
                    ], }"#
            )
            .unwrap(),
            json!({"folders":[{"uri":"file:///a\"/*b*/"}]})
        );
        for invalid in ["[,]", "[1,,]", "{/*", "[\"abc", "[1/* */2]"] {
            assert!(jsonc(invalid).is_err(), "{invalid}");
        }
    }
}
