use serde_json::Value;
#[cfg(unix)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fmt::Write;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::{
    ffi::{OsStrExt, OsStringExt},
    fs::{MetadataExt, OpenOptionsExt},
};

pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_default()
}

pub fn expand_user(s: &str) -> PathBuf {
    #[cfg(windows)]
    if let Some(tail) = s.strip_prefix('%')
        && let Some((key, rest)) = tail.split_once('%')
        && let Some(root) = std::env::var_os(key)
    {
        return PathBuf::from(root).join(rest.trim_start_matches(['\\', '/']));
    }
    if s == "~" {
        home()
    } else if let Some(rest) = s.strip_prefix("~/") {
        home().join(rest.trim_start_matches('/'))
    } else {
        PathBuf::from(s)
    }
}

pub fn expand(s: &str) -> PathBuf {
    expand_vars(expand_user(s))
}

#[cfg(not(unix))]
pub fn expand_vars(path: PathBuf) -> PathBuf {
    path
}

#[cfg(unix)]
pub fn expand_vars(path: PathBuf) -> PathBuf {
    let mut rest = path.as_os_str().as_bytes();
    if !rest.contains(&b'$') {
        return path;
    }
    let mut result = Vec::with_capacity(rest.len());
    while let Some(start) = rest.iter().position(|&c| c == b'$') {
        result.extend_from_slice(&rest[..start]);
        rest = &rest[start..];
        let (key, end) = if rest.get(1) == Some(&b'{') {
            let Some(close) = rest.iter().position(|&c| c == b'}') else {
                break;
            };
            (&rest[2..close], close + 1)
        } else {
            let len = rest[1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            (&rest[1..1 + len], 1 + len)
        };
        if !key.is_empty()
            && let Some(value) = std::env::var_os(OsStr::from_bytes(key))
        {
            result.extend_from_slice(value.as_bytes());
        } else {
            result.extend_from_slice(&rest[..end]);
        }
        rest = &rest[end..];
    }
    result.extend_from_slice(rest);
    OsString::from_vec(result).into()
}

pub fn os_string(bytes: Vec<u8>) -> Result<OsString, String> {
    if bytes.contains(&0) {
        return Err("NUL in path".into());
    }
    #[cfg(unix)]
    return Ok(OsString::from_vec(bytes));
    #[cfg(not(unix))]
    String::from_utf8(bytes)
        .map(OsString::from)
        .map_err(|e| e.to_string())
}

pub fn from_hex(s: &str) -> Result<PathBuf, String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err("invalid path".into());
    }
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    os_string(bytes).map(PathBuf::from)
}

// A NUL cannot occur in a path. Preserve undecodable bytes until JSON encoding.
pub fn path_text(path: &Path) -> String {
    if let Some(s) = path.to_str() {
        return s.to_owned();
    }
    let mut text = String::new();
    for chunk in path.as_os_str().as_encoded_bytes().utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            write!(text, "\0{byte:02x}").unwrap();
        }
    }
    text
}

pub fn glob_text(name: &OsStr) -> std::borrow::Cow<'_, str> {
    if let Some(s) = name.to_str() {
        return s.into();
    }
    // Each undecodable byte matches one '?'. Neither a filename nor a rule can contain NUL.
    let mut text = String::new();
    for chunk in name.as_encoded_bytes().utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(std::iter::repeat_n('\0', chunk.invalid().len()));
    }
    text.into()
}

pub fn name_order(a: &OsStr, b: &OsStr) -> std::cmp::Ordering {
    if let (Some(a), Some(b)) = (a.to_str(), b.to_str()) {
        return a.cmp(b);
    }
    // Python sorts undecodable bytes as U+DC80..U+DCFF (surrogateescape).
    fn points(s: &OsStr) -> impl Iterator<Item = u32> + '_ {
        s.as_encoded_bytes().utf8_chunks().flat_map(|chunk| {
            chunk
                .valid()
                .chars()
                .map(u32::from)
                .chain(chunk.invalid().iter().map(|b| 0xdc00 + u32::from(*b)))
        })
    }
    points(a).cmp(points(b))
}

pub fn output(value: &Value) -> String {
    let text = value.to_string();
    if !text.contains("\\u0000") {
        return text;
    }
    let mut result = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && chars
                .as_str()
                .strip_prefix("u0000")
                .and_then(|s| s.get(..2))
                .is_some_and(|s| u8::from_str_radix(s, 16).is_ok_and(|b| b >= 128))
        {
            result.push_str("\\udc");
            chars.nth(4);
        } else {
            result.push(c);
            if c == '\\' {
                result.extend(chars.next());
            }
        }
    }
    result
}

pub fn repr_string(s: &OsStr) -> String {
    let bytes = s.as_encoded_bytes();
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut result = String::from(quote);
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\n' => result.push_str("\\n"),
                '\r' => result.push_str("\\r"),
                '\t' => result.push_str("\\t"),
                c if c == quote || c == '\\' => {
                    result.push('\\');
                    result.push(c);
                }
                c if c.is_control() || c == '\u{a0}' => {
                    write!(result, "\\x{:02x}", u32::from(c)).unwrap()
                }
                c if c != ' ' && c.is_whitespace() => {
                    write!(result, "\\u{:04x}", u32::from(c)).unwrap()
                }
                c => result.push(c),
            }
        }
        for b in chunk.invalid() {
            write!(result, "\\udc{b:02x}").unwrap();
        }
    }
    result.push(quote);
    result
}

pub fn python_string(s: &OsStr, buf: &mut String) {
    buf.push('"');
    for chunk in s.as_encoded_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => buf.push_str("\\\""),
                '\\' => buf.push_str("\\\\"),
                '\n' => buf.push_str("\\n"),
                '\r' => buf.push_str("\\r"),
                '\t' => buf.push_str("\\t"),
                '\x08' => buf.push_str("\\b"),
                '\x0c' => buf.push_str("\\f"),
                ' '..='~' => buf.push(c),
                _ => {
                    for word in c.encode_utf16(&mut [0; 2]) {
                        write!(buf, "\\u{word:04x}").unwrap();
                    }
                }
            }
        }
        for byte in chunk.invalid() {
            write!(buf, "\\udc{byte:02x}").unwrap();
        }
    }
    buf.push('"');
}

pub fn quoted(s: &str) -> String {
    let mut buf = String::new();
    python_string(OsStr::new(s), &mut buf);
    buf
}

pub fn sha256(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn digest_reader(mut input: impl Read) -> io::Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut input, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

pub fn regular(path: &Path, writable: bool) -> io::Result<File> {
    let before = path.symlink_metadata()?;
    if !before.is_file() || linked(&before) {
        return Err(io::Error::other("not a regular file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(writable);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000);
    }
    let file = opts.open(path)?;
    let after = file.metadata()?;
    if !after.is_file() || linked(&after) || stamp(&before) != stamp(&after) {
        return Err(io::Error::other("file changed while opening"));
    }
    Ok(file)
}

pub fn read_bounded(path: &Path, max: u64) -> Result<String, String> {
    let f = regular(path, false).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err(format!("file is larger than {max} bytes"));
    }
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

pub fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 1024 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

pub fn unlinked(path: &Path) -> Result<(), String> {
    for part in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match part.symlink_metadata() {
            Ok(meta) if linked(&meta) => {
                return Err(format!("symlink ancestor: {}", path_text(part)));
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

pub fn exists(path: &Path) -> bool {
    !matches!(path.symlink_metadata(), Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory))
}

pub fn overlap(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    let (a, b) = (windows_key(a), windows_key(b));
    #[cfg(windows)]
    let (a, b) = (a.as_path(), b.as_path());
    a.starts_with(b) || b.starts_with(a)
}

#[cfg(windows)]
pub fn windows_key(path: &Path) -> PathBuf {
    let s = path_text(path).replace('/', "\\").to_lowercase();
    PathBuf::from(s.strip_prefix("\\\\?\\").unwrap_or(&s))
}

#[cfg(windows)]
pub fn identity(path: &Path, _: &Metadata) -> io::Result<((u64, u64), u64)> {
    crate::windows::identity(path)
}
#[cfg(unix)]
pub fn identity(_: &Path, m: &Metadata) -> io::Result<((u64, u64), u64)> {
    Ok((key(m), m.nlink()))
}

#[cfg(unix)]
pub fn key(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
#[cfg(not(unix))]
pub fn key(_: &Metadata) -> (u64, u64) {
    (0, 0)
}

pub fn hardlinked(m: &Metadata) -> bool {
    #[cfg(unix)]
    return m.nlink() > 1;
    #[cfg(not(unix))]
    {
        let _ = m;
        false
    }
}

#[cfg(unix)]
pub fn allocated(m: &Metadata) -> u64 {
    m.blocks() * 512
}
#[cfg(not(unix))]
pub fn allocated(m: &Metadata) -> u64 {
    m.len().div_ceil(512) * 512
}

#[cfg(unix)]
pub fn times(m: &Metadata) -> (i128, i128) {
    (
        m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
        m.ctime() as i128 * 1_000_000_000 + m.ctime_nsec() as i128,
    )
}
#[cfg(windows)]
pub fn times(m: &Metadata) -> (i128, i128) {
    use std::os::windows::fs::MetadataExt;
    let unix = |t: u64| (i128::from(t) - 116444736000000000) * 100;
    (unix(m.last_write_time()), unix(m.creation_time()))
}

pub fn stamp(m: &Metadata) -> ((u64, u64), u64, (i128, i128)) {
    (key(m), m.len(), times(m))
}

pub fn mtime(m: &Metadata) -> f64 {
    let ns = times(m).0;
    ns.div_euclid(1_000_000_000) as f64 + ns.rem_euclid(1_000_000_000) as f64 / 1e9
}

#[cfg(unix)]
pub fn security(m: &Metadata) -> Value {
    json!({"mode":m.mode() & 0o777,"uid":m.uid(),"gid":m.gid(),"mtime_ns":times(m).0})
}
#[cfg(not(unix))]
pub fn security(_: &Metadata) -> Value {
    Value::Null
}

#[cfg(unix)]
pub fn kind(m: &Metadata) -> u32 {
    m.mode() & 0o170000
}
#[cfg(not(unix))]
pub fn kind(m: &Metadata) -> u32 {
    if m.is_dir() { 0o040000 } else { 0o100000 }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn safe_metadata(path: &Path, m: &Metadata) -> bool {
    use std::ffi::CString;
    let Ok(name) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let mut buf = [0u8; 128];
    // Both platforms can list attributes without following the final link.
    unsafe {
        if m.mode() & 0o7000 != 0 || m.uid() != libc::geteuid() || m.gid() != libc::getegid() {
            return false;
        }
        #[cfg(target_os = "linux")]
        let n = libc::llistxattr(name.as_ptr(), buf.as_mut_ptr().cast(), buf.len());
        #[cfg(target_os = "macos")]
        let n = libc::listxattr(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::XATTR_NOFOLLOW,
        );
        n >= 0
            && buf[..n as usize]
                .split(|&b| b == 0)
                .all(|a| matches!(a, b"" | b"com.apple.provenance" | b"com.apple.quarantine"))
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn safe_metadata(_: &Path, _: &Metadata) -> bool {
    false
}

pub fn mount_points() -> Result<Vec<(PathBuf, String)>, String> {
    #[cfg(target_os = "linux")]
    {
        let data = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
        data.lines()
            .map(|line| {
                let (info, detail) = line.split_once(" - ").ok_or("invalid mountinfo")?;
                let point = info.split_whitespace().nth(4).ok_or("missing mount path")?;
                let decoded = point
                    .replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\");
                Ok((
                    PathBuf::from(decoded),
                    detail
                        .split_whitespace()
                        .next()
                        .ok_or("missing filesystem")?
                        .into(),
                ))
            })
            .collect()
    }
    #[cfg(target_os = "macos")]
    {
        let mounts = std::process::Command::new("/sbin/mount")
            .output()
            .map_err(|e| e.to_string())?;
        if !mounts.status.success() {
            return Err("mount inventory unavailable".to_owned());
        }
        String::from_utf8_lossy(&mounts.stdout)
            .lines()
            .map(|line| {
                let (_, name) = line.split_once(" on ").ok_or("invalid mount entry")?;
                let (path, tail) = name.rsplit_once(" (").ok_or("missing filesystem")?;
                Ok((
                    PathBuf::from(path),
                    tail.trim_end_matches(')')
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .into(),
                ))
            })
            .collect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_matches_python_ascii() {
        assert_eq!(
            quoted("x\tλ💾\u{7f}\\\""),
            r#""x\t\u03bb\ud83d\udcbe\u007f\\\"""#
        );
    }
    #[test]
    #[cfg(unix)]
    fn incomplete_variables_and_byte_paths_remain_literal() {
        let path = OsStr::from_bytes(b"/\xff/$$/${}/${unfinished/$HOME");
        assert_eq!(expand_vars(path.into()), Path::new(path));
    }
    #[test]
    #[cfg(unix)]
    fn glob_wildcards_count_undecodable_bytes_without_matching_literal_replacements() {
        let name = OsStr::from_bytes(b"a\xf0\x90b");
        let text = glob_text(name);
        assert!(glob::Pattern::new("a??b").unwrap().matches(&text));
        assert!(!glob::Pattern::new("a?b").unwrap().matches(&text));
        assert!(!glob::Pattern::new("a\u{fffd}*").unwrap().matches(&text));
        assert!(name_order(name, OsStr::new("a\u{fffd}b")).is_lt());
    }
    #[test]
    #[cfg(unix)]
    fn invalid_bytes_are_not_replacement_characters() {
        let path = from_hex("2ffffe").unwrap();
        assert_eq!(output(&json!(path_text(&path))), r#""/\udcff\udcfe""#);
        assert_eq!(output(&json!("\\u0000ff")), r#""\\u0000ff""#);
        assert_eq!(output(&json!("a\0b")), r#""a\u0000b""#);
        assert_eq!(repr_string(path.as_os_str()), r"'/\udcff\udcfe'");
        assert_eq!(repr_string(OsStr::new("a'b\n\\c")), "\"a'b\\n\\\\c\"");
    }
    #[test]
    fn bad_paths_refused() {
        for value in ["xx", "f", "00", "é"] {
            assert!(from_hex(value).is_err());
        }
    }
}
