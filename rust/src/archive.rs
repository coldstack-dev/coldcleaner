use crate::{
    Args, Reply,
    json::checked,
    platform::*,
    rules::{self, Config},
};
use flate2::read::MultiGzDecoder;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use tar::{Header, PaxExtensions};

const PAYLOADS: [&str; 3] = [".tar.zst", ".tar.gz", ".tar"];
const RECEIPTS: [&str; 2] = [".tar.sha256.json", ".sha256.json"];
const MAX_META: u64 = 128 * 1024 * 1024;
const MAX_HEADER: u64 = 16 * 1024 * 1024;
const LIMIT: usize = 500;
const COLUMNS: [&str; 9] = [
    "id",
    "archived_at",
    "host",
    "source_path",
    "archive_path",
    "original_bytes",
    "archive_bytes",
    "file_count",
    "status",
];

#[derive(Debug)]
struct Issue {
    group: &'static str,
    code: &'static str,
    detail: String,
}
type Result<T> = std::result::Result<T, Issue>;
type Bundles = BTreeMap<Vec<String>, BTreeSet<String>>;
type Index = BTreeMap<Vec<String>, Record>;
type Manifest = serde_json::Map<String, Value>;

fn issue(group: &'static str, code: &'static str, detail: impl Into<String>) -> Issue {
    Issue {
        group,
        code,
        detail: detail.into(),
    }
}
fn invalid() -> Issue {
    issue(
        "corrupt",
        "invalid_bundle",
        "archive metadata or tar stream is invalid",
    )
}
fn unsafe_member(detail: &str) -> Issue {
    issue("unsafe_entries", "unsafe_member", detail)
}
fn unsafe_entry(detail: impl Into<String>) -> Issue {
    issue("unsafe_entries", "unsafe_entry", detail)
}
fn file_error(e: io::Error, label: &str) -> Issue {
    if e.kind() == io::ErrorKind::NotFound {
        return issue("incomplete", "missing_file", format!("{label} is missing"));
    }
    if matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::ELOOP | libc::EISDIR | libc::ENOTDIR | libc::ENXIO)
    ) {
        return unsafe_entry(format!("{label} is not a safe regular file or directory"));
    }
    issue(
        "corrupt",
        "unreadable_entry",
        format!("{label} could not be read"),
    )
}

impl From<io::Error> for Issue {
    fn from(_: io::Error) -> Self {
        invalid()
    }
}

struct Directory(File);
impl Directory {
    fn open(path: &Path) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map(Self)
    }

    fn name(name: &str) -> io::Result<CString> {
        if name.contains('/') || matches!(name, "." | ".." | "") {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
    }

    fn at(&self, name: &str, dir: bool) -> io::Result<File> {
        let before = self.stat(name)?;
        if before.st_mode & libc::S_IFMT != if dir { libc::S_IFDIR } else { libc::S_IFREG } {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let name = Self::name(name)?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if dir { libc::O_DIRECTORY } else { 0 };
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let f = unsafe { File::from_raw_fd(fd) };
        let meta = f.metadata()?;
        #[cfg(target_os = "macos")]
        let device = before.st_dev as u64;
        #[cfg(target_os = "linux")]
        let device = before.st_dev;
        if key(&meta) != (device, before.st_ino)
            || if dir { !meta.is_dir() } else { !meta.is_file() }
        {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(f)
    }

    fn file(&self, name: &str, label: &str) -> Result<File> {
        self.at(name, false).map_err(|e| file_error(e, label))
    }

    fn child(&self, name: &str) -> io::Result<Self> {
        self.at(name, true).map(Self)
    }

    fn stat(&self, name: &str) -> io::Result<libc::stat> {
        let name = Self::name(name)?;
        let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
        unsafe {
            if libc::fstatat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                info.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(info.assume_init())
        }
    }

    fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        // fdopendir consumes its descriptor. Use a fresh open file description to avoid sharing the directory cursor.
        unsafe {
            let fd = libc::openat(
                self.0.as_raw_fd(),
                c".".as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let dir = libc::fdopendir(fd);
            if dir.is_null() {
                let e = io::Error::last_os_error();
                libc::close(fd);
                return Err(e);
            }
            loop {
                #[cfg(target_os = "linux")]
                let err = libc::__errno_location();
                #[cfg(target_os = "macos")]
                let err = libc::__error();
                *err = 0;
                let row = libc::readdir(dir);
                if row.is_null() {
                    let errno = *err;
                    libc::closedir(dir);
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(errno));
                    }
                    break;
                }
                let name = CStr::from_ptr((*row).d_name.as_ptr()).to_bytes();
                if name != b"." && name != b".." {
                    use std::os::unix::ffi::OsStrExt;
                    names.push(path_text(Path::new(OsStr::from_bytes(name))));
                }
            }
        }
        names.sort();
        Ok(names)
    }
}

#[derive(Default)]
struct Findings {
    issues: Vec<Value>,
    corrupt: usize,
    incomplete: usize,
    unsafe_entries: usize,
}
impl Findings {
    fn add(&mut self, path: &[String], reason: Issue, host: Option<&str>) {
        match reason.group {
            "corrupt" => self.corrupt += 1,
            "incomplete" => self.incomplete += 1,
            _ => self.unsafe_entries += 1,
        }
        if self.issues.len() < LIMIT {
            let name = host.or_else(|| (path.len() > 1).then(|| path[0].as_str()));
            self.issues.push(json!({"code":reason.code,"archive":path.join("/"),"host":name,"detail":reason.detail}));
        }
    }
}
fn stem(file: &str) -> Option<&str> {
    PAYLOADS
        .iter()
        .chain(&RECEIPTS)
        .copied()
        .chain([".files.txt"])
        .find_map(|suffix| file.strip_suffix(suffix))
}
fn date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}
fn host_name(s: &str) -> bool {
    s.len() <= 128 && rules::valid_host(s)
}

fn discover(
    dir: &Directory,
    parents: &[String],
    names: Vec<String>,
    host: Option<&str>,
    found: &mut Bundles,
    issues: &mut Findings,
) {
    let depth = parents.len();
    for name in names {
        let mut path = parents.to_vec();
        path.push(name.clone());
        if depth == 0 {
            if name == "INDEX.csv" {
                continue;
            }
            if !matches!(name.as_str(), ".index.lock" | ".attempts")
                && !name.starts_with(".index-")
                && host.is_some_and(|h| h != name)
            {
                continue;
            }
        }
        if depth >= 2
            && let Some(base) = stem(&name)
        {
            let mut key = parents.to_vec();
            key.push(base.to_owned());
            found.entry(key).or_default().insert(name);
            continue;
        }
        let mut visit = || -> io::Result<()> {
            let kind = dir.stat(&name)?.st_mode & libc::S_IFMT;
            let folder = kind == libc::S_IFDIR;
            if !folder && kind != libc::S_IFREG {
                issues.add(&path, unsafe_entry("entry is a link or special file"), None);
            } else if name.ends_with(".partial")
                || name == "attempt.creating"
                || depth == 0 && name.starts_with(".index-")
            {
                issues.add(
                    &path,
                    issue(
                        "incomplete",
                        "staging_artifact",
                        "unfinished archive staging entry",
                    ),
                    None,
                );
            } else if depth == 0 && name == ".attempts" {
                let attempts = dir.child(&name)?;
                for marker in attempts.names()? {
                    let owner = marker.split('+').next().unwrap();
                    if host.is_some_and(|h| owner != h) {
                        continue;
                    }
                    let reason = if attempts.stat(&marker)?.st_mode & libc::S_IFMT == libc::S_IFREG
                    {
                        issue(
                            "incomplete",
                            "staging_artifact",
                            "unfinished archive attempt",
                        )
                    } else {
                        unsafe_entry("attempt marker is not a regular file")
                    };
                    issues.add(&[name.clone(), marker.clone()], reason, Some(owner));
                }
            } else if depth == 0 && name == ".index.lock" {
                if folder {
                    issues.add(
                        &path,
                        unsafe_entry("index lock is not a regular file"),
                        None,
                    );
                }
            } else if folder
                && (depth == 2 || depth == 1 && date(&name) || depth == 0 && host_name(&name))
            {
                let child = dir.child(&name)?;
                discover(&child, &path, child.names()?, host, found, issues);
            }
            Ok(())
        };
        if let Err(e) = visit() {
            issues.add(&path, file_error(e, "store entry"), None);
        }
    }
}

struct Record {
    payload: String,
    source: String,
    bytes: u64,
    count: usize,
}

fn parse_index(file: File, root: &Path, host: Option<&str>) -> Option<Index> {
    let mut reader = csv::Reader::from_reader(file);
    if !reader.headers().ok()?.iter().eq(COLUMNS) {
        return None;
    }
    let mut index = Index::new();
    for row in reader.records() {
        let row = row.ok()?;
        row[5].trim().parse::<u64>().ok()?;
        let bytes = row[6].trim().parse::<u64>().ok()?;
        let count = row[7].trim().parse::<usize>().ok()?;
        if !matches!(&row[8], "stored" | "restored" | "expired") {
            return None;
        }
        if &row[8] == "expired" || host.is_some_and(|h| h != &row[2]) {
            continue;
        }
        let p = Path::new(&row[4]);
        let p = if p.is_absolute() {
            p.strip_prefix(root).ok()?
        } else {
            p
        };
        let mut key = p
            .iter()
            .map(|s| s.to_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        if !matches!(key.len(), 3 | 4)
            || key[0] != row[2]
            || !host_name(&key[0])
            || !date(&key[1])
            || key
                .iter()
                .any(|s| s.contains(['\\', '\0']) || matches!(s.as_str(), ".." | "."))
        {
            return None;
        }
        let payload = key.pop()?;
        if !PAYLOADS.iter().any(|s| payload.ends_with(s)) {
            return None;
        }
        key.push(stem(&payload)?.into());
        if index
            .insert(
                key,
                Record {
                    payload,
                    source: row[3].to_owned(),
                    bytes,
                    count,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    Some(index)
}

fn index(dir: &Directory, root: &Path, host: Option<&str>, issues: &mut Findings) -> Option<Index> {
    let file = match dir.at("INDEX.csv", false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(Index::new()),
        Err(e) => {
            issues.add(&["INDEX.csv".into()], file_error(e, "archive index"), None);
            return None;
        }
        Ok(f) => f,
    };
    let data = parse_index(file, root, host);
    if data.is_none() {
        issues.add(
            &["INDEX.csv".into()],
            issue(
                "corrupt",
                "invalid_index",
                "archive index is unreadable or invalid",
            ),
            None,
        );
    }
    data
}

fn text(file: File) -> Result<String> {
    let size = file.metadata()?.len();
    if size > MAX_META {
        return Err(invalid());
    }
    let mut data = String::new();
    if file.take(size + 1).read_to_string(&mut data)? as u64 != size {
        return Err(invalid());
    }
    Ok(data)
}

fn member(name: &str) -> Result<()> {
    if name.split('/').any(|s| matches!(s, "" | "." | ".."))
        || name.bytes().any(|b| b == b'\\' || b < 32)
    {
        return Err(unsafe_member("archive contains an unsafe member path"));
    }
    Ok(())
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn receipt(
    file: File,
    names: &HashSet<String>,
    host: &str,
    record: Option<&Record>,
) -> Result<(Manifest, Option<String>)> {
    let mut data = checked(&text(file)?).map_err(|_| invalid())?;
    if data["host"] != host
        || data["source"].as_str().is_none_or(str::is_empty)
        || record.is_some_and(|r| r.source != data["source"])
    {
        return Err(invalid());
    }
    let Some(Value::Object(manifest)) = data.as_object_mut().and_then(|m| m.remove("manifest"))
    else {
        return Err(invalid());
    };
    if manifest.len() != names.len()
        || manifest.iter().any(|(name, row)| {
            !names.contains(name)
                || !(row.is_null()
                    || row.as_str().is_some_and(digest)
                    || row
                        .as_object()
                        .is_some_and(|m| m.len() == 1 && row["link"].is_string()))
        })
    {
        return Err(invalid());
    }
    let git = if data["git"].is_null() {
        None
    } else {
        Some(
            data["git"]["sha256"]
                .as_str()
                .filter(|s| digest(s))
                .ok_or_else(invalid)?
                .to_owned(),
        )
    };
    Ok((manifest, git))
}

fn links(map: &HashMap<&str, &str>, root: &str) -> Result<()> {
    let mut resolved = HashMap::<&str, String>::new();
    let mut budget = MAX_META as usize;
    for (&name, &target) in map {
        if name == root
            || target.is_empty()
            || target.starts_with('/')
            || target.bytes().any(|b| b == b'\\' || b < 32)
        {
            return Err(unsafe_member(
                "archive contains an unsafe symbolic link target",
            ));
        }
        let mut depth = name.split('/').count() - 1;
        for part in target.split('/') {
            match part {
                "." | "" => (),
                ".." => depth = depth.saturating_sub(1),
                _ => depth += 1,
            }
            if depth == 0 {
                return Err(unsafe_member(
                    "archive contains an unsafe symbolic link target",
                ));
            }
        }
    }
    for (&name, &target) in map {
        if resolved.contains_key(name) {
            continue;
        }
        let mut location = name.rsplit_once('/').ok_or_else(invalid)?.0.to_owned();
        let mut stack = vec![(name, target.split('/'))];
        let mut active = HashSet::from([name]);
        while let Some((link, parts)) = stack.last_mut() {
            match parts.next() {
                None => {
                    if location.len() <= budget {
                        budget -= location.len();
                        resolved.insert(*link, location.clone());
                    }
                    active.remove(link);
                    stack.pop();
                }
                Some("" | ".") => (),
                Some("..") => {
                    if location == root {
                        return Err(unsafe_member(
                            "archive symbolic link escapes the archive root",
                        ));
                    }
                    location.truncate(location.rfind('/').ok_or_else(invalid)?);
                }
                Some(part) => {
                    let parent = location.len();
                    location.push('/');
                    location.push_str(part);
                    if let Some(path) = resolved.get(location.as_str()) {
                        location.clone_from(path);
                    } else if let Some((&other, &dest)) = map.get_key_value(location.as_str()) {
                        if !active.insert(other) {
                            return Err(unsafe_member("archive contains a symbolic link cycle"));
                        }
                        stack.push((other, dest.split('/')));
                        location.truncate(parent);
                    }
                }
            }
        }
    }
    Ok(())
}

struct Zstd {
    frame: Option<StreamingDecoder<BufReader<File>, FrameDecoder>>,
    size: u64,
}
impl Zstd {
    fn open(file: File) -> Result<Self> {
        let frame = StreamingDecoder::new(BufReader::new(file)).map_err(|_| invalid())?;
        Ok(Self {
            frame: Some(frame),
            size: 0,
        })
    }
}
impl Read for Zstd {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while let Some(frame) = self.frame.as_mut() {
            let n = frame.read(out)?;
            if n != 0 {
                self.size += n as u64;
                return Ok(n);
            }
            let (mut reader, decoder) = self.frame.take().unwrap().into_parts();
            if !decoder.is_finished()
                || decoder.content_size() != 0 && decoder.content_size() != self.size
                || decoder
                    .get_checksum_from_data()
                    .is_some_and(|checksum| decoder.get_calculated_checksum() != Some(checksum))
            {
                return Err(io::Error::other("invalid zstd trailer"));
            }
            self.size = 0;
            if !reader.fill_buf()?.is_empty() {
                self.frame = Some(
                    StreamingDecoder::new_with_decoder(reader, decoder)
                        .map_err(io::Error::other)?,
                );
            }
        }
        Ok(0)
    }
}

#[derive(Default)]
struct Attributes {
    path: Option<String>,
    link: Option<String>,
    size: Option<u64>,
    consumed: u64,
}

impl Attributes {
    fn load(&mut self, typ: u8, data: Vec<u8>) -> Result<()> {
        self.consumed += data.len() as u64;
        match typ {
            b'L' | b'K' => {
                let value = std::str::from_utf8(data.strip_suffix(&[0]).unwrap_or(&data))
                    .map_err(|_| invalid())?;
                if typ == b'L' {
                    self.path = Some(value.into());
                } else {
                    self.link = Some(value.into());
                }
            }
            _ => {
                for row in PaxExtensions::new(&data) {
                    let row = row?;
                    let key = row.key().map_err(|_| invalid())?;
                    let value = row.value().map_err(|_| invalid())?;
                    match key {
                        "path" => self.path = Some(value.into()),
                        "linkpath" => self.link = Some(value.into()),
                        "size" => self.size = Some(value.parse().map_err(|_| invalid())?),
                        k if k.starts_with("GNU.sparse.") => return Err(invalid()),
                        _ => (),
                    }
                }
            }
        }
        Ok(())
    }
}

fn padding(input: &mut impl Read, n: u64) -> Result<()> {
    let mut pad = [0u8; 512];
    input.read_exact(&mut pad[..((512 - n % 512) % 512) as usize])?;
    Ok(())
}

fn checked_header(block: &[u8; 512]) -> Result<&Header> {
    let header = Header::from_byte_slice(block);
    let stored = header.cksum()? as i64;
    let bytes = block[..148].iter().chain(&block[156..]);
    if stored != 256 + bytes.clone().map(|&b| i64::from(b)).sum::<i64>()
        && stored != 256 + bytes.map(|&b| i64::from(b as i8)).sum::<i64>()
    {
        return Err(invalid());
    }
    Ok(header)
}

fn members(
    mut input: impl Read,
    mut remaining: HashSet<String>,
    manifest: Option<&Manifest>,
    deep: bool,
) -> Result<()> {
    let mut parents = HashSet::new();
    let mut roots = HashSet::new();
    for name in &remaining {
        member(name)?;
        if let Some((parent, _)) = name.rsplit_once('/') {
            if !remaining.contains(parent) {
                return Err(invalid());
            }
            parents.insert(parent.to_owned());
        }
        roots.insert(name.split('/').next().unwrap());
    }
    if roots.len() != 1 {
        return Err(invalid());
    }
    let link_map = manifest
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v["link"].as_str().map(|s| (k.as_str(), s)))
        .collect::<HashMap<_, _>>();
    links(&link_map, roots.into_iter().next().unwrap())?;
    let mut regular = HashSet::new();
    let mut global = Attributes::default();
    let mut local = Attributes::default();
    let mut block = [0; 512];
    loop {
        input.read_exact(&mut block)?;
        if block == [0; 512] {
            input.read_exact(&mut block)?;
            if block != [0; 512] || !remaining.is_empty() || local.consumed != 0 {
                return Err(invalid());
            }
            let mut data = [0; 65536];
            loop {
                let n = input.read(&mut data)?;
                if n == 0 {
                    return Ok(());
                }
                if data[..n].iter().any(|&b| b != 0) {
                    return Err(invalid());
                }
            }
        }
        let header = checked_header(&block)?;
        let typ = header.entry_type().as_byte();
        let raw_size = header.entry_size()?;
        if matches!(typ, b'g' | b'x' | b'X' | b'L' | b'K') {
            let attr = if typ == b'g' { &mut global } else { &mut local };
            if raw_size > MAX_HEADER - attr.consumed {
                return Err(invalid());
            }
            let mut bytes = vec![0; raw_size as usize];
            input.read_exact(&mut bytes)?;
            padding(&mut input, raw_size)?;
            attr.load(typ, bytes)?;
            continue;
        }
        if typ == b'S' {
            return Err(invalid());
        }
        let raw_path = header.path_bytes();
        let path = local
            .path
            .as_deref()
            .or(global.path.as_deref())
            .or_else(|| std::str::from_utf8(&raw_path).ok())
            .ok_or_else(invalid)?
            .trim_end_matches('/');
        member(path)?;
        let raw_link = header.link_name_bytes();
        let link = local
            .link
            .as_deref()
            .or(global.link.as_deref())
            .or_else(|| raw_link.as_ref().and_then(|v| std::str::from_utf8(v).ok()));
        let size = local.size.or(global.size).unwrap_or(raw_size);
        let directory = typ == b'5';
        let file = matches!(typ, b'0' | 0);
        let symlink = typ == b'2';
        let hardlink =
            typ == b'1' && manifest.is_none() && link.is_some_and(|s| regular.contains(s));
        if symlink && (size != 0 || link.is_none() || link_map.get(path).copied() != link) {
            return Err(unsafe_member("tar symbolic link differs from receipt"));
        }
        if !(directory || file || symlink || hardlink)
            || !directory && parents.contains(path)
            || !file && size != 0
        {
            return Err(unsafe_member("archive contains an unsafe member type"));
        }
        if !remaining.remove(path) {
            return Err(invalid());
        }
        if let Some(manifest) = manifest
            && (directory != manifest[path].is_null() || symlink != link_map.contains_key(path))
        {
            return Err(invalid());
        }
        let mut bytes = input.by_ref().take(size);
        if file
            && deep
            && let Some(manifest) = manifest
        {
            let hash = digest_reader(&mut bytes)?;
            if manifest[path] != hash {
                return Err(issue(
                    "corrupt",
                    "sha256_mismatch",
                    "archive member SHA-256 differs from receipt",
                ));
            }
        } else {
            io::copy(&mut bytes, &mut io::sink())?;
            if file && manifest.is_none() {
                regular.insert(path.to_owned());
            }
        }
        if bytes.limit() != 0 {
            return Err(invalid());
        }
        padding(&mut input, size)?;
        local = Attributes::default();
    }
}

fn bundle(
    directory: &Directory,
    key: &[String],
    files: &BTreeSet<String>,
    rec: Option<&Record>,
    deep: bool,
) -> Result<(String, bool)> {
    let (base, parents) = key.split_last().unwrap();
    let mut dir = directory
        .child(&parents[0])
        .map_err(|e| file_error(e, "archive directory"))?;
    for name in &parents[1..] {
        dir = dir
            .child(name)
            .map_err(|e| file_error(e, "archive directory"))?;
    }
    let payloads = PAYLOADS
        .into_iter()
        .map(|s| format!("{base}{s}"))
        .filter(|name| files.contains(name))
        .collect::<Vec<_>>();
    if payloads.len() > 1 {
        return Err(issue(
            "corrupt",
            "duplicate_payload",
            "multiple payloads share the same file list",
        ));
    }
    let payload = rec
        .map(|r| r.payload.clone())
        .or_else(|| payloads.into_iter().next())
        .unwrap_or_else(|| format!("{base}.tar.zst"));
    let data = dir.file(&payload, "archive payload")?;
    let before = stamp(&data.metadata()?);
    let listing = text(dir.file(&format!("{base}.files.txt"), "file list")?)?;
    let mut names = HashSet::new();
    for name in listing.lines() {
        if !names.insert(name.trim_end_matches('/').to_owned()) {
            return Err(invalid());
        }
    }
    if names.is_empty() {
        return Err(invalid());
    }
    let mut manifest = None;
    let mut git = None;
    if parents.len() == 3
        || RECEIPTS
            .iter()
            .any(|s| files.contains(&format!("{base}{s}")))
    {
        let receipt_name = format!("{}.sha256.json", payload.rsplit_once('.').unwrap().0);
        let (map, hash) = receipt(
            dir.file(&receipt_name, "SHA-256 receipt")?,
            &names,
            &parents[0],
            rec,
        )?;
        manifest = Some(map);
        git = hash;
    }
    if rec.is_some_and(|r| r.bytes != before.1 || r.count != names.len()) {
        return Err(issue(
            "corrupt",
            "index_mismatch",
            "payload size or member count differs from index",
        ));
    }
    if let Some(hash) = git {
        let mut bundle = dir.file("head.bundle", "Git recovery bundle")?;
        let snapshot = stamp(&bundle.metadata()?);
        if deep && digest_reader(&mut bundle)? != hash {
            return Err(issue(
                "corrupt",
                "sha256_mismatch",
                "Git recovery bundle SHA-256 differs from receipt",
            ));
        }
        if stamp(&bundle.metadata()?) != snapshot {
            return Err(invalid());
        }
    }
    let input: Box<dyn Read> = if payload.ends_with(".zst") {
        Box::new(Zstd::open(data.try_clone()?)?)
    } else if payload.ends_with(".gz") {
        Box::new(MultiGzDecoder::new(data.try_clone()?))
    } else {
        Box::new(data.try_clone()?)
    };
    members(
        BufReader::with_capacity(128 * 1024, input),
        names,
        manifest.as_ref(),
        deep,
    )?;
    if stamp(&data.metadata()?) != before {
        return Err(invalid());
    }
    Ok((payload, manifest.is_some()))
}

pub fn verify(cfg: &Config, a: &Args) -> Reply {
    let host = a.host.as_deref();
    if host.is_some_and(|s| !host_name(s)) {
        return Err((
            2,
            "coldcleaner: host must be a valid archive host name".into(),
        ));
    }
    if a.limit == Some(0) {
        return Err((2, "coldcleaner: limit must be a positive integer".into()));
    }
    let root = PathBuf::from(cfg.data["nas_root"].as_str().ok_or_else(|| {
        (
            2,
            "coldcleaner: archive verification requires nas_root".into(),
        )
    })?);
    let missing = || {
        (
            2,
            "coldcleaner: nas_root could not be opened as a readable directory".into(),
        )
    };
    unlinked(&root).map_err(|_| missing())?;
    let dir = Directory::open(&root).map_err(|_| missing())?;
    let entries = dir.names().map_err(|_| missing())?;
    let mut found = Findings::default();
    let index = index(&dir, &root, host, &mut found);
    let mut bundles = Bundles::new();
    discover(&dir, &[], entries, host, &mut bundles, &mut found);
    for key in index.iter().flat_map(|m| m.keys()) {
        bundles.entry(key.clone()).or_default();
    }
    let total = bundles.len();
    let mut checked = 0;
    let mut healthy = 0;
    let mut hashed = 0;
    for (mut key, files) in bundles.into_iter().take(a.limit.unwrap_or(total)) {
        checked += 1;
        let record = index.as_ref().and_then(|data| data.get(&key));
        let result = bundle(&dir, &key, &files, record, a.deep);
        let mut label = record
            .map(|r| &r.payload)
            .or_else(|| files.first())
            .cloned()
            .unwrap_or_else(|| key.last().unwrap().clone());
        let error = match result {
            Ok((file, _)) if record.is_none() && index.is_some() => {
                label = file;
                issue(
                    "incomplete",
                    "unindexed_bundle",
                    "archive has no active index record",
                )
            }
            Ok((_, receipt)) => {
                healthy += 1;
                hashed += usize::from(a.deep && receipt);
                continue;
            }
            Err(e) => e,
        };
        *key.last_mut().unwrap() = label;
        found.add(&key, error, None);
    }
    found.issues.sort_by(|a, b| {
        (&a["archive"].as_str(), a["code"].as_str())
            .cmp(&(&b["archive"].as_str(), b["code"].as_str()))
    });
    let count = found.corrupt + found.incomplete + found.unsafe_entries;
    Ok((
        (count > 0) as u8,
        json!({"schema_version":1,"status":if count>0{"attention"}else{"ok"},"deep":a.deep,"hashed_archives":hashed,
        "checked":checked,"healthy":healthy,"corrupt":found.corrupt,"incomplete":found.incomplete,"unsafe_entries":found.unsafe_entries,
        "total_archives":total,"issues":found.issues,"total_issues":count,"truncated":count>found.issues.len()}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_noncanonical_paths() {
        for invalid in [
            "", "/root", "../a", "a//b", "a/./b", "x\\a", "x\na", "x/../y",
        ] {
            assert!(member(invalid).is_err());
        }
        assert!(member("project/literal:name").is_ok());
    }
    #[test]
    fn links_may_not_escape_via_chains() {
        let valid = HashMap::from([("project/one", "two"), ("project/two", "src/lib")]);
        assert!(links(&valid, "project").is_ok());
        let escaped = HashMap::from([("project/d/l", ".."), ("project/d/test", "l/../outside")]);
        assert!(links(&escaped, "project").is_err());
        let cycle = HashMap::from([("project/one", "two"), ("project/two", "one")]);
        assert!(links(&cycle, "project").is_err());
    }
    #[test]
    fn each_payload_uses_its_own_listing() {
        for ext in PAYLOADS.iter().chain(&RECEIPTS) {
            assert_eq!(stem(&format!("v2.part{ext}")), Some("v2.part"));
        }
        assert!(stem("head.bundle").is_none());
    }
}
