use super::*;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::{
    fd::AsRawFd,
    unix::fs::{DirBuilderExt, OpenOptionsExt},
};

pub fn writers() -> HashSet<(u64, u64)> {
    let mut open = HashSet::new();
    let me = std::process::id();
    for pid in fs::read_dir("/proc").into_iter().flatten().flatten() {
        if pid
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .is_none_or(|id| id == me)
        {
            continue;
        }
        for fd in fs::read_dir(pid.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(info) = fs::read_to_string(pid.path().join("fdinfo").join(fd.file_name()))
            else {
                continue;
            };
            let flags = info.lines().find_map(|l| {
                l.strip_prefix("flags:")
                    .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
            });
            if flags.is_some_and(|f| f & 3 != 0)
                && let Ok(m) = fd.path().metadata()
                && m.is_file()
            {
                open.insert(key(&m));
            }
        }
    }
    open
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved: [u64; 2],
    flags: u32,
    padding: [u32; 3],
}

#[repr(C)]
#[derive(Default)]
struct Fiemap {
    start: u64,
    length: u64,
    flags: u32,
    mapped: u32,
    count: u32,
    reserved: u32,
    extents: [Extent; 32],
}

fn extents(item: &Entry) -> Option<Vec<(u64, u64, u64)>> {
    let file = item.open(false).ok()?;
    let mut ranges = Vec::new();
    let mut start = 0;
    loop {
        let mut map = Fiemap {
            start,
            length: u64::MAX - start,
            count: 32,
            ..Fiemap::default()
        };
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xc020660bu32 as _, &mut map) } < 0 {
            return None;
        }
        for ex in map.extents.get(..map.mapped as usize)? {
            if ex.physical == 0
                || ex.flags & (2 | 4 | 0x200 | 0x400) != 0
                || ex.logical < start
                || ex.length == 0
            {
                return None;
            }
            ranges.push((ex.logical, ex.physical, ex.length));
            start = ex.logical.checked_add(ex.length)?;
            if ex.flags & 1 != 0 {
                return Some(ranges);
            }
        }
        if map.mapped < map.count {
            return (!ranges.is_empty()).then_some(ranges);
        }
    }
}

pub fn shared(a: &Entry, b: &Entry) -> bool {
    extents(a).is_some_and(|ranges| extents(b).as_ref() == Some(&ranges))
}

#[repr(C)]
#[derive(Default)]
struct DedupeRange {
    offset: u64,
    length: u64,
    count: u16,
    reserved: [u16; 3],
    target: i64,
    target_offset: u64,
    bytes: u64,
    status: i32,
    padding: u32,
}

fn failure(error: io::Error) -> Failure {
    match error.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EINVAL) => {
            Failure::Skip("unsupported_filesystem")
        }
        Some(libc::EACCES | libc::EPERM) => Failure::Skip("permission_denied"),
        Some(libc::ETXTBSY | libc::ENOENT | libc::ELOOP) => Failure::CHANGED,
        _ => Failure::Error(error.to_string()),
    }
}

fn lease_lock() -> Result<File, Failure> {
    let path = expand(holds::LEASES).with_file_name("leases.json.lock");
    let leased = Failure::Skip("leased");
    unlinked(&path).map_err(|_| leased.clone())?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .map_err(|_| leased.clone())?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|_| leased.clone())?;
    let meta = lock.metadata().map_err(|_| leased.clone())?;
    if !meta.is_file() || hardlinked(&meta) {
        return Err(leased);
    }
    lock.lock_shared().map_err(|_| leased.clone())?;
    if unlinked(&path).is_err() || !path.symlink_metadata().is_ok_and(|m| key(&m) == key(&meta)) {
        return Err(leased);
    }
    Ok(lock)
}

fn snapshot(src: &File, parent: &Path) -> Result<File, Failure> {
    // FICLONE can overwrite bytes. Its only destination is an unnamed, private inode.
    let image = OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(failure)?;
    if unsafe { libc::ioctl(image.as_raw_fd(), 0x40049409u32 as _, src.as_raw_fd()) } < 0 {
        return Err(failure(io::Error::last_os_error()));
    }
    Ok(image)
}

fn share(image: &File, dst: &File, offset: u64, length: u64) -> Result<u64, Failure> {
    let mut request = DedupeRange {
        offset,
        length,
        count: 1,
        target: dst.as_raw_fd() as i64,
        target_offset: offset,
        ..DedupeRange::default()
    };
    if unsafe { libc::ioctl(image.as_raw_fd(), 0xc0189436u32 as _, &mut request) } < 0 {
        return Err(failure(io::Error::last_os_error()));
    }
    match request.status {
        0 => Ok(length.min(request.bytes)),
        1 => Err(Failure::CHANGED),
        n if n < 0 => Err(failure(io::Error::from_raw_os_error(-n))),
        n => Err(Failure::Error(format!(
            "unexpected FIDEDUPERANGE status: {n}"
        ))),
    }
}

pub fn apply(
    donor: &Entry,
    target: &Entry,
    policy: &Policy,
    offset: &mut u64,
) -> Result<(), Failure> {
    let src = donor.open(false).map_err(failure)?;
    let dst = target.open(true).map_err(failure)?;
    let mut image = None;
    let size = donor.meta.len();
    if size != target.meta.len() || donor.meta.dev() != target.meta.dev() {
        return Err(Failure::CHANGED);
    }
    while *offset < size {
        let _lock = lease_lock()?;
        let sessions = Sessions::collect();
        if !sessions.blocked.is_empty() {
            return Err(Failure::Sessions(sessions.blocked));
        }
        let leases = holds::registered().map_err(|_| Failure::Skip("leased"))?;
        let busy = writers();
        for (entry, file) in [(donor, &src), (target, &dst)] {
            let path = &entry.path;
            let parent = path.parent().ok_or(Failure::CHANGED)?;
            if policy.protected(path) || unlinked(path).is_err() {
                return Err(Failure::Skip("protected"));
            }
            if parent
                .ancestors()
                .any(|p| exists(&p.join(".keep-local")) || exists(&p.join(".obsidian")))
            {
                return Err(Failure::Skip("protected"));
            }
            if leases.iter().any(|(p, _)| overlap(p, parent)) {
                return Err(Failure::Skip("leased"));
            }
            for p in parent.ancestors() {
                guard_dir(p).map_err(Failure::Skip)?;
            }
            if sessions.check(path, 7.0, &policy.broad).is_err() {
                return Err(Failure::Skip("active_agent_session"));
            }
            if busy.contains(&key(&entry.meta)) {
                return Err(Failure::Skip("open_for_write"));
            }
            let rel = entry.relative();
            if !git::pathspec(
                &entry.repo,
                &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
                rel.as_os_str(),
            )
            .is_ok_and(|v| v.is_empty())
            {
                return Err(Failure::Skip("dirty"));
            }
            if hardlinked(&file.metadata().map_err(failure)?) {
                return Err(Failure::Skip("hardlinked"));
            }
            if !entry.unchanged(file) {
                return Err(Failure::CHANGED);
            }
        }
        if image.is_none() {
            image = Some(snapshot(
                &src,
                donor.path.parent().ok_or(Failure::CHANGED)?,
            )?);
            if !donor.unchanged(&src) {
                return Err(Failure::CHANGED);
            }
        }
        let step = share(
            image.as_ref().unwrap(),
            &dst,
            *offset,
            (size - *offset).min(16 * 1024 * 1024),
        )?;
        if step == 0 {
            break;
        }
        *offset += step;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_abi_sizes() {
        assert_eq!(std::mem::size_of::<DedupeRange>(), 56);
        assert_eq!(std::mem::size_of::<Extent>(), 56);
        assert_eq!(std::mem::offset_of!(Fiemap, extents), 32);
    }
    #[test]
    fn ioctl_errors_are_not_success() {
        for (code, why) in [
            (libc::EINVAL, "unsupported_filesystem"),
            (libc::EPERM, "permission_denied"),
            (libc::ETXTBSY, "changed_during_reflink"),
        ] {
            assert!(
                matches!(failure(io::Error::from_raw_os_error(code)),Failure::Skip(value) if value==why)
            );
        }
    }

    #[test]
    fn kernel_preserves_later_edits() {
        use std::os::unix::fs::FileExt;
        let root = std::env::temp_dir().canonicalize().unwrap();
        let supported = backend(&root, &mount_points().unwrap()) == LINUX;
        let anonymous = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_TMPFILE | libc::O_NOFOLLOW)
                .open(&root)
        };
        let src = match anonymous() {
            Ok(f) => f,
            Err(_) if !supported => {
                assert_eq!(backend(&root, &mount_points().unwrap()), NO);
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let data = vec![17u8; 8192];
        src.write_all_at(&data, 0).unwrap();
        let image = match snapshot(&src, &root) {
            Ok(f) => f,
            Err(Failure::Skip("unsupported_filesystem")) if !supported => return,
            Err(e) => panic!("{e:?}"),
        };
        let dst = anonymous().unwrap();
        dst.write_all_at(&data, 0).unwrap();
        src.write_all_at(b"new donor", 0).unwrap();
        let inode = key(&dst.metadata().unwrap());
        assert_eq!(share(&image, &dst, 0, 8192).unwrap(), 8192);
        assert_eq!(key(&dst.metadata().unwrap()), inode);
        let mut bytes = [0u8; 8192];
        dst.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes.as_slice(), data.as_slice());
        dst.write_all_at(b"edit", 0).unwrap();
        assert!(matches!(
            share(&image, &dst, 0, 8192),
            Err(Failure::Skip("changed_during_reflink"))
        ));
        dst.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes[..4], b"edit");
        assert_eq!(&bytes[4..], &data[4..]);
    }
}
