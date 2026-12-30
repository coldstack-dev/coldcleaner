use crate::platform::{linked, path_text, stamp};
use std::ffi::c_void;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;

const OPEN_REPARSE_POINT: u32 = 0x00200000;
const BACKUP_SEMANTICS: u32 = 0x02000000;

#[repr(C)]
#[derive(Default)]
struct Information {
    attributes: u32,
    created: [u32; 2],
    accessed: [u32; 2],
    written: [u32; 2],
    volume: u32,
    size: [u32; 2],
    links: u32,
    index_high: u32,
    index_low: u32,
}

#[repr(C)]
struct Stream {
    size: i64,
    name: [u16; 296],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut Information) -> i32;
    fn FindFirstStreamW(
        path: *const u16,
        level: u32,
        stream: *mut Stream,
        flags: u32,
    ) -> *mut c_void;
    fn FindNextStreamW(search: *mut c_void, stream: *mut Stream) -> i32;
    fn FindClose(search: *mut c_void) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationFile(
        file: *mut c_void,
        status: *mut usize,
        info: *mut c_void,
        size: u32,
        class: u32,
    ) -> i32;
}

pub fn identity(path: &Path) -> io::Result<((u64, u64), u64)> {
    let file = OpenOptions::new()
        .read(true)
        .access_mode(0x80)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
        .open(path)?;
    let mut info = Information::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = u64::from(info.index_high) << 32 | u64::from(info.index_low);
    if index == 0 && info.links > 1 {
        return Err(io::Error::other("unavailable file identity"));
    }
    Ok(((u64::from(info.volume), index), u64::from(info.links)))
}

fn unreferenced(file: &File) -> bool {
    let mut status = [0usize; 2];
    let mut users = vec![0u32; 16384];
    let result = unsafe {
        NtQueryInformationFile(
            file.as_raw_handle(),
            status.as_mut_ptr(),
            users.as_mut_ptr().cast(),
            65536,
            47,
        )
    };
    result == 0 && users[0] == 0
}

fn streams(path: &Path) -> Result<(), String> {
    let name = path
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let mut stream = Stream {
        size: 0,
        name: [0; 296],
    };
    let end = || {
        if io::Error::last_os_error().raw_os_error() == Some(38) {
            Ok(())
        } else {
            Err(format!(
                "NTFS stream inventory incomplete: {}",
                path_text(path)
            ))
        }
    };
    let handle = unsafe { FindFirstStreamW(name.as_ptr(), 0, &mut stream, 0) };
    if handle as isize == -1 {
        return end();
    }
    let result = loop {
        let name = stream.name.split(|c| *c == 0).next().unwrap();
        let value = String::from_utf16_lossy(name);
        if !value.split(':').eq(["", "", "$DATA"]) {
            break Err(format!(
                "NTFS alternate streams require preservation: {}",
                path_text(path)
            ));
        }
        if unsafe { FindNextStreamW(handle, &mut stream) } == 0 {
            break end();
        }
    };
    unsafe {
        FindClose(handle);
    }
    result
}

pub fn check(path: &Path, m: &Metadata) -> Result<(), String> {
    let busy = || format!("Windows path is open or unreadable: {}", path_text(path));
    let f = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| busy())?;
    let actual = f.metadata().map_err(|_| busy())?;
    if linked(&actual) || stamp(m) != stamp(&actual) {
        return Err(busy());
    }
    if !m.is_dir() && !unreferenced(&f) {
        return Err(format!(
            "Windows file is mapped by a running program: {}",
            path_text(path)
        ));
    }
    drop(f);
    if !m.is_dir()
        && OpenOptions::new()
            .write(true)
            .access_mode(2)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(path)
            .is_err_and(|e| e.raw_os_error() == Some(32))
    {
        return Err(format!(
            "Windows file is mapped by a running program or driver: {}",
            path_text(path)
        ));
    }
    streams(path)
}
