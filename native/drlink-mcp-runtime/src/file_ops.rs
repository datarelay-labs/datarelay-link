//! Filesystem operations on a caller-authorized absolute path, under the
//! CURRENT OS account. No policy matching, account change, or shell.
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_PATH: usize = 4096;
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const DELETE: u8 = 3;
pub const DENIED: i32 = -1;
pub const MISSING: i32 = -2;
pub const TOO_LARGE: i32 = -3;
pub const UNSAFE: i32 = -4;
pub const CHANGED: i32 = -5;
pub const HARD_LINK: i32 = -6;
pub const UNSAFE_OVERWRITE: i32 = -7;
pub const OWNER: i32 = -8;
pub const NO_SPACE: i32 = -9;
pub const READ_ONLY: i32 = -10;
pub const NAME_TOO_LONG: i32 = -11;
pub const IO_FAILED: i32 = -12;
const EXISTS: i32 = -13; // only between the steps of a write

type Result<T> = std::result::Result<T, i32>;

#[cfg(target_os = "linux")]
const SEARCH: libc::c_int = libc::O_PATH;
#[cfg(target_os = "macos")]
const SEARCH: libc::c_int = libc::O_SEARCH;

fn err() -> i32 {
    code(&io::Error::last_os_error())
}
/// What kept the operation from being done, as far as somebody can act on it.
fn code(error: &io::Error) -> i32 {
    match error.raw_os_error() {
        Some(libc::ENOENT) => MISSING,
        Some(libc::ENOSPC) | Some(libc::EDQUOT) | Some(libc::EFBIG) => NO_SPACE,
        Some(libc::EROFS) => READ_ONLY,
        Some(libc::ENAMETOOLONG) => NAME_TOO_LONG,
        Some(libc::EIO) => IO_FAILED,
        Some(libc::EEXIST) => EXISTS,
        _ => DENIED,
    }
}
/// The name of the new file until it takes the place of the old one: short for every target.
fn new_name(leaf: &CString) -> Result<CString> {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    leaf.as_bytes().hash(&mut hasher);
    name(format!(".drlink-ai-{:016x}.tmp", hasher.finish()).as_bytes())
}
/// Opens the new file. One that a killed write left behind goes; a write at work holds its lock.
fn create_new(parent: RawFd, leaf: &CString) -> Result<OwnedFd> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let new = match open_at(parent, leaf, flags, 0o600) {
        Err(EXISTS) => {
            let left = open_at(parent, leaf, libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)?;
            let st = info(left.as_raw_fd())?;
            if !regular(&st) || st.st_nlink != 1 || st.st_uid != unsafe { libc::geteuid() } {
                return Err(UNSAFE_OVERWRITE);
            }
            if unsafe { libc::flock(left.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
                return Err(CHANGED);
            }
            check_entry(parent, leaf, Some(&st), true)?;
            if unsafe { libc::unlinkat(parent, leaf.as_ptr(), 0) } < 0 {
                return Err(err());
            }
            open_at(parent, leaf, flags, 0o600)
        }
        opened => opened,
    }
    .map_err(|failed| if failed == EXISTS { CHANGED } else { failed })?;
    if unsafe { libc::flock(new.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(CHANGED);
    }
    Ok(new)
}
fn name(raw: &[u8]) -> Result<CString> {
    CString::new(raw).map_err(|_| DENIED)
}
fn open_at(
    parent: RawFd,
    leaf: &CString,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<OwnedFd> {
    let fd = unsafe {
        libc::openat(
            parent,
            leaf.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        Err(err())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}
fn info(fd: RawFd) -> Result<libc::stat> {
    let mut st = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        Err(err())
    } else {
        Ok(st)
    }
}
fn entry(parent: RawFd, leaf: &CString) -> Result<libc::stat> {
    let mut st = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(parent, leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        Err(err())
    } else {
        Ok(st)
    }
}
fn regular(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFREG
}
fn same(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}
fn components(path: &[u8]) -> Result<Vec<CString>> {
    if path.first() != Some(&b'/') || path.len() > MAX_PATH || path.last() == Some(&b'/') {
        return Err(DENIED);
    }
    let mut parts = Vec::new();
    for p in path[1..].split(|b| *b == b'/') {
        if p.is_empty() || p == b"." || p == b".." {
            return Err(DENIED);
        }
        parts.push(name(p)?);
    }
    if parts.is_empty() {
        return Err(DENIED);
    }
    Ok(parts)
}

// Walk each actual directory without following aliases. A write may create
// previously missing directories, as the existing authorized operation does.
fn parent(parts: &[CString], create: bool) -> Result<OwnedFd> {
    let flags = SEARCH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let mut fd = open_at(libc::AT_FDCWD, &name(b"/")?, flags, 0)?;
    for part in &parts[..parts.len() - 1] {
        let next = match open_at(fd.as_raw_fd(), part, flags, 0) {
            Err(MISSING) if create => {
                if unsafe { libc::mkdirat(fd.as_raw_fd(), part.as_ptr(), 0o777) } < 0 {
                    let failed = err();
                    if failed != EXISTS {
                        return Err(failed);
                    }
                }
                open_at(fd.as_raw_fd(), part, flags, 0)?
            }
            other => other?,
        };
        fd = next;
    }
    if create {
        // Match the existing write's readable verified parent requirement.
        fd = open_at(
            fd.as_raw_fd(),
            &name(b".")?,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )?;
    }
    Ok(fd)
}
fn still_parent(parts: &[CString], fd: RawFd) -> Result<()> {
    let current = parent(parts, false).map_err(|_| CHANGED)?;
    if !same(&info(current.as_raw_fd())?, &info(fd)?) {
        return Err(CHANGED);
    }
    Ok(())
}
fn check_entry(
    fd: RawFd,
    leaf: &CString,
    previous: Option<&libc::stat>,
    single: bool,
) -> Result<()> {
    match (previous, entry(fd, leaf)) {
        (None, Err(MISSING)) => Ok(()),
        (Some(old), Ok(now))
            if same(old, &now) && regular(&now) && (!single || now.st_nlink == 1) =>
        {
            Ok(())
        }
        _ => Err(CHANGED),
    }
}
struct Temp<'a> {
    parent: RawFd,
    leaf: &'a CString,
    owned: bool,
    identity: Option<libc::stat>,
}
impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if self.owned {
            // Do not remove a replacement name installed by another actor.
            if let (Some(own), Ok(now)) = (&self.identity, entry(self.parent, self.leaf)) {
                if same(own, &now) {
                    unsafe {
                        libc::unlinkat(self.parent, self.leaf.as_ptr(), 0);
                    }
                }
            }
        }
    }
}

pub struct Output {
    pub data: Vec<u8>,
    pub truncated: bool,
}
pub fn operate(op: u8, path: &[u8], input: &[u8]) -> Result<Output> {
    if !matches!(op, READ | WRITE | DELETE)
        || input.len() > MAX_BYTES
        || (op != WRITE && !input.is_empty())
    {
        return Err(DENIED);
    }
    let parts = components(path)?;
    let dir = parent(&parts, op == WRITE)?;
    let fd = dir.as_raw_fd();
    let leaf = parts.last().ok_or(DENIED)?;
    let mut output = Output {
        data: Vec::new(),
        truncated: false,
    };
    match op {
        READ => {
            let before = entry(fd, leaf)?;
            if !regular(&before) {
                return Err(UNSAFE);
            }
            if before.st_nlink != 1 {
                return Err(HARD_LINK);
            }
            let opened = open_at(
                fd,
                leaf,
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
                0,
            )?;
            let st = info(opened.as_raw_fd())?;
            if !regular(&st) {
                return Err(UNSAFE);
            }
            if st.st_nlink != 1 {
                return Err(HARD_LINK);
            }
            if !same(&before, &st) {
                return Err(CHANGED);
            }
            if st.st_size < 0 || st.st_size as u64 > MAX_BYTES as u64 {
                return Err(TOO_LARGE);
            }
            still_parent(&parts, fd)?;
            File::from(opened)
                .take((MAX_BYTES + 1) as u64)
                .read_to_end(&mut output.data)
                .map_err(|error| code(&error))?;
            output.truncated = output.data.len() > MAX_BYTES;
            output.data.truncate(MAX_BYTES);
        }
        WRITE => {
            let previous = match entry(fd, leaf) {
                Ok(st) if regular(&st) && st.st_nlink == 1 => Some(st),
                Ok(_) => return Err(UNSAFE_OVERWRITE),
                Err(MISSING) => None,
                Err(code) => return Err(code),
            };
            still_parent(&parts, fd)?;
            let tmp = new_name(leaf)?;
            let new = create_new(fd, &tmp)?;
            let mut cleanup = Temp {
                parent: fd,
                leaf: &tmp,
                owned: true,
                identity: None,
            };
            let mut file = File::from(new);
            let written = info(file.as_raw_fd())?;
            cleanup.identity = Some(written);
            file.write_all(input).map_err(|error| code(&error))?;
            file.sync_all().map_err(|error| code(&error))?;
            still_parent(&parts, fd)?;
            check_entry(fd, leaf, previous.as_ref(), true)?;
            check_entry(fd, &tmp, Some(&written), true)?;
            if let Some(old) = previous.as_ref() {
                // Same file for everybody else: its owner, group and permissions stay.
                let raw = file.as_raw_fd();
                keep_label(fd, leaf, raw)?;
                if (written.st_uid, written.st_gid) != (old.st_uid, old.st_gid)
                    && unsafe { libc::fchown(raw, old.st_uid, old.st_gid) } < 0
                {
                    return Err(OWNER);
                }
                if unsafe { libc::fchmod(raw, old.st_mode & 0o777) } < 0 {
                    return Err(DENIED);
                }
                keep_acl(fd, leaf, raw)?;
            }
            if unsafe { libc::renameat(fd, tmp.as_ptr(), fd, leaf.as_ptr()) } < 0 {
                return Err(err());
            }
            cleanup.owned = false;
        }
        DELETE => {
            let previous = entry(fd, leaf)?;
            // The original delete permits removing a regular hard-link
            // name, unlike read/overwrite. No bytes are exposed by unlink.
            if !regular(&previous) {
                return Err(UNSAFE);
            }
            still_parent(&parts, fd)?;
            check_entry(fd, leaf, Some(&previous), false)?;
            if unsafe { libc::unlinkat(fd, leaf.as_ptr(), 0) } < 0 {
                return Err(err());
            }
        }
        _ => return Err(DENIED),
    }
    Ok(output)
}

// c"..." literals need a newer compiler than the pinned one.
#[cfg(target_os = "linux")]
const POSIX_ACL: &std::ffi::CStr =
    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(b"system.posix_acl_access\0") };

#[cfg(target_os = "linux")]
fn old_path(parent: RawFd, leaf: &CString) -> Result<CString> {
    name(&[format!("/proc/self/fd/{parent}/").as_bytes(), leaf.as_bytes()].concat())
}

/// Gives the new file one attribute of the old one, if that has it.
#[cfg(target_os = "linux")]
fn keep_attribute(old: &CString, attribute: &std::ffi::CStr, new: RawFd) -> Result<()> {
    let mut value = vec![0u8; 65536];
    let size =
        unsafe { libc::lgetxattr(old.as_ptr(), attribute.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if size < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENODATA) | Some(libc::ENOTSUP) => Ok(()),
            _ => Err(OWNER),
        };
    }
    let value = &value[..size as usize];
    let mut now = vec![0u8; 65536];
    let present = unsafe { libc::fgetxattr(new, attribute.as_ptr(), now.as_mut_ptr().cast(), now.len()) };
    if present == size && &now[..value.len()] == value {
        return Ok(());
    }
    if unsafe { libc::fsetxattr(new, attribute.as_ptr(), value.as_ptr().cast(), value.len(), 0) } < 0 {
        return Err(OWNER);
    }
    Ok(())
}

/// Gives the new file the access list of the old one. Without it the group bits, which are the
/// mask of a list, would become what the owning group may do, and everybody named in it lose access.
#[cfg(target_os = "linux")]
fn keep_acl(parent: RawFd, leaf: &CString, new: RawFd) -> Result<()> {
    keep_attribute(&old_path(parent, leaf)?, POSIX_ACL, new)
}

/// Gives the new file the SELinux label and the user attributes of the old one, while it still
/// belongs to this account. Without the label the service that reads the file may no longer do so.
#[cfg(target_os = "linux")]
fn keep_label(parent: RawFd, leaf: &CString, new: RawFd) -> Result<()> {
    let old = old_path(parent, leaf)?;
    let mut names = vec![0u8; 65536];
    let size = unsafe { libc::llistxattr(old.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if size < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ENOTSUP) {
        return Err(OWNER);
    }
    for attribute in names[..size.max(0) as usize].split(|b| *b == 0).filter(|n| n.starts_with(b"user.")) {
        keep_attribute(&old, &name(attribute)?, new)?;
    }
    // A label has a meaning, and can be set, only where SELinux is active.
    if std::path::Path::new("/sys/fs/selinux/enforce").exists() {
        keep_attribute(&old, &name(b"security.selinux")?, new)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn keep_label(_parent: RawFd, _leaf: &CString, _new: RawFd) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn keep_acl(parent: RawFd, leaf: &CString, new: RawFd) -> Result<()> {
    let old = open_at(parent, leaf, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0)
        .map_err(|_| OWNER)?;
    if unsafe { libc::fcopyfile(old.as_raw_fd(), new, std::ptr::null_mut(), libc::COPYFILE_ACL) } < 0 {
        return Err(OWNER);
    }
    Ok(())
}

// Same wire-independent implementation for the Agent's already-authorized
// current account. No child privilege transitions occur inside this ABI.
#[allow(dead_code)]
#[no_mangle]
pub unsafe extern "C" fn drlink_file_op_v1(
    op: u8,
    path: *const u8,
    path_len: usize,
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    truncated: *mut u8,
) -> i32 {
    if path.is_null()
        || path_len == 0
        || path_len > MAX_PATH
        || input_len > MAX_BYTES
        || (input_len != 0 && input.is_null())
        || out_len.is_null()
        || truncated.is_null()
        || (op == READ && (out.is_null() || out_cap < MAX_BYTES))
    {
        return DENIED;
    }
    let input = if input_len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(input, input_len)
    };
    match operate(op, std::slice::from_raw_parts(path, path_len), input) {
        Ok(result) => {
            if result.data.len() > out_cap {
                return DENIED;
            }
            if !result.data.is_empty() {
                std::ptr::copy_nonoverlapping(result.data.as_ptr(), out, result.data.len());
            }
            *out_len = result.data.len();
            *truncated = u8::from(result.truncated);
            0
        }
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_replaced_file_keeps_its_permissions_and_a_new_one_is_private() {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("drlink-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (leaf, before, after) in [
            ("script", Some(0o755), 0o755),
            ("page", Some(0o644), 0o644),
            ("new", None, 0o600),
        ] {
            let path = dir.join(leaf);
            if let Some(mode) = before {
                std::fs::write(&path, "old").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            assert!(operate(WRITE, path.to_str().unwrap().as_bytes(), b"new").is_ok());
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                after,
                "{leaf}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_replaced_file_keeps_its_access_list() {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("drlink-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list");
        std::fs::write(&path, "old").unwrap();
        // user::rw-, group::---, group:34567:rw-, mask::rw-, other::---
        let mut list = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (4, 0, u32::MAX),
            (8, 6, 34567),
            (16, 6, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            list.extend(tag.to_le_bytes());
            list.extend(perm.to_le_bytes());
            list.extend(id.to_le_bytes());
        }
        let target = CString::new(path.to_str().unwrap()).unwrap();
        let attribute = POSIX_ACL;
        let set = unsafe {
            libc::setxattr(target.as_ptr(), attribute.as_ptr(), list.as_ptr().cast(), list.len(), 0)
        };
        if set == 0 {
            assert!(operate(WRITE, path.to_str().unwrap().as_bytes(), b"new").is_ok());
            let mut now = vec![0u8; 1024];
            let size = unsafe {
                libc::getxattr(target.as_ptr(), attribute.as_ptr(), now.as_mut_ptr().cast(), now.len())
            };
            assert_eq!(&now[..size.max(0) as usize], &list[..]);
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_replaced_file_keeps_its_user_attributes() {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("drlink-attribute-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("page");
        std::fs::write(&path, "old").unwrap();
        // An attribute of a file that is read-only afterwards must arrive as well.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let target = CString::new(path.to_str().unwrap()).unwrap();
        let attribute = CString::new("user.drlink.origin").unwrap();
        let set = unsafe { libc::setxattr(target.as_ptr(), attribute.as_ptr(), b"kept".as_ptr().cast(), 4, 0) };
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        if set == 0 {
            assert!(operate(WRITE, path.to_str().unwrap().as_bytes(), b"new").is_ok());
            let mut now = [0u8; 16];
            let size = unsafe {
                libc::getxattr(target.as_ptr(), attribute.as_ptr(), now.as_mut_ptr().cast(), now.len())
            };
            assert_eq!(&now[..size.max(0) as usize], b"kept");
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o444);
        } else {
            eprintln!("user attributes are not supported in the temporary directory: not tested");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_that_cannot_be_made_says_why() {
        let long = "n".repeat(300);
        let path = format!("{}/{long}/file", std::fs::canonicalize(std::env::temp_dir()).unwrap().display());
        assert_eq!(operate(WRITE, path.as_bytes(), b"new").err(), Some(NAME_TOO_LONG));
        if std::path::Path::new("/proc/self").exists() {
            // procfs takes no new folder at all: still a refusal, not a reason that it did not give.
            assert_eq!(operate(WRITE, b"/proc/drlink-missing/file", b"new").err(), Some(MISSING));
        }
    }
}
