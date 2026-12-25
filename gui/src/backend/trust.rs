use std::ffi::{CStr, CString};

const SERVICE_USER: &CStr = c"rustmin-vpn";
/// Its members may control the service.
pub const CONTROL_GROUP: &CStr = c"rustmin-vpn";
const MAX_PASSWD_BUFFER: usize = 1024 * 1024;
const MAX_GROUPS: usize = 65_536;

pub fn is_trusted_daemon_uid(uid: u32) -> bool {
    accepts(uid, unsafe { libc::geteuid() }, || {
        system_user_uid(SERVICE_USER)
    })
}

pub fn accepts(uid: u32, own_uid: u32, service_uid: impl FnOnce() -> Option<u32>) -> bool {
    uid == 0 || uid == own_uid || service_uid() == Some(uid)
}

pub fn system_user_uid(name: &CStr) -> Option<u32> {
    let mut buffer = vec![0 as libc::c_char; 1024];
    loop {
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        match status {
            0 => return (!found.is_null()).then_some(entry.pw_uid),
            libc::EINTR => {}
            libc::ERANGE if buffer.len() < MAX_PASSWD_BUFFER => {
                buffer.resize(buffer.len() * 2, 0);
            }
            _ => return None,
        }
    }
}

/// `None` when the group does not exist or the account database does not answer.
pub fn own_user_in_group(name: &CStr) -> Option<bool> {
    let group = group_id(name)?;
    let (user, primary) = own_account()?;
    let mut count = 64;
    let mut groups = vec![0 as libc::gid_t; count as usize];
    loop {
        let known = groups.len();
        // SAFETY: `groups` has room for `count` entries and `user` ends with a zero byte.
        let found =
            unsafe { libc::getgrouplist(user.as_ptr(), primary, groups.as_mut_ptr(), &mut count) };
        let count_now = usize::try_from(count).ok()?;
        if found >= 0 {
            return Some(groups[..count_now.min(known)].contains(&group));
        }
        if count_now <= known || count_now > MAX_GROUPS {
            return None;
        }
        groups.resize(count_now, 0);
    }
}

fn group_id(name: &CStr) -> Option<libc::gid_t> {
    let mut buffer = vec![0 as libc::c_char; 1024];
    loop {
        // SAFETY: a zeroed `group` is valid, and the pointers live until the call returns.
        let mut entry: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        match status {
            0 => return (!found.is_null()).then_some(entry.gr_gid),
            libc::EINTR => {}
            libc::ERANGE if buffer.len() < MAX_PASSWD_BUFFER => {
                buffer.resize(buffer.len() * 2, 0);
            }
            _ => return None,
        }
    }
}

fn own_account() -> Option<(CString, libc::gid_t)> {
    let mut buffer = vec![0 as libc::c_char; 1024];
    loop {
        // SAFETY: a zeroed `passwd` is valid, and the pointers live until the call returns.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        match status {
            0 if found.is_null() => return None,
            // SAFETY: the name points into `buffer`, which is still alive here.
            0 => {
                let name = unsafe { CStr::from_ptr(entry.pw_name) }.to_owned();
                return Some((name, entry.pw_gid));
            }
            libc::EINTR => {}
            libc::ERANGE if buffer.len() < MAX_PASSWD_BUFFER => {
                buffer.resize(buffer.len() * 2, 0);
            }
            _ => return None,
        }
    }
}
