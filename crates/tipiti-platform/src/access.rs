//! Access lists of Windows. Directories below `C:\ProgramData` let every local
//! user read their files unless they have a list of their own.

use std::{ffi::c_void, io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            SE_FILE_OBJECT, SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// Memory that the system allocated for its caller.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function that asks for `LocalFree`.
        unsafe { LocalFree(self.0) };
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and nobody else closes it.
        unsafe { CloseHandle(self.0) };
    }
}

/// Turns the result of a function that returns 0 for a failure into an error.
fn check(result: i32) -> io::Result<()> {
    if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Copies a text that ends with a zero.
///
/// # Safety
/// `text` must point to such a text.
unsafe fn read_wide(text: *const u16) -> String {
    // SAFETY: every unit up to the zero belongs to the text.
    let units = (0..).map(|n| unsafe { *text.add(n) }).take_while(|unit| *unit != 0);
    String::from_utf16_lossy(&units.collect::<Vec<_>>())
}

/// The account that runs this process, such as `S-1-5-18` for the system.
fn current_user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the handle of the process needs no closing, and `token` receives one.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    let token = Handle(token);
    // Larger than any user with its identifier, and aligned for its pointer.
    let mut user = [0u64; 32];
    let mut length = 0;
    // SAFETY: the buffer has the given size, and the system reports one that is too small.
    check(unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &raw mut length,
        )
    })?;
    let mut text = null_mut();
    // SAFETY: the call above wrote a `TOKEN_USER`, whose identifier is in the same buffer.
    check(unsafe { ConvertSidToStringSidW((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, &raw mut text) })?;
    let text = Local(text.cast());
    // SAFETY: the system wrote a text that ends with a zero.
    Ok(unsafe { read_wide(text.0.cast()) })
}

/// Gives a directory and what is in it to the account of this process. Besides
/// it, only the system and administrators have access. Whoever created the
/// directory earlier loses it, because an owner could always change the list.
pub fn make_private(directory: &Path) -> io::Result<()> {
    let user = current_user()?;
    // P: nothing from the parent. OICI: also for files and directories inside.
    let list = format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})");
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the text ends with a zero, and `descriptor` receives the result.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(list.as_ref()).as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            null_mut(),
        )
    })?;
    let descriptor = Local(descriptor);
    let (mut owner, mut entries) = (null_mut(), null_mut());
    let (mut is_present, mut is_default) = (0, 0);
    // SAFETY: the descriptor is valid, and both results point into it.
    unsafe {
        check(GetSecurityDescriptorOwner(descriptor.0, &raw mut owner, &raw mut is_default))?;
        check(GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut is_present,
            &raw mut entries,
            &raw mut is_default,
        ))?;
    }
    // SAFETY: the path ends with a zero, and the descriptor outlives the call.
    let result = unsafe {
        SetNamedSecurityInfoW(
            wide(directory.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            null_mut(),
            entries,
            null_mut(),
        )
    };
    if result == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(result as i32)) }
}

/// The access list of a file as text, for tests.
#[cfg(test)]
pub fn sddl(path: &Path) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the path ends with a zero, and `descriptor` receives the result.
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let descriptor = Local(descriptor);
    let mut text = null_mut();
    // SAFETY: the descriptor is valid, and `text` receives the result.
    check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            null_mut(),
        )
    })?;
    let text = Local(text.cast());
    // SAFETY: the system wrote a text that ends with a zero.
    Ok(unsafe { read_wide(text.0.cast()) })
}
