//! Temporary runtime diagnostic probe for discovering native save/load RVAs.
//!
//! On Windows this IAT-patches `CreateFileW` in the game module's imports (from
//! `kernel32.dll` / `kernelbase.dll`) while forwarding every call to the original
//! function unchanged. Only matching user/save paths (or GENERIC_WRITE calls) are
//! logged together with their in-image return-address RVAs.

pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;

fn normalize_lower(path: &str) -> String {
    path.to_ascii_lowercase().replace('/', "\\")
}

pub fn file_mode(access: u32) -> &'static str {
    let read = access & (GENERIC_READ | FILE_READ_DATA) != 0;
    let write = access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA) != 0;
    match (read, write) {
        (true, true) => "RW",
        (false, true) => "W",
        _ => "R",
    }
}

pub fn is_skipped_path(path: &str) -> bool {
    let lower = normalize_lower(path);
    const SKIP: &[&str] = &[
        "\\windows\\",
        "\\system32\\",
        "\\temp\\",
        "shader",
        "cache",
        ".log",
        ".dll",
        "\\stayput\\",
    ];
    SKIP.iter().any(|needle| lower.contains(needle))
}

pub fn looks_like_user_or_save_data(path: &str) -> bool {
    let lower = normalize_lower(path);
    const MARKERS: &[&str] = &[
        "\\users\\",
        "\\documents\\",
        "\\appdata\\",
        "\\saved games\\",
        "\\savedgames\\",
        "\\savegames\\",
        "\\savegame",
        "\\saves\\",
        "\\save\\",
        "\\profiles\\",
        "\\profile\\",
        "\\userdata\\",
        "\\user data\\",
        "\\rockstar\\",
        "\\larpcity\\",
        "\\larp\\",
        "savegame",
        "save_",
        "save-",
        "profile",
        "slot",
        ".sav",
        ".save",
        ".json",
        ".bin",
        ".dat",
        ".xml",
        ".ini",
        ".cfg",
        ".prof",
    ];
    MARKERS.iter().any(|needle| lower.contains(needle))
}

pub fn should_log_call(path: &str, access: u32, probe_all_files: bool) -> bool {
    if is_skipped_path(path) {
        return false;
    }
    probe_all_files || (access & GENERIC_WRITE) != 0 || looks_like_user_or_save_data(path)
}

/// Formats return addresses inside `[base, base + image_size)` as `+0xRVA`.
pub fn format_rva_frames(frames: &[u64], base: u64, image_size: u64) -> String {
    let mut out: Vec<String> = Vec::new();
    if base != 0 && image_size != 0 {
        let end = base.saturating_add(image_size);
        for &addr in frames {
            if addr >= base && addr < end {
                out.push(format!("+0x{:X}", addr - base));
            }
        }
    }
    out.join(", ")
}

pub fn format_probe_line(
    path: &str,
    access: u32,
    frames: &[u64],
    base: u64,
    image_size: u64,
) -> String {
    format!(
        "[PROBE] CreateFileW mode={} path={} frames=[{}]",
        file_mode(access),
        path,
        format_rva_frames(frames, base, image_size)
    )
}

#[cfg(windows)]
mod imp {
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryW,
    };
    use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};

    use crate::log;
    use crate::win::{is_callable, read_c_string, read_wide_string, safe_read, safe_read_bytes};

    type CreateFileWFn = unsafe extern "system" fn(
        *const u16,
        u32,
        u32,
        *const c_void,
        u32,
        u32,
        *mut c_void,
    ) -> *mut c_void;
    type RtlCaptureStackBackTraceFn =
        unsafe extern "system" fn(u32, u32, *mut *mut c_void, *mut u32) -> u16;

    struct PatchedEntry {
        addr: usize,
        original: usize,
    }

    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
    static PROBE_BASE: AtomicU64 = AtomicU64::new(0);
    static IMAGE_SIZE: AtomicU64 = AtomicU64::new(0);
    static PROBE_ALL: AtomicBool = AtomicBool::new(false);
    static ENABLED: AtomicBool = AtomicBool::new(false);
    static CAPTURE_BT: AtomicUsize = AtomicUsize::new(0);
    static PATCHED: Mutex<Vec<PatchedEntry>> = Mutex::new(Vec::new());

    thread_local! {
        static IN_PROBE: Cell<bool> = const { Cell::new(false) };
    }

    struct ReentryGuard;

    impl ReentryGuard {
        fn enter() -> Option<Self> {
            IN_PROBE.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    Some(ReentryGuard)
                }
            })
        }
    }

    impl Drop for ReentryGuard {
        fn drop(&mut self) {
            IN_PROBE.with(|flag| flag.set(false));
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn resolve_rtl_capture_stack_backtrace() -> Option<RtlCaptureStackBackTraceFn> {
        let name = wide("ntdll.dll");
        // SAFETY: NUL-terminated UTF-16 module name.
        let mut h = unsafe { GetModuleHandleW(name.as_ptr()) };
        if h.is_null() {
            // SAFETY: NUL-terminated UTF-16 module name.
            h = unsafe { LoadLibraryW(name.as_ptr()) };
        }
        if h.is_null() {
            return None;
        }
        // SAFETY: GetProcAddress with NUL-terminated export name on a valid module handle.
        unsafe {
            GetProcAddress(h, b"RtlCaptureStackBackTrace\0".as_ptr()).map(|p| {
                std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    RtlCaptureStackBackTraceFn,
                >(p)
            })
        }
    }

    fn read_u32_checked(addr: usize) -> Option<u32> {
        safe_read::<u32>(addr)
    }

    /// Returns `(image_size, import_directory_rva, import_directory_size)` for a PE32+ image.
    fn parse_pe_imports(base: u64) -> Result<(u64, u64, u64), String> {
        let b = usize::try_from(base).map_err(|_| "invalid base".to_string())?;
        let mut dos = [0u8; 64];
        if !safe_read_bytes(b, &mut dos) {
            return Err("PE DOS header unreadable".to_string());
        }
        if dos[0] != b'M' || dos[1] != b'Z' {
            return Err("PE DOS signature mismatch".to_string());
        }
        let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
        if !(0x40..0x4000).contains(&e_lfanew) {
            return Err(format!("invalid e_lfanew 0x{e_lfanew:X}"));
        }
        let nt = b
            .checked_add(e_lfanew)
            .ok_or_else(|| "NT header overflow".to_string())?;
        if read_u32_checked(nt) != Some(0x0000_4550) {
            return Err("PE signature mismatch".to_string());
        }
        let opt = nt
            .checked_add(24)
            .ok_or_else(|| "optional header overflow".to_string())?;
        let magic =
            safe_read::<u16>(opt).ok_or_else(|| "optional header unreadable".to_string())?;
        let data_dir_off: usize = match magic {
            0x20B => 0x70, // PE32+
            0x10B => 0x60, // PE32
            _ => return Err(format!("unknown PE optional header magic 0x{magic:X}")),
        };
        let size_of_image = read_u32_checked(opt + 0x38)
            .ok_or_else(|| "SizeOfImage unreadable".to_string())?
            as u64;
        let import_rva = read_u32_checked(opt + data_dir_off)
            .ok_or_else(|| "import directory RVA unreadable".to_string())?
            as u64;
        let import_size = read_u32_checked(opt + data_dir_off + 4)
            .ok_or_else(|| "import directory size unreadable".to_string())?
            as u64;
        if size_of_image == 0 || import_rva == 0 {
            return Err("PE has no import directory".to_string());
        }
        Ok((size_of_image, import_rva, import_size))
    }

    fn is_relevant_dll(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower == "kernel32.dll"
            || lower == "kernelbase.dll"
            || lower.starts_with("api-ms-win-core-file-")
    }

    /// Collects `(iat_entry_addr, current_pointer)` for every game-module IAT slot importing
    /// `CreateFileW` from kernel32/kernelbase.
    fn find_create_file_w_iat_entries(
        base: u64,
        import_rva: u64,
        import_size: u64,
    ) -> Vec<(usize, usize)> {
        let mut entries = Vec::new();
        let Ok(b) = usize::try_from(base) else {
            return entries;
        };
        let Some(import_addr) = b.checked_add(import_rva as usize) else {
            return entries;
        };
        let max_descs = ((import_size as usize) / 20).clamp(1, 4096);
        let thunk_size: usize = if std::mem::size_of::<usize>() == 8 {
            8
        } else {
            4
        };
        for i in 0..max_descs {
            let Some(desc) = import_addr.checked_add(i * 20) else {
                break;
            };
            let (Some(orig_first), Some(name_rva), Some(first_thunk)) = (
                safe_read::<u32>(desc),
                safe_read::<u32>(desc + 0x0C),
                safe_read::<u32>(desc + 0x10),
            ) else {
                break;
            };
            if orig_first == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva == 0 || first_thunk == 0 {
                continue;
            }
            let Some(dll_ptr) = b.checked_add(name_rva as usize) else {
                continue;
            };
            let Some(dll_name) = read_c_string(dll_ptr, 260) else {
                continue;
            };
            if !is_relevant_dll(&dll_name) {
                continue;
            }
            let lookup_rva = if orig_first != 0 {
                orig_first
            } else {
                first_thunk
            };
            let Some(lookup_addr) = b.checked_add(lookup_rva as usize) else {
                continue;
            };
            for idx in 0..16384usize {
                let Some(thunk_addr) = lookup_addr.checked_add(idx * thunk_size) else {
                    break;
                };
                let thunk = if thunk_size == 8 {
                    match safe_read::<u64>(thunk_addr) {
                        Some(v) => v,
                        None => break,
                    }
                } else {
                    match safe_read::<u32>(thunk_addr) {
                        Some(v) => u64::from(v),
                        None => break,
                    }
                };
                if thunk == 0 {
                    break;
                }
                if thunk_size == 8 && (thunk & 0x8000_0000_0000_0000) != 0 {
                    continue; // import by ordinal
                }
                if thunk_size == 4 && (thunk & 0x8000_0000) != 0 {
                    continue;
                }
                let name_rva_entry = (thunk & 0x7FFF_FFFF) as usize;
                let Some(name_ptr) = b.checked_add(name_rva_entry + 2) else {
                    continue;
                };
                if read_c_string(name_ptr, 256).as_deref() == Some("CreateFileW") {
                    let Some(iat_addr) = b
                        .checked_add(first_thunk as usize)
                        .and_then(|a| a.checked_add(idx * thunk_size))
                    else {
                        continue;
                    };
                    let current = if thunk_size == 8 {
                        safe_read::<u64>(iat_addr).map(|v| v as usize)
                    } else {
                        safe_read::<u32>(iat_addr).map(|v| v as usize)
                    };
                    if let Some(current) = current {
                        entries.push((iat_addr, current));
                    }
                }
            }
        }
        entries
    }

    fn patch_iat_entry(addr: usize, new_ptr: usize) -> bool {
        let mut old_prot = 0u32;
        // SAFETY: writes an 8/4-byte aligned IAT slot under VirtualProtect, then restores protection.
        unsafe {
            if VirtualProtect(
                addr as *const c_void,
                std::mem::size_of::<usize>(),
                PAGE_READWRITE,
                &mut old_prot,
            ) == 0
            {
                return false;
            }
            std::ptr::write_volatile(addr as *mut usize, new_ptr);
            let mut tmp = 0u32;
            let _ = VirtualProtect(
                addr as *const c_void,
                std::mem::size_of::<usize>(),
                old_prot,
                &mut tmp,
            );
        }
        true
    }

    unsafe extern "system" fn create_file_w_detour(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void {
        let orig_addr = ORIGINAL.load(Ordering::Acquire);
        if orig_addr == 0 {
            return usize::MAX as *mut c_void; // INVALID_HANDLE_VALUE
        }
        // SAFETY: original pointer came from the game module's resolved CreateFileW IAT slot.
        let original: CreateFileWFn = unsafe { std::mem::transmute(orig_addr) };
        // Call the original immediately with identical arguments and return its result unchanged.
        let result = unsafe {
            original(
                file_name,
                desired_access,
                share_mode,
                security_attributes,
                creation_disposition,
                flags_and_attributes,
                template_file,
            )
        };
        if ENABLED.load(Ordering::Relaxed) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                probe_call(file_name, desired_access);
            }));
        }
        result
    }

    fn probe_call(file_name: *const u16, desired_access: u32) {
        let Some(_guard) = ReentryGuard::enter() else {
            return;
        };
        let Some(path) = read_wide_string(file_name, 1024) else {
            return;
        };
        if path.is_empty() {
            return;
        }
        if !super::should_log_call(&path, desired_access, PROBE_ALL.load(Ordering::Relaxed)) {
            return;
        }
        let mut raw_frames = [std::ptr::null_mut::<c_void>(); 12];
        let mut count = 0usize;
        let bt_addr = CAPTURE_BT.load(Ordering::Acquire);
        if bt_addr != 0 {
            // SAFETY: resolved ntdll!RtlCaptureStackBackTrace entrypoint.
            let capture: RtlCaptureStackBackTraceFn = unsafe { std::mem::transmute(bt_addr) };
            count =
                unsafe { capture(1, 12, raw_frames.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        }
        let count = count.min(raw_frames.len());
        let mut frames = Vec::with_capacity(count);
        for ptr in raw_frames.iter().take(count) {
            let addr = *ptr as usize as u64;
            if addr != 0 {
                frames.push(addr);
            }
        }
        let line = super::format_probe_line(
            &path,
            desired_access,
            &frames,
            PROBE_BASE.load(Ordering::Relaxed),
            IMAGE_SIZE.load(Ordering::Relaxed),
        );
        log::probe_line(&line);
    }

    /// Installs the CreateFileW IAT patch on the game module. Returns the number of patched entries.
    pub fn install(base: u64, probe_all_files: bool) -> Result<usize, String> {
        if ENABLED.load(Ordering::Acquire) {
            return Ok(0);
        }
        let (image_size, import_rva, import_size) = parse_pe_imports(base)?;
        let entries = find_create_file_w_iat_entries(base, import_rva, import_size);
        if entries.is_empty() {
            return Err(
                "CreateFileW import not found in kernel32/kernelbase IAT of game module"
                    .to_string(),
            );
        }
        let original = entries[0].1;
        if !is_callable(original) {
            return Err(format!(
                "resolved CreateFileW pointer 0x{original:X} is not executable"
            ));
        }
        for (_, ptr) in &entries {
            if *ptr != original {
                log::warn(&format!(
                    "CreateFileW IAT entries resolve to different addresses (0x{ptr:X} vs 0x{original:X}); using first"
                ));
                break;
            }
        }
        let capture = resolve_rtl_capture_stack_backtrace();
        if capture.is_none() {
            log::warn("RtlCaptureStackBackTrace unavailable; probe frames will be empty");
        }
        PROBE_BASE.store(base, Ordering::Release);
        IMAGE_SIZE.store(image_size, Ordering::Release);
        PROBE_ALL.store(probe_all_files, Ordering::Release);
        ORIGINAL.store(original, Ordering::Release);
        CAPTURE_BT.store(capture.map(|f| f as usize).unwrap_or(0), Ordering::Release);
        ENABLED.store(true, Ordering::Release);

        let detour_addr = create_file_w_detour as *const () as usize;
        let mut patched: Vec<PatchedEntry> = Vec::with_capacity(entries.len());
        for (addr, current) in entries {
            if current == detour_addr {
                continue;
            }
            if patch_iat_entry(addr, detour_addr) {
                patched.push(PatchedEntry {
                    addr,
                    original: current,
                });
            } else {
                log::warn(&format!(
                    "VirtualProtect failed for CreateFileW IAT entry 0x{addr:X}"
                ));
            }
        }
        if patched.is_empty() {
            ENABLED.store(false, Ordering::Release);
            ORIGINAL.store(0, Ordering::Release);
            return Err("failed to patch any CreateFileW IAT entry".to_string());
        }
        let count = patched.len();
        {
            let mut guard = PATCHED.lock().unwrap_or_else(|e| e.into_inner());
            *guard = patched;
        }
        Ok(count)
    }

    /// Restores patched IAT entries (best effort, thread-safe with the detour's atomic state).
    pub fn uninstall() {
        ENABLED.store(false, Ordering::Release);
        let entries = {
            let mut guard = PATCHED.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let detour_addr = create_file_w_detour as *const () as usize;
        for entry in entries {
            if let Some(current) = safe_read::<usize>(entry.addr) {
                if current == detour_addr {
                    let _ = patch_iat_entry(entry.addr, entry.original);
                }
            }
        }
        ORIGINAL.store(0, Ordering::Release);
        CAPTURE_BT.store(0, Ordering::Release);
    }
}

#[cfg(windows)]
pub use imp::{install, uninstall};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_filters_noise_paths() {
        for path in [
            r"C:\Windows\System32\foo.dat",
            r"C:\Games\Game\Temp\save.json",
            r"C:\Games\Game\shaders\blob.bin",
            r"C:\Games\Game\cache\data.bin",
            r"C:\Games\Game\StayPut\StayPut.log",
            r"C:\Games\Game\plugin.dll",
            r"C:\Users\me\AppData\Local\Temp\x.sav",
        ] {
            assert!(is_skipped_path(path), "expected skip: {path}");
        }
        assert!(!is_skipped_path(r"C:\Users\me\Documents\Game\save.json"));
    }

    #[test]
    fn filter_requires_write_user_path_or_probe_all() {
        let generic_read = GENERIC_READ;
        let generic_write = GENERIC_WRITE;

        assert!(should_log_call(
            r"C:\Games\Game\data\blob.pak",
            generic_write,
            false
        ));
        assert!(!should_log_call(
            r"C:\Games\Game\data\blob.pak",
            generic_read,
            false
        ));
        assert!(should_log_call(
            r"C:\Users\me\Documents\Game\slot01.json",
            generic_read,
            false
        ));
        assert!(!should_log_call(
            r"C:\Games\Game\Temp\slot01.json",
            generic_write,
            false
        ));
        assert!(should_log_call(
            r"C:\Games\Game\data\blob.pak",
            generic_read,
            true
        ));
        assert!(!should_log_call(
            r"C:\Games\Game\cache\blob.pak",
            generic_read,
            true
        ));
    }

    #[test]
    fn mode_and_line_formatting() {
        assert_eq!(file_mode(GENERIC_READ), "R");
        assert_eq!(file_mode(GENERIC_WRITE), "W");
        assert_eq!(file_mode(GENERIC_READ | GENERIC_WRITE), "RW");
        assert_eq!(file_mode(FILE_READ_DATA | FILE_WRITE_DATA), "RW");

        let base = 0x1_4000_0000u64;
        let image_size = 0x1000_0000u64;
        let frames = [
            base + 0x1234,
            0x7FFA_1234_5678, // outside image module (ntdll etc.)
            base + 0xABCD,
            base + image_size, // exclusive end
        ];
        let line = format_probe_line(
            r"C:\Users\me\Documents\save.json",
            GENERIC_READ | GENERIC_WRITE,
            &frames,
            base,
            image_size,
        );
        assert_eq!(
            line,
            r"[PROBE] CreateFileW mode=RW path=C:\Users\me\Documents\save.json frames=[+0x1234, +0xABCD]"
        );
    }

    #[test]
    fn empty_frames_format() {
        let line = format_probe_line(r"C:\save.sav", GENERIC_WRITE, &[], 0x1000, 0x100);
        assert_eq!(
            line,
            r"[PROBE] CreateFileW mode=W path=C:\save.sav frames=[]"
        );
    }
}
