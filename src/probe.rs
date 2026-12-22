//! Runtime file-open hook for binding StayPut sidecars to game save slots.
//!
//! On Windows this scans/logs file-open imports in the game module IAT, patches
//! `CreateFileW` / `CreateFileA` / `CreateFile2` IAT slots, and additionally installs
//! safe inline trampoline hooks on the `kernelbase.dll` exports (falling back to
//! `kernel32.dll`). Every detour calls the original function first with identical
//! arguments and returns its result unchanged.
//!
//! The hook always parses `SARC####~<hash>\v<N>` save paths and queues slot/version
//! events for the main tick thread. Detailed `[PROBE]` logging is optional.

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

fn read_access(access: u32) -> bool {
    access & (GENERIC_READ | FILE_READ_DATA) != 0
}

fn write_access(access: u32) -> bool {
    access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA) != 0
}

/// Parsed save path component: `...\SARC####~<hash>\v<N>[.new]\<file>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SarcPath {
    pub slot: String,
    pub version: u32,
    pub is_new: bool,
    pub file: String,
}

/// Slot id (`SARC####`) and game save version (`v<N>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotVersion {
    pub slot: String,
    pub version: u32,
}

/// File-open event queued by the IO thread for the main tick thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveIoEvent {
    Save(SlotVersion),
    Load(SlotVersion),
}

fn parse_sarc_slot(component: &str) -> Option<String> {
    let b = component.as_bytes();
    if b.len() < 9 || !b[..4].eq_ignore_ascii_case(b"SARC") {
        return None;
    }
    if !b[4..8].iter().all(|c| c.is_ascii_digit()) || b[8] != b'~' || b.len() == 9 {
        return None;
    }
    Some(format!("SARC{}", &component[4..8]))
}

fn parse_version_component(component: &str) -> Option<(u32, bool)> {
    let b = component.as_bytes();
    if b.is_empty() || !b[0].eq_ignore_ascii_case(&b'v') {
        return None;
    }
    let (digits, is_new) = if b.len() >= 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".new") {
        (&component[1..component.len() - 4], true)
    } else {
        (&component[1..], false)
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let version = digits.parse::<u32>().ok()?;
    Some((version, is_new))
}

/// Parses a Windows or slash-separated path containing a `SARC####~<hash>` component
/// followed by a `v<N>` / `v<N>.new` component and optional file component.
pub fn parse_sarc_path(path: &str) -> Option<SarcPath> {
    let parts: Vec<&str> = path
        .split(|c| c == '\\' || c == '/')
        .filter(|p| !p.is_empty())
        .collect();
    for i in 0..parts.len().saturating_sub(1) {
        let Some(slot) = parse_sarc_slot(parts[i]) else {
            continue;
        };
        let Some((version, is_new)) = parse_version_component(parts[i + 1]) else {
            continue;
        };
        let file = parts.get(i + 2).copied().unwrap_or("").to_string();
        return Some(SarcPath {
            slot,
            version,
            is_new,
            file,
        });
    }
    None
}

pub fn has_frame_at_rva(frames: &[u64], base: u64, image_size: u64, rva: u64) -> bool {
    if base == 0 || image_size == 0 {
        return false;
    }
    let Some(end) = base.checked_add(image_size) else {
        return false;
    };
    let Some(target) = base.checked_add(rva) else {
        return false;
    };
    target < end && frames.contains(&target)
}

/// Classifies a file open into a save/load event using the parsed SARC path and stack.
pub fn classify_parsed_file_open(
    info: &SarcPath,
    access: u32,
    frames: &[u64],
    base: u64,
    image_size: u64,
) -> Option<SaveIoEvent> {
    let slot_version = || SlotVersion {
        slot: info.slot.clone(),
        version: info.version,
    };
    if write_access(access) && info.is_new && info.file.eq_ignore_ascii_case("manifest") {
        return Some(SaveIoEvent::Save(slot_version()));
    }
    if read_access(access)
        && !write_access(access)
        && !info.is_new
        && !info.file.is_empty()
        && has_frame_at_rva(
            frames,
            base,
            image_size,
            crate::offsets::RVA_LOAD_FILE_STACK_MARKER,
        )
    {
        return Some(SaveIoEvent::Load(slot_version()));
    }
    None
}

pub fn classify_file_open(
    path: &str,
    access: u32,
    frames: &[u64],
    base: u64,
    image_size: u64,
) -> Option<SaveIoEvent> {
    let info = parse_sarc_path(path)?;
    classify_parsed_file_open(&info, access, frames, base, image_size)
}

static PENDING_IO_EVENTS: std::sync::Mutex<Vec<SaveIoEvent>> = std::sync::Mutex::new(Vec::new());

pub fn push_event(event: SaveIoEvent) {
    let mut guard = PENDING_IO_EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    guard.push(event);
}

/// Drains queued file-open events on the main tick thread.
pub fn take_events() -> Vec<SaveIoEvent> {
    let mut guard = PENDING_IO_EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *guard)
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
    api_name: &str,
    path: &str,
    access: u32,
    frames: &[u64],
    base: u64,
    image_size: u64,
) -> String {
    format!(
        "[PROBE] {} mode={} path={} frames=[{}]",
        api_name,
        file_mode(access),
        path,
        format_rva_frames(frames, base, image_size)
    )
}

/// Result summary returned by [`install`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallSummary {
    pub file_open_imports: usize,
    pub iat_patches: usize,
    pub inline_hooks: usize,
}

#[cfg(windows)]
mod imp {
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, SetLastError,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LoadLibraryW,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAlloc,
        VirtualFree, VirtualProtect,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread,
        SuspendThread, THREAD_SUSPEND_RESUME,
    };

    use crate::log;
    use crate::win::{is_callable, read_c_string, read_wide_string, safe_read, safe_read_bytes};
    use crate::x64;

    type CreateFileWFn = unsafe extern "system" fn(
        *const u16,
        u32,
        u32,
        *const c_void,
        u32,
        u32,
        *mut c_void,
    ) -> *mut c_void;
    type CreateFileAFn = unsafe extern "system" fn(
        *const u8,
        u32,
        u32,
        *const c_void,
        u32,
        u32,
        *mut c_void,
    ) -> *mut c_void;
    type CreateFile2Fn =
        unsafe extern "system" fn(*const u16, u32, u32, u32, *const c_void) -> *mut c_void;
    type RtlCaptureStackBackTraceFn =
        unsafe extern "system" fn(u32, u32, *mut *mut c_void, *mut u32) -> u16;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ApiKind {
        W,
        A,
        Two,
    }

    impl ApiKind {
        fn name(self) -> &'static str {
            match self {
                ApiKind::W => "CreateFileW",
                ApiKind::A => "CreateFileA",
                ApiKind::Two => "CreateFile2",
            }
        }

        fn from_func_name(name: &str) -> Option<Self> {
            match name.to_ascii_lowercase().as_str() {
                "createfilew" => Some(ApiKind::W),
                "createfilea" => Some(ApiKind::A),
                "createfile2" => Some(ApiKind::Two),
                _ => None,
            }
        }

        fn detour_addr(self) -> usize {
            match self {
                ApiKind::W => create_file_w_detour as *const () as usize,
                ApiKind::A => create_file_a_detour as *const () as usize,
                ApiKind::Two => create_file2_detour as *const () as usize,
            }
        }

        fn original_slot(self) -> &'static AtomicUsize {
            match self {
                ApiKind::W => &ORIGINAL_W,
                ApiKind::A => &ORIGINAL_A,
                ApiKind::Two => &ORIGINAL_TWO,
            }
        }
    }

    struct PatchedEntry {
        addr: usize,
        original: usize,
    }

    struct IatImport {
        dll: String,
        func: String,
        slot: usize,
        ptr: usize,
    }

    struct InlineHookPlan {
        api: ApiKind,
        target: usize,
        trampoline: usize,
        patch: Vec<u8>,
        original_bytes: Vec<u8>,
    }

    static ORIGINAL_W: AtomicUsize = AtomicUsize::new(0);
    static ORIGINAL_A: AtomicUsize = AtomicUsize::new(0);
    static ORIGINAL_TWO: AtomicUsize = AtomicUsize::new(0);
    static PROBE_BASE: AtomicU64 = AtomicU64::new(0);
    static IMAGE_SIZE: AtomicU64 = AtomicU64::new(0);
    static PROBE_ALL: AtomicBool = AtomicBool::new(false);
    static DETAIL_LOG: AtomicBool = AtomicBool::new(false);
    static ENABLED: AtomicBool = AtomicBool::new(false);
    static CAPTURE_BT: AtomicUsize = AtomicUsize::new(0);
    static PATCHED_IAT: Mutex<Vec<PatchedEntry>> = Mutex::new(Vec::new());
    static INLINE_HOOKS: Mutex<Vec<InlineHookPlan>> = Mutex::new(Vec::new());

    thread_local! {
        static IN_PROBE: Cell<bool> = const { Cell::new(false) };
        static CALL_DEPTH: Cell<u32> = const { Cell::new(0) };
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

    fn enter_call_depth() -> u32 {
        CALL_DEPTH.with(|d| {
            let prev = d.get();
            d.set(prev.saturating_add(1));
            prev
        })
    }

    fn leave_call_depth() {
        CALL_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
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

    /// Returns `(image_size, import_directory_rva, import_directory_size)` for a PE image.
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

    fn dll_is_log_category(lower: &str) -> bool {
        lower.contains("kernel32")
            || lower.contains("kernelbase")
            || lower.contains("api-ms-win-core-file")
            || lower.contains("ntdll")
    }

    fn dll_is_patch_category(lower: &str) -> bool {
        lower.contains("kernel32")
            || lower.contains("kernelbase")
            || lower.contains("api-ms-win-core-file")
    }

    fn func_is_file_open(lower: &str) -> bool {
        lower.contains("createfile") || lower.contains("openfile")
    }

    /// Scans the game module IAT and returns all file-open imports from relevant DLLs.
    fn scan_game_iat(base: u64, import_rva: u64, import_size: u64) -> Vec<IatImport> {
        let mut imports = Vec::new();
        let Ok(b) = usize::try_from(base) else {
            return imports;
        };
        let Some(import_addr) = b.checked_add(import_rva as usize) else {
            return imports;
        };
        let max_descs = if import_size > 0 {
            ((import_size as usize) / 20).clamp(1, 4096)
        } else {
            4096
        };
        let thunk_size: usize = if size_of::<usize>() == 8 { 8 } else { 4 };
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
            let dll_lower = dll_name.to_ascii_lowercase();
            if !dll_is_log_category(&dll_lower) {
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
                let Some(func_name) = read_c_string(name_ptr, 256) else {
                    continue;
                };
                let func_lower = func_name.to_ascii_lowercase();
                if !func_is_file_open(&func_lower) {
                    continue;
                }
                let Some(slot) = b
                    .checked_add(first_thunk as usize)
                    .and_then(|a| a.checked_add(idx * thunk_size))
                else {
                    continue;
                };
                let ptr = if thunk_size == 8 {
                    safe_read::<u64>(slot).map(|v| v as usize)
                } else {
                    safe_read::<u32>(slot).map(|v| v as usize)
                };
                if let Some(ptr) = ptr {
                    imports.push(IatImport {
                        dll: dll_name.clone(),
                        func: func_name,
                        slot,
                        ptr,
                    });
                }
            }
        }
        imports
    }

    fn patch_iat_entry(addr: usize, new_ptr: usize) -> bool {
        let mut old_prot = 0u32;
        // SAFETY: writes an aligned IAT slot under VirtualProtect, then restores protection.
        unsafe {
            if VirtualProtect(
                addr as *const c_void,
                size_of::<usize>(),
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
                size_of::<usize>(),
                old_prot,
                &mut tmp,
            );
        }
        true
    }

    fn patch_code_bytes(addr: usize, bytes: &[u8]) -> bool {
        let mut old_prot = 0u32;
        // SAFETY: temporarily makes the target code page RWX, writes bytes, restores protection.
        unsafe {
            if VirtualProtect(
                addr as *const c_void,
                bytes.len(),
                PAGE_EXECUTE_READWRITE,
                &mut old_prot,
            ) == 0
            {
                return false;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
            let mut tmp = 0u32;
            let _ = VirtualProtect(addr as *const c_void, bytes.len(), old_prot, &mut tmp);
            let _ = FlushInstructionCache(GetCurrentProcess(), addr as *const c_void, bytes.len());
        }
        true
    }

    struct SuspendedThreads {
        handles: Vec<HANDLE>,
    }

    impl Drop for SuspendedThreads {
        fn drop(&mut self) {
            for h in self.handles.drain(..) {
                // SAFETY: handles opened with THREAD_SUSPEND_RESUME and suspended successfully.
                unsafe {
                    let _ = ResumeThread(h);
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    fn suspend_other_threads() -> SuspendedThreads {
        let mut handles = Vec::new();
        // SAFETY: Toolhelp snapshot + thread enumeration; failures simply leave threads running.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return SuspendedThreads { handles };
            }
            let pid = GetCurrentProcessId();
            let tid = GetCurrentThreadId();
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32OwnerProcessID == pid && te.th32ThreadID != tid {
                        let h = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                        if !h.is_null() && h != INVALID_HANDLE_VALUE {
                            if SuspendThread(h) != u32::MAX {
                                handles.push(h);
                            } else {
                                let _ = CloseHandle(h);
                            }
                        }
                    }
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        SuspendedThreads { handles }
    }

    fn alloc_near(anchor: usize) -> Option<*mut u8> {
        const STEP: usize = 0x10_0000; // 1 MiB strides
        const MAX_DIST: usize = 0x7000_0000; // 1.75 GiB
        let aligned = anchor & !0xFFFF;
        let mut dist = STEP;
        while dist <= MAX_DIST {
            for cand in [aligned.checked_sub(dist), aligned.checked_add(dist)]
                .into_iter()
                .flatten()
            {
                if cand < 0x10000 {
                    continue;
                }
                // SAFETY: request a fresh executable page near the target function.
                let ptr = unsafe {
                    VirtualAlloc(
                        cand as *const c_void,
                        4096,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE,
                    )
                };
                if !ptr.is_null() {
                    let p = ptr as usize;
                    let rel = (p as isize) - (anchor as isize);
                    if i32::try_from(rel).is_ok() {
                        return Some(ptr.cast::<u8>());
                    }
                    // SAFETY: ptr came from VirtualAlloc with size 4096.
                    unsafe {
                        let _ = VirtualFree(ptr, 0, MEM_RELEASE);
                    }
                }
            }
            dist += STEP;
        }
        None
    }

    fn resolve_export(api_name: &str) -> Option<usize> {
        let mut proc_name = api_name.as_bytes().to_vec();
        proc_name.push(0);
        for dll in ["kernelbase.dll", "kernel32.dll"] {
            let wname = wide(dll);
            // SAFETY: NUL-terminated UTF-16 DLL name.
            let mut h = unsafe { GetModuleHandleW(wname.as_ptr()) };
            if h.is_null() {
                // SAFETY: NUL-terminated UTF-16 DLL name.
                h = unsafe { LoadLibraryW(wname.as_ptr()) };
            }
            if h.is_null() {
                continue;
            }
            // SAFETY: NUL-terminated ASCII export name on a valid module handle.
            let Some(proc) = (unsafe { GetProcAddress(h, proc_name.as_ptr()) }) else {
                continue;
            };
            let addr = proc as usize;
            if is_callable(addr) {
                return Some(addr);
            }
        }
        None
    }

    fn prepare_inline_hook(api: ApiKind, target: usize) -> Result<InlineHookPlan, String> {
        let mut code = [0u8; 64];
        if !safe_read_bytes(target, &mut code) {
            return Err(format!("target prologue 0x{target:X} unreadable"));
        }
        // SAFETY: allocates a 4 KiB RWX page within ±1.75 GiB of the target.
        let tramp_ptr =
            alloc_near(target).ok_or_else(|| "VirtualAlloc near target failed".to_string())?;
        let tramp_addr = tramp_ptr as usize;
        let built = x64::build_trampoline(target, tramp_addr, &code, 14);
        let (tramp_bytes, stolen_len) = match built {
            Ok(v) => v,
            Err(e) => {
                // SAFETY: tramp_ptr came from VirtualAlloc.
                unsafe {
                    let _ = VirtualFree(tramp_ptr.cast(), 0, MEM_RELEASE);
                }
                return Err(e);
            }
        };
        let patch = match x64::build_abs_jump_patch(api.detour_addr(), stolen_len) {
            Ok(p) => p,
            Err(e) => {
                // SAFETY: tramp_ptr came from VirtualAlloc.
                unsafe {
                    let _ = VirtualFree(tramp_ptr.cast(), 0, MEM_RELEASE);
                }
                return Err(e);
            }
        };
        // SAFETY: RWX trampoline page and source bytes are valid; flush I-cache after write.
        unsafe {
            std::ptr::copy_nonoverlapping(tramp_bytes.as_ptr(), tramp_ptr, tramp_bytes.len());
            let _ = FlushInstructionCache(GetCurrentProcess(), tramp_ptr.cast(), tramp_bytes.len());
        }
        Ok(InlineHookPlan {
            api,
            target,
            trampoline: tramp_addr,
            patch,
            original_bytes: code[..stolen_len].to_vec(),
        })
    }

    fn activate_inline_hook(plan: &InlineHookPlan) -> bool {
        let _suspended = suspend_other_threads();
        patch_code_bytes(plan.target, &plan.patch)
    }

    fn restore_inline_hook(plan: &InlineHookPlan) -> bool {
        let _suspended = suspend_other_threads();
        patch_code_bytes(plan.target, &plan.original_bytes)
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
        let orig_addr = ORIGINAL_W.load(Ordering::Acquire);
        if orig_addr == 0 {
            return INVALID_HANDLE_VALUE;
        }
        // SAFETY: original pointer is the resolved IAT target or relocated trampoline.
        let original: CreateFileWFn = unsafe { std::mem::transmute(orig_addr) };
        let depth = enter_call_depth();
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
        // SAFETY: GetLastError is thread-local and safe to call at any time.
        let saved_last_error = unsafe { GetLastError() };
        leave_call_depth();
        if depth == 0 && ENABLED.load(Ordering::Relaxed) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                probe_call(ApiKind::W, file_name as usize, desired_access);
            }));
        }
        // SAFETY: restore the original call's last-error value after our logging/hooking work.
        unsafe {
            SetLastError(saved_last_error);
        }
        result
    }

    unsafe extern "system" fn create_file_a_detour(
        file_name: *const u8,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void {
        let orig_addr = ORIGINAL_A.load(Ordering::Acquire);
        if orig_addr == 0 {
            return INVALID_HANDLE_VALUE;
        }
        // SAFETY: original pointer is the resolved IAT target or relocated trampoline.
        let original: CreateFileAFn = unsafe { std::mem::transmute(orig_addr) };
        let depth = enter_call_depth();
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
        // SAFETY: GetLastError is thread-local and safe to call at any time.
        let saved_last_error = unsafe { GetLastError() };
        leave_call_depth();
        if depth == 0 && ENABLED.load(Ordering::Relaxed) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                probe_call(ApiKind::A, file_name as usize, desired_access);
            }));
        }
        // SAFETY: restore the original call's last-error value after our logging/hooking work.
        unsafe {
            SetLastError(saved_last_error);
        }
        result
    }

    unsafe extern "system" fn create_file2_detour(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        creation_disposition: u32,
        extended_parameters: *const c_void,
    ) -> *mut c_void {
        let orig_addr = ORIGINAL_TWO.load(Ordering::Acquire);
        if orig_addr == 0 {
            return INVALID_HANDLE_VALUE;
        }
        // SAFETY: original pointer is the resolved IAT target or relocated trampoline.
        let original: CreateFile2Fn = unsafe { std::mem::transmute(orig_addr) };
        let depth = enter_call_depth();
        let result = unsafe {
            original(
                file_name,
                desired_access,
                share_mode,
                creation_disposition,
                extended_parameters,
            )
        };
        // SAFETY: GetLastError is thread-local and safe to call at any time.
        let saved_last_error = unsafe { GetLastError() };
        leave_call_depth();
        if depth == 0 && ENABLED.load(Ordering::Relaxed) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                probe_call(ApiKind::Two, file_name as usize, desired_access);
            }));
        }
        // SAFETY: restore the original call's last-error value after our logging/hooking work.
        unsafe {
            SetLastError(saved_last_error);
        }
        result
    }

    fn probe_call(api: ApiKind, name_addr: usize, desired_access: u32) {
        let Some(_guard) = ReentryGuard::enter() else {
            return;
        };
        let path = match api {
            ApiKind::W | ApiKind::Two => read_wide_string(name_addr as *const u16, 1024),
            ApiKind::A => read_c_string(name_addr, 1024),
        };
        let Some(path) = path else {
            return;
        };
        if path.is_empty() {
            return;
        }
        let sarc = super::parse_sarc_path(&path);
        let detail = DETAIL_LOG.load(Ordering::Relaxed);
        let log_this = detail
            && super::should_log_call(&path, desired_access, PROBE_ALL.load(Ordering::Relaxed));
        if sarc.is_none() && !log_this {
            return;
        }
        let mut frames = Vec::new();
        if sarc.is_some() {
            let mut raw_frames = [std::ptr::null_mut::<c_void>(); 12];
            let mut count = 0usize;
            let bt_addr = CAPTURE_BT.load(Ordering::Acquire);
            if bt_addr != 0 {
                // SAFETY: resolved ntdll!RtlCaptureStackBackTrace entrypoint.
                let capture: RtlCaptureStackBackTraceFn = unsafe { std::mem::transmute(bt_addr) };
                count = unsafe { capture(1, 12, raw_frames.as_mut_ptr(), std::ptr::null_mut()) }
                    as usize;
            }
            let count = count.min(raw_frames.len());
            frames.reserve(count);
            for ptr in raw_frames.iter().take(count) {
                let addr = *ptr as usize as u64;
                if addr != 0 {
                    frames.push(addr);
                }
            }
        }
        let base = PROBE_BASE.load(Ordering::Relaxed);
        let image_size = IMAGE_SIZE.load(Ordering::Relaxed);
        if let Some(info) = &sarc {
            if let Some(event) =
                super::classify_parsed_file_open(info, desired_access, &frames, base, image_size)
            {
                // Detour work is limited to path parsing and queueing the event.
                super::push_event(event);
            }
        }
        if log_this {
            let line = super::format_probe_line(
                api.name(),
                &path,
                desired_access,
                &frames,
                base,
                image_size,
            );
            log::probe_line(&line);
        }
    }

    /// Installs IAT patches and inline-export hooks for CreateFileW/A/2.
    pub fn install(
        base: u64,
        probe_all_files: bool,
        detail_log: bool,
    ) -> Result<super::InstallSummary, String> {
        if ENABLED.load(Ordering::Acquire) {
            return Ok(super::InstallSummary::default());
        }
        let (image_size, import_rva, import_size) = parse_pe_imports(base)?;
        let imports = scan_game_iat(base, import_rva, import_size);
        if detail_log {
            for imp in &imports {
                log::probe_line(&format!(
                    "[PROBE] IAT import dll={} func={} slot=0x{:X} ptr=0x{:X}",
                    imp.dll, imp.func, imp.slot, imp.ptr
                ));
            }
        }

        let mut iat_entries: Vec<(ApiKind, usize, usize)> = Vec::new();
        for imp in &imports {
            let dll_lower = imp.dll.to_ascii_lowercase();
            if !dll_is_patch_category(&dll_lower) {
                continue;
            }
            let Some(api) = ApiKind::from_func_name(&imp.func) else {
                continue;
            };
            if !is_callable(imp.ptr) {
                continue;
            }
            iat_entries.push((api, imp.slot, imp.ptr));
        }

        PROBE_BASE.store(base, Ordering::Release);
        IMAGE_SIZE.store(image_size, Ordering::Release);
        PROBE_ALL.store(probe_all_files, Ordering::Release);
        DETAIL_LOG.store(detail_log, Ordering::Release);
        let capture = resolve_rtl_capture_stack_backtrace();
        if capture.is_none() {
            log::warn("RtlCaptureStackBackTrace unavailable; probe frames will be empty");
        }
        CAPTURE_BT.store(capture.map(|f| f as usize).unwrap_or(0), Ordering::Release);

        // Prepare inline trampoline hooks on kernelbase exports (fallback kernel32).
        let mut plans: Vec<InlineHookPlan> = Vec::new();
        for api in [ApiKind::W, ApiKind::A, ApiKind::Two] {
            let Some(target) = resolve_export(api.name()) else {
                log::warn(&format!(
                    "{} export not found in kernelbase.dll/kernel32.dll",
                    api.name()
                ));
                continue;
            };
            match prepare_inline_hook(api, target) {
                Ok(plan) => plans.push(plan),
                Err(e) => log::warn(&format!(
                    "Inline hook prepare failed for {} at 0x{target:X}: {e}",
                    api.name()
                )),
            }
        }

        // Choose the original call target per API before activating any patch.
        for api in [ApiKind::W, ApiKind::A, ApiKind::Two] {
            let planned = plans.iter().find(|p| p.api == api).map(|p| p.trampoline);
            let iat_fallback = iat_entries
                .iter()
                .find(|(a, _, _)| *a == api)
                .map(|(_, _, p)| *p);
            api.original_slot()
                .store(planned.or(iat_fallback).unwrap_or(0), Ordering::Release);
        }
        ENABLED.store(true, Ordering::Release);

        // Activate inline hooks first (suspend other threads during each code patch).
        let mut active_plans: Vec<InlineHookPlan> = Vec::new();
        for plan in plans {
            if activate_inline_hook(&plan) {
                log::info(&format!(
                    "Save probe inline hook active: {} target=0x{:X} trampoline=0x{:X}",
                    plan.api.name(),
                    plan.target,
                    plan.trampoline
                ));
                active_plans.push(plan);
            } else {
                log::warn(&format!(
                    "Save probe inline hook activation failed for {} at 0x{:X}",
                    plan.api.name(),
                    plan.target
                ));
            }
        }

        // Patch all matching game IAT slots.
        let mut patched_entries: Vec<PatchedEntry> = Vec::new();
        for (api, slot, current) in iat_entries {
            let detour = api.detour_addr();
            if current == detour {
                continue;
            }
            if patch_iat_entry(slot, detour) {
                patched_entries.push(PatchedEntry {
                    addr: slot,
                    original: current,
                });
            } else {
                log::warn(&format!(
                    "VirtualProtect failed for {} IAT slot 0x{slot:X}",
                    api.name()
                ));
            }
        }
        let iat_patches = patched_entries.len();
        let inline_hooks = active_plans.len();
        if iat_patches == 0 && inline_hooks == 0 {
            ENABLED.store(false, Ordering::Release);
            for api in [ApiKind::W, ApiKind::A, ApiKind::Two] {
                api.original_slot().store(0, Ordering::Release);
            }
            CAPTURE_BT.store(0, Ordering::Release);
            return Err(
                "no CreateFileW/A/2 IAT slots patched and no inline hooks installed".to_string(),
            );
        }
        {
            let mut guard = PATCHED_IAT.lock().unwrap_or_else(|e| e.into_inner());
            *guard = patched_entries;
        }
        {
            let mut guard = INLINE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
            *guard = active_plans;
        }
        Ok(super::InstallSummary {
            file_open_imports: imports.len(),
            iat_patches,
            inline_hooks,
        })
    }

    /// Restores patched IAT slots and inline prologues (best effort).
    pub fn uninstall() {
        ENABLED.store(false, Ordering::Release);
        let plans = {
            let mut guard = INLINE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for plan in &plans {
            let _ = restore_inline_hook(plan);
        }
        let entries = {
            let mut guard = PATCHED_IAT.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let detours = [
            ApiKind::W.detour_addr(),
            ApiKind::A.detour_addr(),
            ApiKind::Two.detour_addr(),
        ];
        for entry in entries {
            if let Some(current) = safe_read::<usize>(entry.addr) {
                if detours.contains(&current) {
                    let _ = patch_iat_entry(entry.addr, entry.original);
                }
            }
        }
        for api in [ApiKind::W, ApiKind::A, ApiKind::Two] {
            api.original_slot().store(0, Ordering::Release);
        }
        CAPTURE_BT.store(0, Ordering::Release);
        // Trampoline pages are intentionally left allocated rather than freed: a thread that
        // already entered a trampoline during unload must not jump into unmapped memory.
        let _ = plans;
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
            "CreateFileW",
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

        let line2 = format_probe_line(
            "CreateFile2",
            r"C:\save.sav",
            GENERIC_WRITE,
            &[base + 0x55],
            base,
            image_size,
        );
        assert_eq!(
            line2,
            r"[PROBE] CreateFile2 mode=W path=C:\save.sav frames=[+0x55]"
        );
    }

    #[test]
    fn empty_frames_format() {
        let line = format_probe_line(
            "CreateFileA",
            r"C:\save.sav",
            GENERIC_WRITE,
            &[],
            0x1000,
            0x100,
        );
        assert_eq!(
            line,
            r"[PROBE] CreateFileA mode=W path=C:\save.sav frames=[]"
        );
    }

    #[test]
    fn parse_sarc_paths_for_save_and_load() {
        let save = r"C:\Users\me\AppData\Local\larp\data\7952987A\saves\p\id\SARC0003~f3a9b3e1a0576ae3\v2.new\manifest";
        let parsed = parse_sarc_path(save).unwrap();
        assert_eq!(parsed.slot, "SARC0003");
        assert_eq!(parsed.version, 2);
        assert!(parsed.is_new);
        assert_eq!(parsed.file, "manifest");

        let auto = r"Z:\data\saves\SARC0015~f3ad35e1a05a7da0\v2608.new\manifest";
        let parsed = parse_sarc_path(auto).unwrap();
        assert_eq!(parsed.slot, "SARC0015");
        assert_eq!(parsed.version, 2608);
        assert!(parsed.is_new);

        let load = r"Z:\data\saves\SARC0003~f3a9b3e1a0576ae3\v2\blobs";
        let parsed = parse_sarc_path(load).unwrap();
        assert_eq!(parsed.slot, "SARC0003");
        assert_eq!(parsed.version, 2);
        assert!(!parsed.is_new);
        assert_eq!(parsed.file, "blobs");

        let slash = "C:/data/saves/SARC0001~abc/v7/0";
        let parsed = parse_sarc_path(slash).unwrap();
        assert_eq!(parsed.slot, "SARC0001");
        assert_eq!(parsed.version, 7);
        assert_eq!(parsed.file, "0");

        assert!(parse_sarc_path(r"C:\saves\Player~333dc56ddffd8ea0\v207\manifest").is_none());
        assert!(parse_sarc_path(r"C:\saves\SettingsProfileSettings~0b4e25\v29\manifest").is_none());
        assert!(parse_sarc_path(r"C:\saves\SARC0003~hash\manifest").is_none());
        assert!(parse_sarc_path(r"C:\saves\SARC0003\v2\manifest").is_none());
        assert!(parse_sarc_path(r"C:\saves\SARC00031~hash\v2\manifest").is_none());
    }

    #[test]
    fn classify_save_and_load_events() {
        let base = 0x1_4000_0000u64;
        let image_size = 0x1000_0000u64;
        let marker = base + crate::offsets::RVA_LOAD_FILE_STACK_MARKER;
        let other = base + 0x28D_3BC4;
        let save = r"C:\saves\SARC0003~f3a9b3e1a0576ae3\v2.new\manifest";
        let save_other_file = r"C:\saves\SARC0003~f3a9b3e1a0576ae3\v2.new\blobs";
        let load = r"C:\saves\SARC0003~f3a9b3e1a0576ae3\v2\manifest";
        let load_file = r"C:\saves\SARC0003~f3a9b3e1a0576ae3\v2\1";
        let player = r"C:\saves\Player~333dc56ddffd8ea0\v207\manifest";

        let expected_save = SaveIoEvent::Save(SlotVersion {
            slot: "SARC0003".to_string(),
            version: 2,
        });
        let expected_load = SaveIoEvent::Load(SlotVersion {
            slot: "SARC0003".to_string(),
            version: 2,
        });

        assert_eq!(
            classify_file_open(save, GENERIC_WRITE, &[marker], base, image_size),
            Some(expected_save.clone())
        );
        assert_eq!(
            classify_file_open(save_other_file, GENERIC_WRITE, &[marker], base, image_size),
            None
        );
        assert_eq!(
            classify_file_open(save, GENERIC_READ, &[], base, image_size),
            None
        );
        assert_eq!(
            classify_file_open(load, GENERIC_READ, &[marker], base, image_size),
            Some(expected_load.clone())
        );
        assert_eq!(
            classify_file_open(load_file, GENERIC_READ, &[other, marker], base, image_size),
            Some(expected_load)
        );
        assert_eq!(
            classify_file_open(load, GENERIC_READ, &[other], base, image_size),
            None
        );
        assert_eq!(
            classify_file_open(load, GENERIC_READ, &[], base, image_size),
            None
        );
        assert_eq!(
            classify_file_open(player, GENERIC_READ, &[marker], base, image_size),
            None
        );
        assert_eq!(
            classify_file_open(load, GENERIC_WRITE, &[marker], base, image_size),
            None
        );
    }

    #[test]
    fn stack_marker_matches_exact_rva_only_in_image() {
        let base = 0x1000_0000u64;
        let image_size = 0x1000_0000u64;
        let rva = crate::offsets::RVA_LOAD_FILE_STACK_MARKER;
        assert!(has_frame_at_rva(&[base + rva], base, image_size, rva));
        assert!(!has_frame_at_rva(&[base], base, image_size, rva));
        assert!(!has_frame_at_rva(&[base + rva], 0, image_size, rva));
        assert!(!has_frame_at_rva(&[base + rva], base, 0, rva));
        assert!(!has_frame_at_rva(&[base + rva], base, rva, rva));
    }
}
