//! Dynamic game image-base discovery and 33-byte main-tick trampoline installation.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_GUARD, PAGE_NOACCESS, VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcessModules;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::offsets::{RVA_MAIN_TICK_CALLSITE, RVA_MAIN_TICK_ORIG_TARGET};
use crate::win::{safe_read, safe_read_bytes};

static GAME_BASE: AtomicU64 = AtomicU64::new(0);
static CALLSITE: AtomicUsize = AtomicUsize::new(0);
static ORIG_REL32: AtomicI32 = AtomicI32::new(0);
static STUB: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);

pub fn game_base() -> u64 {
    GAME_BASE.load(Ordering::Acquire)
}

pub fn installed() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

pub fn callsite_addr() -> usize {
    CALLSITE.load(Ordering::Acquire)
}

pub fn stub_addr() -> usize {
    STUB.load(Ordering::Acquire)
}

/// Verifies `base + main_tick_callsite` is an `E8 rel32` call targeting
/// `base + main_tick_orig_target`. Returns the original rel32 on success.
fn verify_base(base: usize) -> Option<i32> {
    if base < 0x10000 {
        return None;
    }
    let callsite = base.checked_add(RVA_MAIN_TICK_CALLSITE as usize)?;
    let expected = base.checked_add(RVA_MAIN_TICK_ORIG_TARGET as usize)?;
    let mut bytes = [0u8; 5];
    if !safe_read_bytes(callsite, &mut bytes) || bytes[0] != 0xE8 {
        return None;
    }
    let rel32 = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let actual = (callsite as isize + 5).wrapping_add(rel32 as isize) as usize;
    (actual == expected).then_some(rel32)
}

fn has_pe_headers(base: usize) -> bool {
    let mut dos = [0u8; 64];
    if !safe_read_bytes(base, &mut dos) || dos[0] != b'M' || dos[1] != b'Z' {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as usize;
    if !(0x40..0x4000).contains(&e_lfanew) {
        return false;
    }
    let Some(nt) = base.checked_add(e_lfanew) else {
        return false;
    };
    let Some(sig) = safe_read::<u32>(nt) else {
        return false;
    };
    sig == 0x0000_4550
}

/// Fallback scan of committed readable virtual memory for 64KB-aligned PE images.
fn scan_virtual_memory() -> Option<usize> {
    let mut cur: usize = 0x10000;
    let max_addr: usize = 0x0000_7FFF_FFFF_0000;
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let mut probed = 0usize;
    let mut last_alloc = 0usize;
    while cur < max_addr && probed < 524_288 {
        probed += 1;
        // SAFETY: VirtualQuery only writes into our stack MBI.
        let n = unsafe {
            VirtualQuery(
                cur as *const _,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if n == 0 || mbi.RegionSize == 0 {
            break;
        }
        let region_base = mbi.BaseAddress as usize;
        let alloc_base = mbi.AllocationBase as usize;
        let readable = mbi.State == MEM_COMMIT
            && (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0
            && mbi.Protect != 0;
        if readable {
            if (region_base & 0xFFFF) == 0
                && has_pe_headers(region_base)
                && verify_base(region_base).is_some()
            {
                return Some(region_base);
            }
            if alloc_base != region_base && alloc_base != last_alloc {
                last_alloc = alloc_base;
                if (alloc_base & 0xFFFF) == 0
                    && has_pe_headers(alloc_base)
                    && verify_base(alloc_base).is_some()
                {
                    return Some(alloc_base);
                }
            }
        }
        let next = region_base.saturating_add(mbi.RegionSize);
        if next <= cur {
            break;
        }
        cur = next;
    }
    None
}

/// Locates the game image base dynamically (no hardcoded image base).
/// Returns `(base, original_rel32)` once the callsite is mapped and verified.
pub fn find_game_base() -> Option<(u64, i32)> {
    let mut candidates: Vec<usize> = Vec::with_capacity(64);

    // 1. Main executable module.
    // SAFETY: null requests the main module handle.
    let main_mod = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    if main_mod >= 0x10000 {
        candidates.push(main_mod);
    }

    // 2. OS module list (covers LoadLibraryExW-mapped guest/title images).
    // SAFETY: stack array + process handle; K32EnumProcessModules validates sizes.
    {
        let mut mods: Vec<*mut c_void> = vec![std::ptr::null_mut(); 2048];
        let mut needed = 0u32;
        let ok = unsafe {
            K32EnumProcessModules(
                GetCurrentProcess(),
                mods.as_mut_ptr(),
                (mods.len() * size_of::<*mut c_void>()) as u32,
                &mut needed,
            ) != 0
        };
        if ok {
            let count = (needed as usize / size_of::<*mut c_void>()).min(mods.len());
            for &h in &mods[..count] {
                let b = h as usize;
                if b >= 0x10000 && !candidates.contains(&b) {
                    candidates.push(b);
                }
            }
        }
    }

    for base in candidates {
        if let Some(rel32) = verify_base(base) {
            return Some((base as u64, rel32));
        }
    }

    // 3. Fallback: scan committed memory for PE images matching the callsite.
    scan_virtual_memory().and_then(|base| verify_base(base).map(|rel| (base as u64, rel)))
}

/// Allocates a 4 KiB RWX page within signed 32-bit RIP-relative reach of `anchor`
/// (±1.75 GiB, safely inside the ±2 GiB rel32 range).
fn alloc_near(anchor: usize) -> Option<*mut u8> {
    const STEP: usize = 0x10_0000; // 1 MiB strides
    const MAX_DIST: usize = 0x7000_0000; // 1.75 GiB
    let aligned = anchor & !0xFFFF;
    let mut dist = STEP;
    while dist <= MAX_DIST {
        let cands = [aligned.checked_sub(dist), aligned.checked_add(dist)];
        for cand in cands.into_iter().flatten() {
            if cand < 0x10000 {
                continue;
            }
            // SAFETY: request a fresh committed executable page at hint `cand`.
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
                let rel = (p as isize) - ((anchor + 5) as isize);
                if i32::try_from(rel).is_ok() {
                    return Some(ptr.cast::<u8>());
                }
                // OS rounded the address too far; release and keep probing.
                // SAFETY: `ptr` came from VirtualAlloc with size 4096.
                unsafe {
                    let _ = VirtualFree(ptr, 0, MEM_RELEASE);
                }
            }
        }
        dist += STEP;
    }
    None
}

/// Writes the 33-byte Win64-aligned stub:
/// ```asm
/// sub rsp, 0x28
/// mov rax, orig_target
/// call rax
/// mov rax, callback
/// call rax
/// add rsp, 0x28
/// ret
/// ```
fn write_stub(dst: *mut u8, orig_target: usize, callback: usize) {
    let mut code = [0u8; 33];
    code[0..4].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
    code[4..6].copy_from_slice(&[0x48, 0xB8]); // mov rax, imm64
    code[6..14].copy_from_slice(&(orig_target as u64).to_le_bytes());
    code[14..16].copy_from_slice(&[0xFF, 0xD0]); // call rax
    code[16..18].copy_from_slice(&[0x48, 0xB8]); // mov rax, imm64
    code[18..26].copy_from_slice(&(callback as u64).to_le_bytes());
    code[26..28].copy_from_slice(&[0xFF, 0xD0]); // call rax
    code[28..32].copy_from_slice(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28
    code[32] = 0xC3; // ret

    // SAFETY: `dst` is a fresh 4 KiB RWX page from VirtualAlloc.
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
        let _ = FlushInstructionCache(GetCurrentProcess(), dst.cast(), code.len());
    }
}

/// Verifies the E8 rel32 callsite and installs the 5-byte `CALL rel32` patch to a nearby stub.
pub fn install(base: u64, callback: usize) -> Result<(), String> {
    if base == 0 || callback == 0 {
        return Err("invalid base/callback".to_string());
    }
    if installed() {
        return Ok(());
    }
    let callsite = (base as usize)
        .checked_add(RVA_MAIN_TICK_CALLSITE as usize)
        .ok_or_else(|| "callsite address overflow".to_string())?;
    let expected_target = (base as usize)
        .checked_add(RVA_MAIN_TICK_ORIG_TARGET as usize)
        .ok_or_else(|| "target address overflow".to_string())?;

    let mut bytes = [0u8; 5];
    if !safe_read_bytes(callsite, &mut bytes) {
        return Err(format!("callsite 0x{callsite:X} is unreadable"));
    }
    if bytes[0] != 0xE8 {
        return Err(format!(
            "callsite 0x{callsite:X} is not CALL rel32 (0xE8): found 0x{:02X}",
            bytes[0]
        ));
    }
    let orig_rel32 = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let actual_target = (callsite as isize + 5).wrapping_add(orig_rel32 as isize) as usize;
    if actual_target != expected_target {
        return Err(format!(
            "callsite target mismatch: 0x{actual_target:X} != expected 0x{expected_target:X}"
        ));
    }

    // SAFETY: allocates a fresh page within ±1.75 GiB of callsite.
    let stub_ptr = alloc_near(callsite)
        .ok_or_else(|| "VirtualAlloc near callsite failed (out of rel32 range)".to_string())?;
    let stub = stub_ptr as usize;
    write_stub(stub_ptr, expected_target, callback);

    let new_rel = (stub as isize) - ((callsite + 5) as isize);
    let new_rel32 = i32::try_from(new_rel).map_err(|_| {
        // SAFETY: stub came from VirtualAlloc.
        unsafe {
            let _ = VirtualFree(stub_ptr.cast(), 0, MEM_RELEASE);
        }
        "stub out of rel32 range".to_string()
    })?;

    let mut old_prot = 0u32;
    // SAFETY: temporarily make the 5-byte callsite page RWX, patch rel32, restore protection.
    let ok = unsafe {
        if VirtualProtect(
            callsite as *const c_void,
            5,
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        ) == 0
        {
            false
        } else {
            std::ptr::write_unaligned((callsite + 1) as *mut i32, new_rel32);
            let mut tmp = 0u32;
            let _ = VirtualProtect(callsite as *const c_void, 5, old_prot, &mut tmp);
            let _ = FlushInstructionCache(GetCurrentProcess(), callsite as *const c_void, 5);
            true
        }
    };
    if !ok {
        // SAFETY: stub came from VirtualAlloc.
        unsafe {
            let _ = VirtualFree(stub_ptr.cast(), 0, MEM_RELEASE);
        }
        let err = unsafe { GetLastError() };
        return Err(format!(
            "VirtualProtect on callsite 0x{callsite:X} failed (GetLastError={err})"
        ));
    }

    GAME_BASE.store(base, Ordering::Release);
    CALLSITE.store(callsite, Ordering::Release);
    ORIG_REL32.store(orig_rel32, Ordering::Release);
    STUB.store(stub, Ordering::Release);
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

/// Restores the original rel32 and frees the stub when the plugin is dynamically unloaded.
pub fn uninstall() {
    if !INSTALLED.swap(false, Ordering::AcqRel) {
        return;
    }
    let callsite = CALLSITE.load(Ordering::Acquire);
    let orig_rel32 = ORIG_REL32.load(Ordering::Acquire);
    let stub = STUB.load(Ordering::Acquire);
    if callsite != 0 {
        let mut old_prot = 0u32;
        // SAFETY: callsite was validated and patched by `install`.
        unsafe {
            if VirtualProtect(
                callsite as *const c_void,
                5,
                PAGE_EXECUTE_READWRITE,
                &mut old_prot,
            ) != 0
            {
                std::ptr::write_unaligned((callsite + 1) as *mut i32, orig_rel32);
                let mut tmp = 0u32;
                let _ = VirtualProtect(callsite as *const c_void, 5, old_prot, &mut tmp);
                let _ = FlushInstructionCache(GetCurrentProcess(), callsite as *const c_void, 5);
            }
        }
    }
    if stub != 0 {
        // SAFETY: stub came from VirtualAlloc with size 4096.
        unsafe {
            let _ = VirtualFree(stub as *mut c_void, 0, MEM_RELEASE);
        }
    }
    STUB.store(0, Ordering::Release);
    CALLSITE.store(0, Ordering::Release);
    GAME_BASE.store(0, Ordering::Release);
}
