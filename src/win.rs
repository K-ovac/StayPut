//! `VirtualQuery`-backed safe memory read/write helpers for game memory.

use std::mem::{MaybeUninit, size_of};

use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, VirtualQuery,
};

#[derive(Clone, Copy, Debug)]
struct RegionInfo {
    end: usize,
    readable: bool,
    writable: bool,
    executable: bool,
}

fn query_region(addr: usize) -> Option<RegionInfo> {
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: VirtualQuery only inspects VM page metadata and never dereferences `addr`.
    let n = unsafe {
        VirtualQuery(
            addr as *const _,
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if n == 0 {
        return None;
    }
    let start = mbi.BaseAddress as usize;
    let end = start.saturating_add(mbi.RegionSize);
    if end <= addr {
        return None;
    }
    let prot = mbi.Protect;
    let usable = mbi.State == MEM_COMMIT && (prot & (PAGE_NOACCESS | PAGE_GUARD)) == 0;
    let readable = usable
        && (prot
            & (PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY))
            != 0;
    let writable = usable
        && (prot
            & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
            != 0;
    let executable = usable
        && (prot
            & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
            != 0;
    Some(RegionInfo {
        end,
        readable,
        writable,
        executable,
    })
}

fn range_ok(addr: usize, len: usize, need_write: bool) -> bool {
    if addr < 0x10000 || len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let mut cur = addr;
    while cur < end {
        let Some(r) = query_region(cur) else {
            return false;
        };
        if !(if need_write { r.writable } else { r.readable }) {
            return false;
        }
        if r.end <= cur {
            return false;
        }
        cur = r.end;
    }
    true
}

pub fn is_readable_range(addr: usize, len: usize) -> bool {
    range_ok(addr, len, false)
}

pub fn is_writable_range(addr: usize, len: usize) -> bool {
    range_ok(addr, len, true)
}

/// True when `addr` points to committed executable memory.
pub fn is_callable(addr: usize) -> bool {
    addr >= 0x10000 && query_region(addr).is_some_and(|r| r.executable)
}

/// Reads a `T` from validated readable memory, or returns `None` if any byte is not readable.
pub fn safe_read<T: Copy>(addr: usize) -> Option<T> {
    let len = size_of::<T>();
    if !is_readable_range(addr, len) {
        return None;
    }
    let mut out = MaybeUninit::<T>::uninit();
    // SAFETY: `[addr, addr + len)` was verified readable via VirtualQuery; `out` is sized for T.
    unsafe {
        std::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr().cast::<u8>(), len);
        Some(out.assume_init())
    }
}

/// Writes a `T` only when every byte of the destination range is committed and writable.
pub fn safe_write<T: Copy>(addr: usize, val: T) -> bool {
    let len = size_of::<T>();
    if !is_writable_range(addr, len) {
        return false;
    }
    // SAFETY: `[addr, addr + len)` was verified writable via VirtualQuery.
    unsafe {
        std::ptr::copy_nonoverlapping((&val as *const T).cast::<u8>(), addr as *mut u8, len);
    }
    true
}

pub fn safe_read_bytes(addr: usize, dst: &mut [u8]) -> bool {
    if dst.is_empty() || !is_readable_range(addr, dst.len()) {
        return false;
    }
    // SAFETY: source range validated via VirtualQuery; destination is our slice.
    unsafe {
        std::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
    }
    true
}

#[allow(dead_code)]
pub fn safe_write_bytes(addr: usize, src: &[u8]) -> bool {
    if src.is_empty() || !is_writable_range(addr, src.len()) {
        return false;
    }
    // SAFETY: destination range validated via VirtualQuery; source is our slice.
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len());
    }
    true
}

/// Reads a NUL-terminated ASCII/UTF-8 C string from VirtualQuery-validated readable memory,
/// bounded to `max_len` bytes (returns None if the start pointer is unreadable/null).
pub fn read_c_string(addr: usize, max_len: usize) -> Option<String> {
    if addr < 0x10000 || max_len == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(max_len.min(256));
    let mut cur = addr;
    while out.len() < max_len {
        let r = query_region(cur)?;
        if !r.readable || r.end <= cur {
            return None;
        }
        let take = (r.end - cur).min(max_len - out.len());
        for _ in 0..take {
            // SAFETY: `cur` is inside a VirtualQuery-validated readable region.
            let b = unsafe { std::ptr::read_unaligned(cur as *const u8) };
            if b == 0 {
                return Some(String::from_utf8_lossy(&out).into_owned());
            }
            out.push(b);
            cur += 1;
            if out.len() >= max_len {
                break;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Reads a NUL-terminated UTF-16 string from VirtualQuery-validated readable memory,
/// bounded to `max_chars` UTF-16 code units.
pub fn read_wide_string(ptr: *const u16, max_chars: usize) -> Option<String> {
    if ptr.is_null() || max_chars == 0 {
        return None;
    }
    let mut out: Vec<u16> = Vec::with_capacity(max_chars.min(128));
    let mut cur = ptr as usize;
    while out.len() < max_chars {
        let r = query_region(cur)?;
        if !r.readable || r.end <= cur {
            return None;
        }
        let units_avail = (r.end - cur) / 2;
        if units_avail == 0 {
            break;
        }
        let take = units_avail.min(max_chars - out.len());
        let mut done = false;
        for _ in 0..take {
            // SAFETY: `cur` is inside a VirtualQuery-validated readable region.
            let u = unsafe { std::ptr::read_unaligned(cur as *const u16) };
            cur += 2;
            if u == 0 {
                done = true;
                break;
            }
            out.push(u);
        }
        if done {
            break;
        }
    }
    Some(String::from_utf16_lossy(&out))
}
