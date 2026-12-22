#![allow(non_snake_case)]

//! StayPut — standalone headless position save/restore plugin for freaky-larp / LarpCity.
//!
//! Loaded directly via `LoadLibrary` from `<plugin_dir>/StayPut.dll`. `DllMain` only spawns a
//! background init thread; the init thread waits for the game image and then installs a
//! 33-byte near trampoline at the verified `E8 rel32` main-tick callsite. All saves/teleports
//! execute on the game's main tick thread. No DX12 Present hook is installed in v1.

pub mod config;
pub mod hotkey;
pub mod log;
pub mod offsets;
pub mod probe;
pub mod sector;
pub mod slot;
pub mod time;
pub mod x64;

#[cfg(windows)]
mod game;
#[cfg(windows)]
mod hook;
#[cfg(windows)]
mod win;

#[cfg(windows)]
mod windows_plugin {
    use std::ffi::c_void;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{CloseHandle, TRUE};
    use windows_sys::Win32::System::LibraryLoader::{
        DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress,
        LoadLibraryW,
    };
    use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
    use windows_sys::Win32::System::Threading::{CreateThread, GetCurrentProcessId, Sleep};

    use crate::config::{Config, Hotkeys};
    use crate::hotkey::KeyCombo;
    use crate::log;
    use crate::offsets::RVA_MAIN_TICK_CALLSITE;
    use crate::probe::{SaveIoEvent, SlotVersion};
    use crate::slot::{SidecarLoad, StayPutPaths, load_sidecar_for};
    use crate::{game, hook, probe};

    static INIT_STARTED: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN: AtomicBool = AtomicBool::new(false);
    static MODULE_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static TICK_STATE: Mutex<Option<TickState>> = Mutex::new(None);

    type GetAsyncKeyStateFn = unsafe extern "system" fn(i32) -> i16;
    type GetForegroundWindowFn = unsafe extern "system" fn() -> *mut c_void;
    type GetWindowThreadProcessIdFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;

    #[derive(Clone, Copy)]
    struct User32Api {
        get_async_key_state: GetAsyncKeyStateFn,
        get_foreground_window: GetForegroundWindowFn,
        get_window_thread_process_id: GetWindowThreadProcessIdFn,
    }

    struct PendingLoad {
        slot: String,
        version: u32,
        started_at: Instant,
        started_tick: u64,
        last_log_at: Option<Instant>,
        last_ped: u64,
        last_paused: Option<bool>,
        ready_ticks: u32,
    }

    impl PendingLoad {
        fn new(sv: SlotVersion, now: Instant, tick: u64) -> Self {
            Self {
                slot: sv.slot,
                version: sv.version,
                started_at: now,
                started_tick: tick,
                last_log_at: None,
                last_ped: 0,
                last_paused: None,
                ready_ticks: 0,
            }
        }
    }

    struct TickState {
        paths: StayPutPaths,
        zero_velocity_on_load: bool,
        combos: [Option<KeyCombo>; 3],
        prev_down: [bool; 3],
        api: Option<User32Api>,
        tick_count: u64,
        last_tick: Option<Instant>,
        tick_hz: f64,
        pending_save: Option<SlotVersion>,
        pending_load: Option<PendingLoad>,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn resolve_user32() -> Option<User32Api> {
        // Dynamically resolve user32 entrypoints (never statically import GetAsyncKeyState).
        let name = wide("user32.dll");
        // SAFETY: NUL-terminated UTF-16 module name.
        let mut h = unsafe { GetModuleHandleW(name.as_ptr()) };
        if h.is_null() {
            // SAFETY: NUL-terminated UTF-16 module name.
            h = unsafe { LoadLibraryW(name.as_ptr()) };
        }
        if h.is_null() {
            return None;
        }
        // SAFETY: GetProcAddress with NUL-terminated ASCII names on a valid module handle.
        unsafe {
            let get_async_key_state =
                GetProcAddress(h, b"GetAsyncKeyState\0".as_ptr()).map(|p| {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, GetAsyncKeyStateFn>(
                        p,
                    )
                })?;
            let get_foreground_window = GetProcAddress(h, b"GetForegroundWindow\0".as_ptr())
                .map(|p| {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, GetForegroundWindowFn>(
                        p,
                    )
                })?;
            let get_window_thread_process_id =
                GetProcAddress(h, b"GetWindowThreadProcessId\0".as_ptr()).map(|p| {
                    std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        GetWindowThreadProcessIdFn,
                    >(p)
                })?;
            Some(User32Api {
                get_async_key_state,
                get_foreground_window,
                get_window_thread_process_id,
            })
        }
    }

    fn key_down(api: &User32Api, vk: i32) -> bool {
        // SAFETY: resolved genuine user32!GetAsyncKeyState entrypoint.
        unsafe { (api.get_async_key_state)(vk) < 0 }
    }

    fn foreground_is_ours(api: &User32Api) -> bool {
        // SAFETY: resolved user32 entrypoints with plain HWND/out-param.
        unsafe {
            let hwnd = (api.get_foreground_window)();
            if hwnd.is_null() {
                return false;
            }
            let mut pid = 0u32;
            (api.get_window_thread_process_id)(hwnd, &mut pid);
            pid != 0 && pid == GetCurrentProcessId()
        }
    }

    fn parse_combo_or_default(text: &str, default: &str, name: &str) -> Option<KeyCombo> {
        match KeyCombo::parse(text) {
            Some(c) => Some(c),
            None => {
                log::warn(&format!(
                    "Invalid hotkey '{}' for {}; falling back to '{}'",
                    text, name, default
                ));
                KeyCombo::parse(default)
            }
        }
    }

    fn trigger_hotkey(base: u64, state: &mut TickState, action: usize) {
        match action {
            0 => {
                if let Err(e) = game::save_quicksave(base, &state.paths, "quicksave") {
                    log::error(&format!("Quick save failed: {e}"));
                }
            }
            1 => {
                if let Err(e) =
                    game::load_quicksave(base, &state.paths, state.zero_velocity_on_load)
                {
                    log::error(&format!("Quick load failed: {e}"));
                }
            }
            2 => {
                let verbose = log::toggle_verbose();
                log::info(&format!(
                    "Minimal log/console toggle: {}",
                    if verbose { "verbose" } else { "minimal" }
                ));
            }
            _ => {}
        }
    }

    fn poll_hotkeys(base: u64, state: &mut TickState) {
        let Some(api) = state.api else {
            return;
        };
        if !foreground_is_ours(&api) {
            state.prev_down = [false; 3];
            return;
        }
        let shift = key_down(&api, 0x10) || key_down(&api, 0xA0) || key_down(&api, 0xA1);
        let ctrl = key_down(&api, 0x11) || key_down(&api, 0xA2) || key_down(&api, 0xA3);
        let alt = key_down(&api, 0x12) || key_down(&api, 0xA4) || key_down(&api, 0xA5);

        let mut now = [false; 3];
        for i in 0..3 {
            if let Some(combo) = state.combos[i] {
                now[i] = combo.matches(key_down(&api, combo.vk), shift, ctrl, alt);
            }
        }
        for i in 0..3 {
            let triggered = now[i] && !state.prev_down[i];
            state.prev_down[i] = now[i];
            if triggered {
                trigger_hotkey(base, state, i);
            }
        }
    }

    fn update_tick_rate(state: &mut TickState, now: Instant) -> f64 {
        if let Some(last) = state.last_tick {
            let dt = now.duration_since(last).as_secs_f64();
            if dt > 0.0 && dt.is_finite() {
                let inst = 1.0 / dt;
                state.tick_hz = if state.tick_hz > 0.0 {
                    state.tick_hz * 0.8 + inst * 0.2
                } else {
                    inst
                };
            }
        }
        state.last_tick = Some(now);
        state.tick_hz
    }

    fn apply_sidecar_for_load(
        base: u64,
        paths: &StayPutPaths,
        slot: &str,
        version: u32,
        zero_velocity_on_load: bool,
    ) {
        let Some(path) = paths.sidecar_path(slot) else {
            log::warn(&format!("Invalid sidecar slot id '{slot}'; load skipped"));
            return;
        };
        match load_sidecar_for(&path, version) {
            Ok(SidecarLoad::Missing) => log::info(&format!(
                "No sidecar for slot={slot} version={version} at {}; nothing to apply",
                path.display()
            )),
            Ok(SidecarLoad::VersionMismatch { found }) => log::info(&format!(
                "Sidecar version mismatch for slot={slot}: file={found}, loaded={version} at {}; nothing to apply",
                path.display()
            )),
            Ok(SidecarLoad::Loaded(sidecar)) => {
                if let Err(e) = game::apply_sidecar(base, &sidecar, zero_velocity_on_load) {
                    log::error(&format!(
                        "Sidecar apply failed for slot={slot} version={version}: {e}"
                    ));
                }
            }
            Err(e) => log::error(&format!(
                "Sidecar load failed for slot={slot} version={version}: {e}"
            )),
        }
    }

    fn handle_pending_load(base: u64, state: &mut TickState, now: Instant) {
        let obs = game::observe_load(base);
        let hz = state.tick_hz;
        let tick_count = state.tick_count;
        let apply = {
            let Some(pending) = state.pending_load.as_mut() else {
                return;
            };
            pending.ready_ticks = if obs.is_ready() {
                pending.ready_ticks.saturating_add(1)
            } else {
                0
            };
            let state_changed =
                pending.last_ped != obs.ped || pending.last_paused != Some(obs.paused);
            let log_due = pending
                .last_log_at
                .is_none_or(|t| now.duration_since(t).as_millis() >= 200);
            if state_changed || log_due || obs.is_ready() {
                let pos = obs
                    .world_pos
                    .map(|p| format!("[{:.3}, {:.3}, {:.3}]", p[0], p[1], p[2]))
                    .unwrap_or_else(|| "n/a".to_string());
                let ped_type = obs
                    .ped_type
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "n/a".to_string());
                log::info(&format!(
                    "[LOAD] wait slot={} version={} elapsed_ms={} ticks={} tick_hz={:.1} ped=0x{:X} ped_type={} pos={} paused={} ready_ticks={}",
                    pending.slot,
                    pending.version,
                    now.duration_since(pending.started_at).as_millis(),
                    tick_count.saturating_sub(pending.started_tick),
                    hz,
                    obs.ped,
                    ped_type,
                    pos,
                    obs.paused,
                    pending.ready_ticks
                ));
                pending.last_log_at = Some(now);
            }
            pending.last_ped = obs.ped;
            pending.last_paused = Some(obs.paused);
            pending.ready_ticks >= 2
        };
        if apply {
            let Some(pending) = state.pending_load.take() else {
                return;
            };
            log::info(&format!(
                "Load finished slot={} version={} after {} ticks; applying sidecar",
                pending.slot,
                pending.version,
                tick_count.saturating_sub(pending.started_tick)
            ));
            apply_sidecar_for_load(
                base,
                &state.paths,
                &pending.slot,
                pending.version,
                state.zero_velocity_on_load,
            );
        }
    }

    fn process_sidecar_events(base: u64, state: &mut TickState, now: Instant) {
        let tick_count = state.tick_count;
        for event in probe::take_events() {
            match event {
                SaveIoEvent::Save(sv) => {
                    if state.pending_save.as_ref() != Some(&sv) {
                        log::info(&format!(
                            "Save event slot={} version={}",
                            sv.slot, sv.version
                        ));
                        state.pending_save = Some(sv);
                    }
                }
                SaveIoEvent::Load(sv) => match state.pending_load.as_mut() {
                    Some(pending) if pending.slot == sv.slot && pending.version == sv.version => {
                        log::debug(&format!(
                            "Duplicate load event collapsed: slot={} version={}",
                            sv.slot, sv.version
                        ));
                    }
                    Some(pending) => {
                        log::warn(&format!(
                            "Load event slot={} version={} replaces pending slot={} version={}",
                            sv.slot, sv.version, pending.slot, pending.version
                        ));
                        *pending = PendingLoad::new(sv, now, tick_count);
                    }
                    None => {
                        log::info(&format!(
                            "Load event slot={} version={}",
                            sv.slot, sv.version
                        ));
                        state.pending_load = Some(PendingLoad::new(sv, now, tick_count));
                    }
                },
            }
        }

        if let Some(sv) = state.pending_save.take() {
            if let Err(e) = game::save_sidecar_for_slot(base, &state.paths, &sv.slot, sv.version) {
                log::error(&format!(
                    "Sidecar save failed for slot={} version={}: {e}",
                    sv.slot, sv.version
                ));
            }
        }

        if state.pending_load.is_some() {
            handle_pending_load(base, state, now);
        }
    }

    /// Called by the 33-byte trampoline right after the original main tick returns.
    extern "system" fn on_main_tick() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let base = hook::game_base();
            if base == 0 {
                return;
            }
            let Ok(mut guard) = TICK_STATE.try_lock() else {
                return;
            };
            let Some(state) = guard.as_mut() else {
                return;
            };
            let now = Instant::now();
            let _hz = update_tick_rate(state, now);
            state.tick_count = state.tick_count.wrapping_add(1);
            process_sidecar_events(base, state, now);
            poll_hotkeys(base, state);
        }));
    }

    fn resolve_plugin_dir(hinst: usize) -> PathBuf {
        let mut buf = vec![0u16; 32768];
        // SAFETY: `buf` is a writable UTF-16 buffer sized `buf.len()`.
        let len =
            unsafe { GetModuleFileNameW(hinst as *mut c_void, buf.as_mut_ptr(), buf.len() as u32) }
                as usize;
        if len == 0 || len >= buf.len() {
            return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        }
        let path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn log_panic_context(prefix: &str, err: &(dyn std::any::Any + Send)) {
        let msg = err
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| err.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown panic");
        log::error(&format!("{prefix}: {msg}"));
    }

    fn init_impl(hinst: usize) {
        // Let the LoadLibraryW that called DllMain return and release the loader lock.
        // SAFETY: plain Sleep.
        unsafe {
            Sleep(150);
        }
        let plugin_dir = resolve_plugin_dir(hinst);
        let paths = StayPutPaths::new(&plugin_dir);
        if let Err(e) = paths.ensure_dirs() {
            eprintln!("[StayPut] failed to create {}: {e}", paths.root().display());
        }
        log::init(paths.log_path());
        log::info(&format!(
            "StayPut v{} starting (pid={}, plugin_dir={})",
            env!("CARGO_PKG_VERSION"),
            std::process::id(),
            plugin_dir.display()
        ));

        let config = match Config::load_or_create(&paths.config_path()) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::error(&format!("config load failed ({e}); using defaults"));
                Config::default()
            }
        };
        let defaults = Hotkeys::default();
        let combos = [
            parse_combo_or_default(
                &config.hotkeys.quick_save,
                &defaults.quick_save,
                "quick_save",
            ),
            parse_combo_or_default(
                &config.hotkeys.quick_load,
                &defaults.quick_load,
                "quick_load",
            ),
            parse_combo_or_default(&config.hotkeys.toggle_ui, &defaults.toggle_ui, "toggle_ui"),
        ];
        log::info(&format!(
            "Config: quick_save='{}' quick_load='{}' toggle_ui='{}' zero_velocity_on_load={} enable_save_probe={} probe_all_files={}",
            config.hotkeys.quick_save,
            config.hotkeys.quick_load,
            config.hotkeys.toggle_ui,
            config.zero_velocity_on_load,
            config.enable_save_probe,
            config.probe_all_files
        ));

        let api = resolve_user32();
        if api.is_none() {
            log::warn("user32!GetAsyncKeyState/GetForegroundWindow unavailable; hotkeys disabled");
        }

        log::info("Waiting for game image base and main_tick_callsite...");
        let mut wait_ticks: u64 = 0;
        let (base, _rel32) = loop {
            if SHUTDOWN.load(Ordering::Acquire) {
                return;
            }
            if let Some(found) = hook::find_game_base() {
                break found;
            }
            if wait_ticks > 0 && wait_ticks % 40 == 0 {
                log::debug(&format!(
                    "Still waiting for game image ({:.1}s)...",
                    wait_ticks as f64 * 0.25
                ));
            }
            wait_ticks += 1;
            // SAFETY: plain Sleep.
            unsafe {
                Sleep(250);
            }
        };
        log::info(&format!(
            "Found game image base 0x{base:X}; callsite 0x{:X} verified (E8 rel32 -> +0x{:X})",
            base + RVA_MAIN_TICK_CALLSITE,
            crate::offsets::RVA_MAIN_TICK_ORIG_TARGET
        ));

        // The CreateFile hook is permanent; enable_save_probe only controls detailed [PROBE] logs.
        match probe::install(base, config.probe_all_files, config.enable_save_probe) {
            Ok(summary) => log::info(&format!(
                "File-open sidecar hook active: file_open_imports={} iat_patches={} inline_hooks={} (detailed_probe_log={}, probe_all_files={})",
                summary.file_open_imports,
                summary.iat_patches,
                summary.inline_hooks,
                config.enable_save_probe,
                config.probe_all_files
            )),
            Err(e) => log::warn(&format!("File-open sidecar hook installation failed: {e}")),
        }

        // Initialize tick-thread state strictly before patching the callsite.
        {
            let mut guard = TICK_STATE.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(TickState {
                paths,
                zero_velocity_on_load: config.zero_velocity_on_load,
                combos,
                prev_down: [false; 3],
                api,
                tick_count: 0,
                last_tick: None,
                tick_hz: 0.0,
                pending_save: None,
                pending_load: None,
            });
        }

        loop {
            if SHUTDOWN.load(Ordering::Acquire) {
                return;
            }
            match hook::install(base, on_main_tick as *const () as usize) {
                Ok(()) => {
                    log::info(&format!(
                        "Trampoline installed: callsite=0x{:X} stub=0x{:X} (33-byte stub)",
                        hook::callsite_addr(),
                        hook::stub_addr()
                    ));
                    break;
                }
                Err(e) => {
                    log::error(&format!("Hook install failed: {e}; retrying in 2s"));
                    // SAFETY: plain Sleep.
                    unsafe {
                        Sleep(2000);
                    }
                }
            }
        }
        log::info("StayPut ready. Hotkeys are active when the game window is foreground.");
    }

    extern "system" fn init_thread(param: *mut c_void) -> u32 {
        let hinst = param as usize;
        let result = catch_unwind(AssertUnwindSafe(|| init_impl(hinst)));
        if let Err(err) = result {
            log_panic_context("Init thread panicked", err.as_ref());
        }
        0
    }

    fn start_init_thread(hinst: usize) {
        if INIT_STARTED.swap(true, Ordering::SeqCst) {
            return;
        }
        // SAFETY: `init_thread` has the Win32 thread start signature; parameter is just a module
        // handle value, alive for the process lifetime.
        let handle = unsafe {
            CreateThread(
                std::ptr::null(),
                0,
                Some(init_thread),
                hinst as *const c_void,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            log::error("CreateThread for init failed");
            INIT_STARTED.store(false, Ordering::SeqCst);
        } else {
            // SAFETY: close the thread handle; the thread keeps running.
            unsafe {
                let _ = CloseHandle(handle);
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn DllMain(hinst: *mut c_void, reason: u32, reserved: *mut c_void) -> i32 {
        match reason {
            DLL_PROCESS_ATTACH => {
                MODULE_HANDLE.store(hinst as usize, Ordering::Release);
                // SAFETY: valid module handle from the loader; safe under loader lock.
                unsafe {
                    let _ = DisableThreadLibraryCalls(hinst);
                }
                start_init_thread(hinst as usize);
                TRUE
            }
            DLL_PROCESS_DETACH => {
                SHUTDOWN.store(true, Ordering::SeqCst);
                if !reserved.is_null() {
                    // Dynamic FreeLibrary unload (not process termination): restore patches.
                    probe::uninstall();
                    hook::uninstall();
                }
                TRUE
            }
            _ => TRUE,
        }
    }

    /// Optional idempotent explicit init export for hosts that call an initializer after loading.
    #[unsafe(no_mangle)]
    pub extern "system" fn StayPutPluginInit() -> i32 {
        let hinst = MODULE_HANDLE.load(Ordering::Acquire);
        if hinst != 0 {
            start_init_thread(hinst);
        }
        1
    }
}

#[cfg(windows)]
pub use windows_plugin::{DllMain, StayPutPluginInit};
