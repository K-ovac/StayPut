//! Main-thread save/restore logic using verified game offsets/functions.

use crate::log;
use crate::offsets::*;
use crate::sector::{Mat34V, ScriptHandle, Vec4A, unpack_sector_pos};
use crate::slot::{
    SidecarData, SlotData, StayPutPaths, VehicleTransform, load_slot, save_sidecar, save_slot,
};
use crate::time::utc_now_iso8601;
use crate::win::{is_callable, safe_read, safe_write};

fn field_addr(ent: u64, off: u64) -> Option<usize> {
    usize::try_from(ent.checked_add(off)?).ok()
}

fn read_global_ptr(base: u64, rva: u64) -> Option<u64> {
    let addr = usize::try_from(base.checked_add(rva)?).ok()?;
    let ptr = safe_read::<u64>(addr)?;
    (ptr > 0x10000).then_some(ptr)
}

fn read_local_ped(base: u64) -> Option<u64> {
    read_global_ptr(base, RVA_LOCAL_PLAYER_PED)
}

fn read_current_vehicle(base: u64) -> Option<u64> {
    read_global_ptr(base, RVA_CURRENT_VEHICLE)
}

fn read_entity_type(ent: u64) -> Option<u8> {
    safe_read::<u8>(field_addr(ent, OFF_ENTITY_TYPE)?)
}

fn read_entity_id(ent: u64) -> Option<u32> {
    safe_read::<u32>(field_addr(ent, OFF_ENTITY_ID)?)
}

fn fn_addr(base: u64, rva: u64) -> Option<usize> {
    let addr = usize::try_from(base.checked_add(rva)?).ok()?;
    is_callable(addr).then_some(addr)
}

fn heading_from_forward(fwd: &[f32; 4]) -> f32 {
    (-fwd[0]).atan2(fwd[1])
}

#[derive(Clone, Debug)]
struct CapturedTransform {
    world_pos: [f64; 3],
    right: [f32; 4],
    forward: [f32; 4],
    up: [f32; 4],
}

fn capture_entity(ent: u64) -> Result<CapturedTransform, String> {
    if ent < 0x10000 {
        return Err("invalid entity pointer".to_string());
    }
    let right = safe_read::<[f32; 4]>(field_addr(ent, OFF_RIGHT_VEC).ok_or("bad addr")?)
        .ok_or_else(|| "right vector unreadable".to_string())?;
    let forward = safe_read::<[f32; 4]>(field_addr(ent, OFF_FORWARD_VEC).ok_or("bad addr")?)
        .ok_or_else(|| "forward vector unreadable".to_string())?;
    let up = safe_read::<[f32; 4]>(field_addr(ent, OFF_UP_VEC).ok_or("bad addr")?)
        .ok_or_else(|| "up vector unreadable".to_string())?;
    let raw = safe_read::<[u32; 4]>(field_addr(ent, OFF_POS_PACKED).ok_or("bad addr")?)
        .ok_or_else(|| "packed position unreadable".to_string())?;
    let pos = unpack_sector_pos(raw);
    if !pos.iter().all(|v| v.is_finite() && v.abs() < 250_000.0) {
        return Err(format!("invalid unpacked position {pos:?}"));
    }
    if !right.iter().all(|v| v.is_finite())
        || !forward.iter().all(|v| v.is_finite())
        || !up.iter().all(|v| v.is_finite())
    {
        return Err("non-finite basis vector".to_string());
    }
    Ok(CapturedTransform {
        world_pos: [pos[0] as f64, pos[1] as f64, pos[2] as f64],
        right,
        forward,
        up,
    })
}

fn capture_vehicle(veh: u64) -> Result<VehicleTransform, String> {
    if let Some(t) = read_entity_type(veh) {
        if t != ENTITY_TYPE_VEHICLE {
            return Err(format!("entity is not a vehicle (type={t})"));
        }
    }
    let c = capture_entity(veh)?;
    Ok(VehicleTransform {
        world_pos: c.world_pos,
        right: c.right,
        forward: c.forward,
        up: c.up,
    })
}

/// Captures the player (and current vehicle) and writes `quicksave.json`.
pub fn save_quicksave(base: u64, paths: &StayPutPaths, name: &str) -> Result<(), String> {
    let ped =
        read_local_ped(base).ok_or_else(|| "local_player_ped is null/unreadable".to_string())?;
    match read_entity_type(ped) {
        Some(ENTITY_TYPE_PED) => {}
        Some(other) => {
            return Err(format!(
                "local_player_ped type is {other}, expected ped (3)"
            ));
        }
        None => return Err("local_player_ped entity_type unreadable".to_string()),
    }
    let p = capture_entity(ped).map_err(|e| format!("capture player failed: {e}"))?;

    let mut vehicle = None;
    if let Some(veh) = read_current_vehicle(base) {
        match capture_vehicle(veh) {
            Ok(v) => vehicle = Some(v),
            Err(e) => log::warn(&format!(
                "current_vehicle=0x{veh:X} present but not captured ({e}); saving on-foot transform"
            )),
        }
    }
    let slot = SlotData {
        name: name.to_string(),
        timestamp: utc_now_iso8601(),
        world_pos: p.world_pos,
        right: p.right,
        forward: p.forward,
        up: p.up,
        in_vehicle: vehicle.is_some(),
        vehicle,
    };
    let path = paths.quicksave_path();
    save_slot(&path, &slot).map_err(|e| format!("write quicksave: {e}"))?;
    log::info(&format!(
        "Saved '{}' to {} pos=[{:.3}, {:.3}, {:.3}] in_vehicle={}",
        slot.name,
        path.display(),
        slot.world_pos[0],
        slot.world_pos[1],
        slot.world_pos[2],
        slot.in_vehicle
    ));
    Ok(())
}

/// Saves the current local player transform into `sidecar/<slot>.json` with version `version`.
pub fn save_sidecar_for_slot(
    base: u64,
    paths: &StayPutPaths,
    slot: &str,
    version: u32,
) -> Result<(), String> {
    let ped =
        read_local_ped(base).ok_or_else(|| "local_player_ped is null/unreadable".to_string())?;
    match read_entity_type(ped) {
        Some(ENTITY_TYPE_PED) => {}
        Some(other) => {
            return Err(format!(
                "local_player_ped type is {other}, expected ped (3)"
            ));
        }
        None => return Err("local_player_ped entity_type unreadable".to_string()),
    }
    let p = capture_entity(ped).map_err(|e| format!("capture player failed: {e}"))?;
    let sidecar = SidecarData {
        slot: slot.to_string(),
        version,
        timestamp: utc_now_iso8601(),
        world_pos: p.world_pos,
        right: p.right,
        forward: p.forward,
        up: p.up,
    };
    let path = paths
        .sidecar_path(slot)
        .ok_or_else(|| format!("invalid sidecar slot id '{slot}'"))?;
    save_sidecar(&path, &sidecar).map_err(|e| format!("write sidecar: {e}"))?;
    log::info(&format!(
        "Saved sidecar slot={} version={} to {} pos=[{:.3}, {:.3}, {:.3}]",
        slot,
        version,
        path.display(),
        sidecar.world_pos[0],
        sidecar.world_pos[1],
        sidecar.world_pos[2]
    ));
    Ok(())
}

/// Applies a sidecar to the local player ped only (vehicle restoration is out of scope).
pub fn apply_sidecar(
    base: u64,
    sidecar: &SidecarData,
    zero_velocity_on_load: bool,
) -> Result<(), String> {
    sidecar.validate()?;
    if is_game_paused_live(base) {
        return Err("game is paused; sidecar teleport skipped".to_string());
    }
    let ped =
        read_local_ped(base).ok_or_else(|| "local_player_ped is null/unreadable".to_string())?;
    match read_entity_type(ped) {
        Some(ENTITY_TYPE_PED) => {}
        Some(other) => {
            return Err(format!(
                "local_player_ped type is {other}, expected ped (3)"
            ));
        }
        None => return Err("local_player_ped entity_type unreadable".to_string()),
    }
    let pos = sidecar.player_pos_f32();
    let mat = Mat34V::from_basis(sidecar.right, sidecar.forward, sidecar.up, pos);
    log::info(&format!(
        "Applying sidecar slot={} version={} pos=[{:.3}, {:.3}, {:.3}]",
        sidecar.slot,
        sidecar.version,
        sidecar.world_pos[0],
        sidecar.world_pos[1],
        sidecar.world_pos[2]
    ));
    teleport_ped(base, ped, pos, &sidecar.forward, &mat)?;
    sync_entity_physics(base, ped);
    set_entity_heading_from_forward(base, ped, &sidecar.forward);
    if zero_velocity_on_load {
        zero_entity_velocity(base, ped);
    }
    if let Some(raw) = field_addr(ped, OFF_POS_PACKED).and_then(safe_read::<[u32; 4]>) {
        let out = unpack_sector_pos(raw);
        log::debug(&format!(
            "sidecar ped packed position readback: [{:.3}, {:.3}, {:.3}]",
            out[0], out[1], out[2]
        ));
    }
    log::info("Applied sidecar player transform and synced physics");
    Ok(())
}

/// Snapshot logged while waiting for a game load to finish.
#[derive(Clone, Debug)]
pub struct LoadObservation {
    pub ped: u64,
    pub ped_type: Option<u8>,
    pub world_pos: Option<[f64; 3]>,
    pub paused: bool,
}

impl LoadObservation {
    /// A loaded world is ready when the local ped exists, is a ped, has a valid
    /// position, and the game is no longer in a pause/loading pause.
    ///
    /// `DLC::GET_IS_LOADING_SCREEN_ACTIVE` only appears in GotTwoApples research docs
    /// (`leonida-natives.tsv`, handler +0x03CCE040); neither project has a verified
    /// way to invoke that script native, so this uses live engine state instead.
    pub fn is_ready(&self) -> bool {
        self.ped > 0x10000
            && self.ped_type == Some(ENTITY_TYPE_PED)
            && self
                .world_pos
                .is_some_and(|p| p.iter().all(|v| v.is_finite() && v.abs() < 250_000.0))
            && !self.paused
    }
}

pub fn observe_load(base: u64) -> LoadObservation {
    let ped = base
        .checked_add(RVA_LOCAL_PLAYER_PED)
        .and_then(|a| usize::try_from(a).ok())
        .and_then(safe_read::<u64>)
        .unwrap_or(0);
    let ped_type = if ped > 0x10000 {
        read_entity_type(ped)
    } else {
        None
    };
    let world_pos = if ped > 0x10000 {
        capture_entity(ped).ok().map(|c| c.world_pos)
    } else {
        None
    };
    LoadObservation {
        ped,
        ped_type,
        world_pos,
        paused: is_game_paused_live(base),
    }
}

/// Optional pause safety check via `g_is_game_paused` (or `is_game_paused` function fallback).
pub fn is_game_paused_live(base: u64) -> bool {
    if let Some(addr) = usize::try_from(base.checked_add(RVA_G_IS_GAME_PAUSED).unwrap_or(0)).ok() {
        if let Some(v) = safe_read::<u8>(addr) {
            return v != 0;
        }
    }
    if let Some(addr) = fn_addr(base, RVA_FN_IS_GAME_PAUSED) {
        // SAFETY: verified 0-arg `is_game_paused() -> u8` on the main thread.
        let f: extern "system" fn() -> u8 = unsafe { std::mem::transmute(addr) };
        return f() != 0;
    }
    false
}

fn get_entity_script_handle(base: u64, ent: u64) -> Option<ScriptHandle> {
    let addr = fn_addr(base, RVA_FN_GET_SCRIPT_HANDLE_FOR_ENTITY)?;
    let mut handle = ScriptHandle::default();
    // SAFETY: verified 3-arg `GetScriptHandleForEntity(CEntity*, *mut ScriptHandle, mode=2)`.
    let f: extern "system" fn(u64, *mut ScriptHandle, u32) = unsafe { std::mem::transmute(addr) };
    f(ent, &mut handle, 2);
    handle.is_valid().then_some(handle)
}

/// Zeroes entity velocity via `get_script_handle_for_entity` + `set_entity_velocity_h`,
/// falling back to the legacy `set_entity_velocity` (`0x028B690`) entrypoint.
fn zero_entity_velocity(base: u64, ent: u64) {
    let zero = Vec4A([0.0, 0.0, 0.0, 0.0]);
    if let Some(addr) = fn_addr(base, RVA_FN_SET_ENTITY_VELOCITY_H) {
        if let Some(handle) = get_entity_script_handle(base, ent) {
            // SAFETY: verified 2-arg `ENTITY::SET_ENTITY_VELOCITY(&ScriptHandle, &Vec4A)`.
            let f: extern "system" fn(*const ScriptHandle, *const Vec4A) =
                unsafe { std::mem::transmute(addr) };
            f(&handle, &zero);
            log::debug(&format!("zero velocity (handle) ent=0x{ent:X}"));
            return;
        }
    }
    let Some(addr) = fn_addr(base, RVA_FN_SET_ENTITY_VELOCITY_FALLBACK) else {
        log::warn(&format!(
            "zero velocity failed: no velocity function for 0x{ent:X}"
        ));
        return;
    };
    let Some(ph_inst) = field_addr(ent, OFF_ENTITY_PH_INST).and_then(safe_read::<u64>) else {
        log::warn(&format!(
            "zero velocity fallback: ph_inst unreadable for 0x{ent:X}"
        ));
        return;
    };
    let Some(ent_id) = read_entity_id(ent) else {
        log::warn(&format!(
            "zero velocity fallback: entity_id unreadable for 0x{ent:X}"
        ));
        return;
    };
    if ph_inst < 0x10000 {
        return;
    }
    // SAFETY: verified legacy 4-arg `SetEntityVelocity(ph_inst, ent_id, &Vec4A, 1)`.
    let f: extern "system" fn(u64, u32, *const Vec4A, u8) = unsafe { std::mem::transmute(addr) };
    f(ph_inst, ent_id, &zero, 1);
    log::debug(&format!("zero velocity (legacy fallback) ent=0x{ent:X}"));
}

fn set_entity_heading_from_forward(base: u64, ent: u64, forward: &[f32; 4]) {
    let heading = heading_from_forward(forward);
    if !heading.is_finite() {
        return;
    }
    let Some(addr) = fn_addr(base, RVA_FN_SET_ENTITY_HEADING_H) else {
        return;
    };
    let Some(handle) = get_entity_script_handle(base, ent) else {
        return;
    };
    // SAFETY: verified `ENTITY::SET_ENTITY_HEADING(&ScriptHandle, f32 heading_rad)`.
    let f: extern "system" fn(*const ScriptHandle, f32) = unsafe { std::mem::transmute(addr) };
    f(&handle, heading);
}

fn sync_entity_physics(base: u64, ent: u64) {
    let (Some(get_addr), Some(commit_addr)) = (
        fn_addr(base, RVA_FN_GET_PHYS_SYNC_COMP),
        fn_addr(base, RVA_FN_COMMIT_PHYS_SYNC),
    ) else {
        log::warn("physics sync functions unavailable");
        return;
    };
    let Some(ent_id) = read_entity_id(ent) else {
        log::warn("physics sync: entity_id unreadable");
        return;
    };
    // SAFETY: verified `get_phys_sync_comp(ent_id) -> uintptr_t` on the main thread.
    let get_sync: extern "system" fn(u32) -> u64 = unsafe { std::mem::transmute(get_addr) };
    let comp = get_sync(ent_id);
    if comp > 0x10000 {
        // SAFETY: verified `commit_phys_sync(comp)` on the main thread.
        let commit: extern "system" fn(u64) = unsafe { std::mem::transmute(commit_addr) };
        commit(comp);
        log::debug(&format!(
            "physics sync committed ent=0x{ent:X} comp=0x{comp:X}"
        ));
    }
}

fn phys_unfreeze(base: u64, ent: u64) {
    if let Some(addr) = fn_addr(base, RVA_FN_PHYS_UNFREEZE) {
        // SAFETY: verified `phys_unfreeze(CEntity*)` on the main thread.
        let f: extern "system" fn(u64) = unsafe { std::mem::transmute(addr) };
        f(ent);
    }
}

/// Kept referenced for completeness with the verified RVA list (restore uses unfreeze only).
#[allow(dead_code)]
fn phys_freeze(base: u64, ent: u64) {
    if let Some(addr) = fn_addr(base, RVA_FN_PHYS_FREEZE) {
        // SAFETY: verified `phys_freeze(CEntity*)` on the main thread.
        let f: extern "system" fn(u64) = unsafe { std::mem::transmute(addr) };
        f(ent);
    }
}

fn teleport_via_setmatrix(ent: u64, mat: &Mat34V) -> Result<(), String> {
    let vtable = safe_read::<u64>(ent as usize)
        .filter(|v| *v > 0x10000)
        .ok_or_else(|| "entity vtable unreadable".to_string())?;
    let set_mat_addr = vtable
        .checked_add(VTBL_SET_MATRIX)
        .and_then(|a| usize::try_from(a).ok())
        .and_then(safe_read::<u64>)
        .filter(|a| is_callable(*a as usize))
        .ok_or_else(|| "vtable +0x170 (SetMatrix) unavailable".to_string())?;
    // SAFETY: verified virtual `CEntity::SetMatrix(ent, &Mat34V, bUpdatePhysics=1, bUpdateWorld=1, bWarp=1)`.
    let f: extern "system" fn(u64, *const Mat34V, u8, u8, u8) =
        unsafe { std::mem::transmute(set_mat_addr as usize) };
    f(ent, mat, 1, 1, 1);
    Ok(())
}

fn teleport_ped(
    base: u64,
    ped: u64,
    pos: [f32; 3],
    forward: &[f32; 4],
    mat: &Mat34V,
) -> Result<(), String> {
    let heading = heading_from_forward(forward);

    if let Some(addr) = fn_addr(base, RVA_FN_PED_TELEPORT) {
        let world = Vec4A([pos[0], pos[1], pos[2], 0.0]);
        // SAFETY: verified 7-arg
        // `CPed::TeleportInner(ped, &Vec4A, heading_rad, set_heading, bWarp, bFlag6, bResetCamPortal)`.
        let f: extern "system" fn(u64, *const Vec4A, f32, u8, u8, u8, u8) =
            unsafe { std::mem::transmute(addr) };
        f(ped, &world, heading, 1, 1, 1, 1);
        return Ok(());
    }

    // Fallback: vtable +0x170 SetMatrix and/or +0x178 SetPosition.
    let vtable = safe_read::<u64>(ped as usize)
        .filter(|v| *v > 0x10000)
        .ok_or_else(|| "ped vtable unreadable and ped_teleport unavailable".to_string())?;
    let mut called = false;
    if let Some(set_mat_addr) = vtable
        .checked_add(VTBL_SET_MATRIX)
        .and_then(|a| usize::try_from(a).ok())
        .and_then(safe_read::<u64>)
        .filter(|a| is_callable(*a as usize))
    {
        // SAFETY: verified virtual `CEntity::SetMatrix`.
        let f: extern "system" fn(u64, *const Mat34V, u8, u8, u8) =
            unsafe { std::mem::transmute(set_mat_addr as usize) };
        f(ped, mat, 1, 1, 1);
        called = true;
    }
    if let Some(set_pos_addr) = vtable
        .checked_add(VTBL_SET_POSITION)
        .and_then(|a| usize::try_from(a).ok())
        .and_then(safe_read::<u64>)
        .filter(|a| is_callable(*a as usize))
    {
        let world = Vec4A([pos[0], pos[1], pos[2], 0.0]);
        // SAFETY: verified virtual `CEntity::SetPosition(ent, &Vec4A, 1, 1, 1)`.
        let f: extern "system" fn(u64, *const Vec4A, u8, u8, u8) =
            unsafe { std::mem::transmute(set_pos_addr as usize) };
        f(ped, &world, 1, 1, 1);
        called = true;
    }
    if !called {
        let addr = field_addr(ped, OFF_POS_PACKED).ok_or("bad ped address")?;
        if safe_write::<[u32; 4]>(addr, mat.pos_packed) {
            log::warn("ped teleport fallback: wrote packed position only");
            called = true;
        }
    }
    if called {
        Ok(())
    } else {
        Err("ped teleport failed: ped_teleport and vtable fallbacks unavailable".to_string())
    }
}

/// Loads `quicksave.json` and restores the player/vehicle on the main tick thread.
pub fn load_quicksave(
    base: u64,
    paths: &StayPutPaths,
    zero_velocity_on_load: bool,
) -> Result<(), String> {
    let path = paths.quicksave_path();
    let slot = load_slot(&path).map_err(|e| format!("load quicksave: {e}"))?;

    if is_game_paused_live(base) {
        return Err("game is paused; load skipped (unpause and press load again)".to_string());
    }

    let ped =
        read_local_ped(base).ok_or_else(|| "local_player_ped is null/unreadable".to_string())?;
    match read_entity_type(ped) {
        Some(ENTITY_TYPE_PED) => {}
        Some(other) => {
            return Err(format!(
                "local_player_ped type is {other}, expected ped (3)"
            ));
        }
        None => return Err("local_player_ped entity_type unreadable".to_string()),
    }
    let current_vehicle = read_current_vehicle(base).filter(|&veh| {
        let ok = match read_entity_type(veh) {
            Some(ENTITY_TYPE_VEHICLE) => true,
            Some(t) => {
                log::warn(&format!(
                    "current_vehicle 0x{veh:X} has unexpected type {t}; ignoring"
                ));
                false
            }
            None => false,
        };
        ok
    });

    log::info(&format!(
        "Restoring '{}' ({}) pos=[{:.3}, {:.3}, {:.3}] in_vehicle={} current_vehicle={}",
        slot.name,
        slot.timestamp,
        slot.world_pos[0],
        slot.world_pos[1],
        slot.world_pos[2],
        slot.in_vehicle,
        current_vehicle.is_some()
    ));

    if slot.in_vehicle {
        if let Some(veh) = current_vehicle {
            let veh_t = slot
                .vehicle
                .as_ref()
                .expect("validated in_vehicle has vehicle");
            let veh_mat = Mat34V::from_basis(
                veh_t.right,
                veh_t.forward,
                veh_t.up,
                SlotData::pos_f32(veh_t.world_pos),
            );
            teleport_via_setmatrix(veh, &veh_mat)?;
            phys_unfreeze(base, veh);
            if zero_velocity_on_load {
                zero_entity_velocity(base, veh);
            }

            // Sync the player ped to the teleported vehicle.
            phys_unfreeze(base, ped);
            set_entity_heading_from_forward(base, ped, &slot.forward);
            sync_entity_physics(base, ped);
            if zero_velocity_on_load {
                zero_entity_velocity(base, ped);
            }
            log::info("Restored vehicle transform, unfroze physics, zeroed velocity, synced ped");
            return Ok(());
        }
        log::warn(
            "Saved state was in a vehicle but player is currently on foot; restoring ped transform",
        );
    }

    let mat = Mat34V::from_basis(slot.right, slot.forward, slot.up, slot.player_pos_f32());
    teleport_ped(base, ped, slot.player_pos_f32(), &slot.forward, &mat)?;
    sync_entity_physics(base, ped);
    set_entity_heading_from_forward(base, ped, &slot.forward);
    if zero_velocity_on_load {
        zero_entity_velocity(base, ped);
    }

    // Read back the stored packed position for diagnostics.
    if let Some(raw) = field_addr(ped, OFF_POS_PACKED).and_then(safe_read::<[u32; 4]>) {
        let out = unpack_sector_pos(raw);
        log::debug(&format!(
            "ped packed position readback: [{:.3}, {:.3}, {:.3}]",
            out[0], out[1], out[2]
        ));
    }
    log::info("Restored player transform and synced physics");
    Ok(())
}
