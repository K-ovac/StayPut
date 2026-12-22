//! JSON slot / config path layout and atomic JSON persistence.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::offsets;
use crate::sector::pack_sector_pos;

/// Saved transform for the vehicle (or any secondary entity).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VehicleTransform {
    pub world_pos: [f64; 3],
    pub right: [f32; 4],
    pub forward: [f32; 4],
    pub up: [f32; 4],
}

/// Slot JSON schema shared by `quicksave.json` and `slots/slot_XX.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotData {
    pub name: String,
    pub timestamp: String,
    pub world_pos: [f64; 3],
    pub right: [f32; 4],
    pub forward: [f32; 4],
    pub up: [f32; 4],
    pub in_vehicle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vehicle: Option<VehicleTransform>,
}

fn finite_slice<const N: usize>(v: &[f32; N]) -> bool {
    v.iter().all(|x| x.is_finite())
}

fn valid_world_pos(p: &[f64; 3]) -> bool {
    p.iter().all(|x| x.is_finite() && x.abs() < 250_000.0)
}

fn valid_basis(right: &[f32; 4], forward: &[f32; 4], up: &[f32; 4]) -> bool {
    if !finite_slice(right) || !finite_slice(forward) || !finite_slice(up) {
        return false;
    }
    let r2 = right[0] * right[0] + right[1] * right[1] + right[2] * right[2];
    let f2 = forward[0] * forward[0] + forward[1] * forward[1] + forward[2] * forward[2];
    let u2 = up[0] * up[0] + up[1] * up[1] + up[2] * up[2];
    r2 > 1e-6 && f2 > 1e-6 && u2 > 1e-6
}

impl SlotData {
    /// Rejects NaN/inf/extreme/corrupt transforms before any game function is called.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_world_pos(&self.world_pos) {
            return Err("world_pos is not finite or out of range".to_string());
        }
        if !valid_basis(&self.right, &self.forward, &self.up) {
            return Err("player basis is invalid".to_string());
        }
        if let Some(v) = &self.vehicle {
            if !valid_world_pos(&v.world_pos) {
                return Err("vehicle.world_pos is not finite or out of range".to_string());
            }
            if !valid_basis(&v.right, &v.forward, &v.up) {
                return Err("vehicle basis is invalid".to_string());
            }
        } else if self.in_vehicle {
            return Err("in_vehicle is true but vehicle transform is missing".to_string());
        }
        Ok(())
    }

    /// Packed sector coordinates for the player position.
    pub fn player_pos_f32(&self) -> [f32; 3] {
        [
            self.world_pos[0] as f32,
            self.world_pos[1] as f32,
            self.world_pos[2] as f32,
        ]
    }

    /// Packed sector coordinates for a transform (f64 -> f32 -> 32m sectors).
    pub fn pos_f32(p: [f64; 3]) -> [f32; 3] {
        [p[0] as f32, p[1] as f32, p[2] as f32]
    }

    pub fn player_pos_packed(&self) -> [u32; 4] {
        pack_sector_pos(self.player_pos_f32())
    }
}

/// Sidecar position file bound to a game save slot (`sidecar/SARC####.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SidecarData {
    pub slot: String,
    pub version: u32,
    pub timestamp: String,
    pub world_pos: [f64; 3],
    pub right: [f32; 4],
    pub forward: [f32; 4],
    pub up: [f32; 4],
}

impl SidecarData {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_world_pos(&self.world_pos) {
            return Err("world_pos is not finite or out of range".to_string());
        }
        if !valid_basis(&self.right, &self.forward, &self.up) {
            return Err("player basis is invalid".to_string());
        }
        Ok(())
    }

    pub fn matches_version(&self, expected_version: u32) -> bool {
        self.version == expected_version
    }

    pub fn player_pos_f32(&self) -> [f32; 3] {
        [
            self.world_pos[0] as f32,
            self.world_pos[1] as f32,
            self.world_pos[2] as f32,
        ]
    }
}

/// Result of looking up a sidecar for a load event.
#[derive(Clone, Debug, PartialEq)]
pub enum SidecarLoad {
    Missing,
    VersionMismatch { found: u32 },
    Loaded(SidecarData),
}

/// Returns a valid save-slot id (`SARC####`) unchanged, or `None` if it is malformed.
pub fn is_valid_sidecar_slot(slot: &str) -> bool {
    let b = slot.as_bytes();
    b.len() == 8
        && b[..4].eq_ignore_ascii_case(b"SARC")
        && b[4..].iter().all(|c| c.is_ascii_digit())
}

/// Directory layout under `<plugin_dir>/StayPut/`.
#[derive(Clone, Debug)]
pub struct StayPutPaths {
    root: PathBuf,
}

impl StayPutPaths {
    pub fn new(plugin_dir: &Path) -> Self {
        Self {
            root: plugin_dir.join("StayPut"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    pub fn log_path(&self) -> PathBuf {
        self.root.join("StayPut.log")
    }

    pub fn quicksave_path(&self) -> PathBuf {
        self.root.join("quicksave.json")
    }

    pub fn slots_dir(&self) -> PathBuf {
        self.root.join("slots")
    }

    pub fn sidecar_dir(&self) -> PathBuf {
        self.root.join("sidecar")
    }

    /// Path for a game save sidecar (`sidecar/SARC####.json`).
    pub fn sidecar_path(&self, slot: &str) -> Option<PathBuf> {
        is_valid_sidecar_slot(slot).then(|| self.sidecar_dir().join(format!("{slot}.json")))
    }

    /// Path for slot 1..=10 (`slots/slot_01.json` .. `slots/slot_10.json`).
    pub fn slot_path(&self, slot: u8) -> Option<PathBuf> {
        (1..=10)
            .contains(&slot)
            .then(|| self.slots_dir().join(format!("slot_{slot:02}.json")))
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        fs::create_dir_all(self.slots_dir())?;
        fs::create_dir_all(self.sidecar_dir())
    }
}

/// Atomically writes pretty JSON to `path` (write temp file, then rename).
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
        f.write_all(&bytes)
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.flush())
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
    }
    if let Err(first) = fs::rename(&tmp_path, path) {
        // Windows rename over an existing file can fail on some filesystems; retry after removal.
        let _ = fs::remove_file(path);
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "rename {} -> {}: {e} (initial: {first})",
                tmp_path.display(),
                path.display()
            )
        })?;
    }
    Ok(())
}

pub fn save_slot(path: &Path, slot: &SlotData) -> Result<(), String> {
    slot.validate()?;
    write_json_atomic(path, slot)
}

pub fn load_slot(path: &Path) -> Result<SlotData, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let slot: SlotData =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    slot.validate()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(slot)
}

pub fn save_sidecar(path: &Path, data: &SidecarData) -> Result<(), String> {
    data.validate()?;
    write_json_atomic(path, data)
}

pub fn load_sidecar(path: &Path) -> Result<SidecarData, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let data: SidecarData =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    data.validate()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(data)
}

/// Loads a sidecar only when it exists and its saved game version matches.
pub fn load_sidecar_for(path: &Path, expected_version: u32) -> Result<SidecarLoad, String> {
    if !path.exists() {
        return Ok(SidecarLoad::Missing);
    }
    let data = load_sidecar(path)?;
    if !data.matches_version(expected_version) {
        return Ok(SidecarLoad::VersionMismatch {
            found: data.version,
        });
    }
    Ok(SidecarLoad::Loaded(data))
}

// Keep offsets referenced in host builds where game code is not compiled.
#[allow(dead_code)]
const _: u64 = offsets::OFF_POS_PACKED;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("stayput_test_{}_{}_{}", tag, std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_slot(in_vehicle: bool) -> SlotData {
        SlotData {
            name: "slot_03".to_string(),
            timestamp: "2026-12-21T01:02:03Z".to_string(),
            world_pos: [123.5, -456.25, 78.125],
            right: [1.0, 0.0, 0.0, 0.0],
            forward: [0.0, 1.0, 0.0, 0.0],
            up: [0.0, 0.0, 1.0, 0.0],
            in_vehicle,
            vehicle: in_vehicle.then(|| VehicleTransform {
                world_pos: [124.0, -455.0, 79.0],
                right: [0.0, -1.0, 0.0, 0.0],
                forward: [1.0, 0.0, 0.0, 0.0],
                up: [0.0, 0.0, 1.0, 0.0],
            }),
        }
    }

    #[test]
    fn slot_json_round_trip_without_vehicle() {
        let slot = sample_slot(false);
        let json = serde_json::to_string_pretty(&slot).unwrap();
        assert!(json.contains("\"world_pos\""));
        assert!(json.contains("\"in_vehicle\": false"));
        assert!(!json.contains("\"vehicle\""));
        let back: SlotData = serde_json::from_str(&json).unwrap();
        assert_eq!(back, slot);
        back.validate().unwrap();
    }

    #[test]
    fn slot_json_round_trip_with_vehicle() {
        let slot = sample_slot(true);
        let json = serde_json::to_string_pretty(&slot).unwrap();
        assert!(json.contains("\"vehicle\""));
        let back: SlotData = serde_json::from_str(&json).unwrap();
        assert_eq!(back, slot);
        back.validate().unwrap();
    }

    #[test]
    fn slot_file_save_load_and_paths() {
        let dir = temp_dir("slot_files");
        let paths = StayPutPaths::new(&dir);
        paths.ensure_dirs().unwrap();
        assert_eq!(paths.root(), dir.join("StayPut"));
        assert_eq!(paths.slot_path(0), None);
        assert_eq!(paths.slot_path(11), None);
        assert_eq!(
            paths.slot_path(1).unwrap(),
            dir.join("StayPut").join("slots").join("slot_01.json")
        );
        assert_eq!(
            paths.slot_path(10).unwrap(),
            dir.join("StayPut").join("slots").join("slot_10.json")
        );

        let slot = sample_slot(true);
        save_slot(&paths.slot_path(3).unwrap(), &slot).unwrap();
        let loaded = load_slot(&paths.slot_path(3).unwrap()).unwrap();
        assert_eq!(loaded, slot);
        assert!(
            !paths
                .slot_path(3)
                .unwrap()
                .with_extension("json.tmp")
                .exists()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_rejects_bad_data() {
        let mut slot = sample_slot(false);
        slot.world_pos[0] = f64::NAN;
        assert!(slot.validate().is_err());

        let mut slot = sample_slot(false);
        slot.forward = [0.0; 4];
        assert!(slot.validate().is_err());

        let mut slot = sample_slot(true);
        slot.vehicle = None;
        assert!(slot.validate().is_err());

        let mut sidecar = sample_sidecar(2);
        sidecar.up = [0.0; 4];
        assert!(sidecar.validate().is_err());
    }

    fn sample_sidecar(version: u32) -> SidecarData {
        SidecarData {
            slot: "SARC0003".to_string(),
            version,
            timestamp: "2026-12-21T01:02:03Z".to_string(),
            world_pos: [123.5, -456.25, 78.125],
            right: [1.0, 0.0, 0.0, 0.0],
            forward: [0.0, 1.0, 0.0, 0.0],
            up: [0.0, 0.0, 1.0, 0.0],
        }
    }

    #[test]
    fn sidecar_path_round_trip_and_version_matching() {
        let dir = temp_dir("sidecar");
        let paths = StayPutPaths::new(&dir);
        paths.ensure_dirs().unwrap();
        assert_eq!(
            paths.sidecar_path("SARC0003").unwrap(),
            dir.join("StayPut").join("sidecar").join("SARC0003.json")
        );
        assert!(paths.sidecar_path("../SARC0003").is_none());
        assert!(paths.sidecar_path("SARC003").is_none());
        assert!(paths.sidecar_path("SARC00AB").is_none());
        assert!(is_valid_sidecar_slot("SARC0015"));

        let path = paths.sidecar_path("SARC0003").unwrap();
        let sidecar = sample_sidecar(2);
        save_sidecar(&path, &sidecar).unwrap();
        assert!(sidecar.matches_version(2));
        assert!(!sidecar.matches_version(3));
        assert_eq!(
            load_sidecar_for(&path, 2).unwrap(),
            SidecarLoad::Loaded(sidecar)
        );
        assert_eq!(
            load_sidecar_for(&path, 3).unwrap(),
            SidecarLoad::VersionMismatch { found: 2 }
        );
        let missing = paths.sidecar_path("SARC9999").unwrap();
        assert_eq!(load_sidecar_for(&missing, 2).unwrap(), SidecarLoad::Missing);

        let _ = fs::remove_dir_all(&dir);
    }
}
