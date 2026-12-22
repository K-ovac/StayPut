//! `<plugin_dir>/StayPut/config.json` schema and load/save helpers.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::slot::write_json_atomic;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hotkeys {
    pub quick_save: String,
    pub quick_load: String,
    pub toggle_ui: String,
}

impl Default for Hotkeys {
    fn default() -> Self {
        Self {
            quick_save: "F5".to_string(),
            quick_load: "F4".to_string(),
            toggle_ui: "Shift+F5".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub hotkeys: Hotkeys,
    pub zero_velocity_on_load: bool,
    pub enable_save_probe: bool,
    pub probe_all_files: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hotkeys: Hotkeys::default(),
            zero_velocity_on_load: true,
            enable_save_probe: false,
            probe_all_files: false,
        }
    }
}

impl Config {
    /// Loads `path`. When the file does not exist, writes the default config and returns it.
    pub fn load_or_create(path: &Path) -> Result<Config, String> {
        if !path.exists() {
            let cfg = Config::default();
            write_json_atomic(path, &cfg)?;
            return Ok(cfg);
        }
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let cfg: Config =
            serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        write_json_atomic(path, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn default_config_matches_spec() {
        let cfg = Config::default();
        assert_eq!(cfg.hotkeys.quick_save, "F5");
        assert_eq!(cfg.hotkeys.quick_load, "F4");
        assert_eq!(cfg.hotkeys.toggle_ui, "Shift+F5");
        assert!(cfg.zero_velocity_on_load);
        assert!(!cfg.enable_save_probe);
        assert!(!cfg.probe_all_files);
        let json = serde_json::to_string_pretty(&cfg).unwrap();
        assert!(json.contains("\"quick_save\": \"F5\""));
        assert!(json.contains("\"zero_velocity_on_load\": true"));
        assert!(json.contains("\"enable_save_probe\": false"));
        assert!(json.contains("\"probe_all_files\": false"));
    }

    #[test]
    fn missing_fields_use_defaults() {
        let cfg: Config = serde_json::from_str(r#"{"zero_velocity_on_load": false}"#).unwrap();
        assert_eq!(cfg.hotkeys, Hotkeys::default());
        assert!(!cfg.zero_velocity_on_load);
        assert!(!cfg.enable_save_probe);
        assert!(!cfg.probe_all_files);
    }

    #[test]
    fn load_or_create_writes_default_file() {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("stayput_cfg_{}_{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.json");
        let cfg = Config::load_or_create(&path).unwrap();
        assert_eq!(cfg, Config::default());
        assert!(path.exists());
        let loaded = Config::load_or_create(&path).unwrap();
        assert_eq!(loaded, Config::default());
        let _ = fs::remove_dir_all(&dir);
    }
}
