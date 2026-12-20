//! Hotkey string parsing (e.g. `F5`, `Shift+F5`) and Win32 virtual-key matching.

/// Parsed hotkey: a virtual-key code plus exact modifier requirements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCombo {
    pub vk: i32,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

impl KeyCombo {
    pub fn parse(text: &str) -> Option<Self> {
        let mut combo = KeyCombo {
            vk: 0,
            shift: false,
            ctrl: false,
            alt: false,
        };
        let mut key_token: Option<&str> = None;
        for raw in text.split('+') {
            let tok = raw.trim();
            if tok.is_empty() {
                return None;
            }
            match tok.to_ascii_lowercase().as_str() {
                "shift" => combo.shift = true,
                "ctrl" | "control" => combo.ctrl = true,
                "alt" | "menu" => combo.alt = true,
                _ => {
                    if key_token.is_some() {
                        return None;
                    }
                    key_token = Some(tok);
                }
            }
        }
        let key = key_token?;
        combo.vk = parse_vk(key)?;
        Some(combo)
    }

    /// Matches only when the key is down and modifiers match the configured combo exactly.
    pub fn matches(&self, key_down: bool, shift: bool, ctrl: bool, alt: bool) -> bool {
        key_down && self.shift == shift && self.ctrl == ctrl && self.alt == alt
    }
}

fn parse_vk(raw: &str) -> Option<i32> {
    let lower = raw.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("vk:") {
        let n = if let Some(hex) = hex.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            hex.parse::<u32>().ok()?
        };
        return (n <= 0xFF).then_some(n as i32);
    }
    if let Some(rest) = lower.strip_prefix('f') {
        if let Ok(n) = rest.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Some(0x70 + (n as i32 - 1));
            }
            return None;
        }
    }
    if lower.len() == 1 {
        let b = lower.as_bytes()[0];
        if b.is_ascii_lowercase() {
            return Some(b.to_ascii_uppercase() as i32);
        }
        if b.is_ascii_digit() {
            return Some(b as i32);
        }
    }
    Some(match lower.as_str() {
        "space" => 0x20,
        "tab" => 0x09,
        "enter" | "return" => 0x0D,
        "esc" | "escape" => 0x1B,
        "backspace" => 0x08,
        "insert" | "ins" => 0x2D,
        "delete" | "del" => 0x2E,
        "home" => 0x24,
        "end" => 0x23,
        "pageup" | "pgup" => 0x21,
        "pagedown" | "pgdn" => 0x22,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "grave" | "`" | "~" => 0xC0,
        "minus" | "-" => 0xBD,
        "equals" | "=" => 0xBB,
        "comma" | "," => 0xBC,
        "period" | "." => 0xBE,
        "slash" | "/" => 0xBF,
        "semicolon" | ";" => 0xBA,
        "quote" | "'" => 0xDE,
        "leftbracket" | "[" => 0xDB,
        "backslash" | "\\" => 0xDC,
        "rightbracket" | "]" => 0xDD,
        "numlock" => 0x90,
        "scrolllock" => 0x91,
        "pause" => 0x13,
        "capslock" => 0x14,
        "printscreen" => 0x2C,
        "lshift" => 0xA0,
        "rshift" => 0xA1,
        "lctrl" => 0xA2,
        "rctrl" => 0xA3,
        "lalt" => 0xA4,
        "ralt" => 0xA5,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults() {
        let f5 = KeyCombo::parse("F5").unwrap();
        assert_eq!(
            f5,
            KeyCombo {
                vk: 0x74,
                shift: false,
                ctrl: false,
                alt: false
            }
        );
        let f4 = KeyCombo::parse("f4").unwrap();
        assert_eq!(f4.vk, 0x73);
        let shift_f5 = KeyCombo::parse("Shift+F5").unwrap();
        assert_eq!(
            shift_f5,
            KeyCombo {
                vk: 0x74,
                shift: true,
                ctrl: false,
                alt: false
            }
        );
    }

    #[test]
    fn exact_modifier_matching() {
        let f5 = KeyCombo::parse("F5").unwrap();
        assert!(f5.matches(true, false, false, false));
        assert!(!f5.matches(false, false, false, false));
        assert!(!f5.matches(true, true, false, false));

        let sf5 = KeyCombo::parse("Shift+F5").unwrap();
        assert!(sf5.matches(true, true, false, false));
        assert!(!sf5.matches(true, false, false, false));
    }

    #[test]
    fn parses_misc_keys_and_rejects_garbage() {
        assert_eq!(
            KeyCombo::parse("Ctrl+Alt+M").unwrap(),
            KeyCombo {
                vk: b'M' as i32,
                shift: false,
                ctrl: true,
                alt: true,
            }
        );
        assert_eq!(KeyCombo::parse("vk:0x78").unwrap().vk, 0x78);
        assert_eq!(KeyCombo::parse("F24").unwrap().vk, 0x87);
        assert!(KeyCombo::parse("F25").is_none());
        assert!(KeyCombo::parse("").is_none());
        assert!(KeyCombo::parse("Shift+").is_none());
        assert!(KeyCombo::parse("A+B").is_none());
        assert!(KeyCombo::parse("NotAKey").is_none());
    }
}
