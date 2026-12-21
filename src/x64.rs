//! Minimal x86-64 instruction length decoder and trampoline builder for safe inline hooks.
//!
//! Only used for the temporary save-probe inline fallback. Unsupported instructions return
//! `None`/`Err` so the hook is skipped safely instead of corrupting the target prologue.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelBranch {
    Rel8 { offset: usize },
    Rel32 { offset: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedInsn {
    pub len: usize,
    /// Offset of a 32-bit RIP-relative displacement inside the instruction.
    pub riprel_disp_offset: Option<usize>,
    /// Offset of a relative branch displacement inside the instruction.
    pub rel_branch: Option<RelBranch>,
}

fn skip(bytes: &[u8], i: &mut usize, n: usize) -> Option<()> {
    let next = i.checked_add(n)?;
    if next > bytes.len() {
        return None;
    }
    *i = next;
    Some(())
}

/// Parses ModRM (+SIB/displacement). Returns `(riprel_disp_offset, modrm.reg)`.
fn parse_modrm(bytes: &[u8], i: &mut usize, addr_size_32: bool) -> Option<(Option<usize>, u8)> {
    let modrm = *bytes.get(*i)?;
    *i += 1;
    let mod_bits = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if mod_bits == 3 {
        return Some((None, reg));
    }
    let mut riprel = None;
    if rm == 4 {
        // SIB byte
        let sib = *bytes.get(*i)?;
        *i += 1;
        let base = sib & 7;
        if mod_bits == 0 && base == 5 {
            skip(bytes, i, 4)?;
        } else if mod_bits == 1 {
            skip(bytes, i, 1)?;
        } else if mod_bits == 2 {
            skip(bytes, i, 4)?;
        }
    } else if mod_bits == 0 && rm == 5 {
        if !addr_size_32 {
            riprel = Some(*i);
        }
        skip(bytes, i, 4)?;
    } else {
        match mod_bits {
            1 => skip(bytes, i, 1)?,
            2 => skip(bytes, i, 4)?,
            _ => {}
        }
    }
    Some((riprel, reg))
}

/// Decodes one x86-64 instruction and returns its length plus relocation metadata.
pub fn decode_insn(bytes: &[u8]) -> Option<DecodedInsn> {
    if bytes.is_empty() {
        return None;
    }
    let mut i = 0usize;
    let mut rex_w = false;
    let mut op_size_16 = false;
    let mut addr_size_32 = false;

    loop {
        let b = *bytes.get(i)?;
        match b {
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 => i += 1,
            0x66 => {
                op_size_16 = true;
                i += 1;
            }
            0x67 => {
                addr_size_32 = true;
                i += 1;
            }
            0x40..=0x4F => {
                rex_w = (b & 0x08) != 0;
                i += 1;
                break; // REX is the final prefix before the opcode
            }
            _ => break,
        }
        if i >= bytes.len() {
            return None;
        }
    }

    let op = *bytes.get(i)?;
    i += 1;
    let imm_opsize = if op_size_16 { 2 } else { 4 };

    let mut has_modrm = false;
    let mut imm = 0usize;
    let mut riprel = None;
    let mut rel = None;
    let mut group3_byte = false;
    let mut group3_word = false;

    if op == 0x0F {
        let op2 = *bytes.get(i)?;
        i += 1;
        match op2 {
            0x38 | 0x3A => return None, // three-byte opcode maps unsupported
            0x80..=0x8F => {
                rel = Some(RelBranch::Rel32 { offset: i });
                imm = 4;
            }
            0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0B | 0x0E | 0x30 | 0x31 | 0x32 | 0x33 | 0x34
            | 0x35 | 0x37 | 0x77 | 0xA0 | 0xA1 | 0xA2 | 0xA8 | 0xA9 | 0xAA => {}
            0xC8..=0xCF => {} // bswap reg
            0x70..=0x73 => {
                has_modrm = true;
                imm = 1;
            }
            0x00..=0x03
            | 0x0D
            | 0x10..=0x17
            | 0x18..=0x1F
            | 0x20..=0x23
            | 0x28..=0x2F
            | 0x40..=0x6F
            | 0x74..=0x76
            | 0x7C..=0x7F
            | 0x90..=0x9F
            | 0xA3..=0xA5
            | 0xAB..=0xAF
            | 0xB0..=0xB9
            | 0xBB..=0xBF
            | 0xC0..=0xC1
            | 0xC3
            | 0xC7
            | 0xD0..=0xFF => {
                has_modrm = true;
            }
            0xC2 | 0xC4 | 0xC5 | 0xC6 => {
                has_modrm = true;
                imm = 1;
            }
            0xBA => {
                has_modrm = true;
                imm = 1;
            }
            _ => return None,
        }
    } else {
        match op {
            0x00..=0x05
            | 0x08..=0x0D
            | 0x10..=0x15
            | 0x18..=0x1D
            | 0x20..=0x25
            | 0x28..=0x2D
            | 0x30..=0x35
            | 0x38..=0x3D => match op & 7 {
                0..=3 => has_modrm = true,
                4 => imm = 1,
                5 => imm = imm_opsize,
                _ => return None,
            },
            0x50..=0x5F => {}
            0x63 => has_modrm = true, // movsxd
            0x68 => imm = if op_size_16 { 2 } else { 4 },
            0x69 => {
                has_modrm = true;
                imm = if op_size_16 { 2 } else { 4 };
            }
            0x6A => imm = 1,
            0x6B => {
                has_modrm = true;
                imm = 1;
            }
            0x6C..=0x6F => {}
            0x70..=0x7F => {
                rel = Some(RelBranch::Rel8 { offset: i });
                imm = 1;
            }
            0x80 | 0x82 => {
                has_modrm = true;
                imm = 1;
            }
            0x81 => {
                has_modrm = true;
                imm = imm_opsize;
            }
            0x83 => {
                has_modrm = true;
                imm = 1;
            }
            0x84..=0x8F => has_modrm = true,
            0x90..=0x99 => {}
            0x9B..=0x9F => {}
            0xA0..=0xA3 => imm = if addr_size_32 { 4 } else { 8 },
            0xA4..=0xA7 => {}
            0xA8 => imm = 1,
            0xA9 => imm = imm_opsize,
            0xAA..=0xAF => {}
            0xB0..=0xB7 => imm = 1,
            0xB8..=0xBF => {
                imm = if rex_w {
                    8
                } else if op_size_16 {
                    2
                } else {
                    4
                }
            }
            0xC0 | 0xC1 => {
                has_modrm = true;
                imm = 1;
            }
            0xC2 => imm = 2,
            0xC3 => {}
            0xC6 => {
                has_modrm = true;
                imm = 1;
            }
            0xC7 => {
                has_modrm = true;
                imm = imm_opsize;
            }
            0xC8 => imm = 3,
            0xC9 => {}
            0xCA => imm = 2,
            0xCB | 0xCC | 0xD7 => {}
            0xCD => imm = 1,
            0xD0..=0xD3 => has_modrm = true,
            0xD8..=0xDF => has_modrm = true,
            0xE0..=0xE3 => {
                rel = Some(RelBranch::Rel8 { offset: i });
                imm = 1;
            }
            0xE4..=0xE7 => imm = 1,
            0xE8 | 0xE9 => {
                rel = Some(RelBranch::Rel32 { offset: i });
                imm = 4;
            }
            0xEB => {
                rel = Some(RelBranch::Rel8 { offset: i });
                imm = 1;
            }
            0xEC..=0xEF => {}
            0xF4 | 0xF5 => {}
            0xF6 => {
                has_modrm = true;
                group3_byte = true;
            }
            0xF7 => {
                has_modrm = true;
                group3_word = true;
            }
            0xF8..=0xFD => {}
            0xFE | 0xFF => has_modrm = true,
            // Invalid in 64-bit mode or VEX/EVEX prefixes we intentionally do not support.
            0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x1F | 0x27 | 0x2F | 0x37 | 0x3F | 0x60
            | 0x61 | 0x62 | 0x9A | 0xC4 | 0xC5 | 0xCE | 0xCF | 0xD4 | 0xD5 | 0xD6 | 0xEA => {
                return None;
            }
            _ => return None,
        }
    }

    let mut modrm_reg = 0u8;
    if has_modrm {
        let (rp, reg) = parse_modrm(bytes, &mut i, addr_size_32)?;
        riprel = rp;
        modrm_reg = reg;
    }

    if group3_byte && (modrm_reg == 0 || modrm_reg == 1) {
        imm = 1;
    }
    if group3_word && (modrm_reg == 0 || modrm_reg == 1) {
        imm = imm_opsize;
    }

    skip(bytes, &mut i, imm)?;
    Some(DecodedInsn {
        len: i,
        riprel_disp_offset: riprel,
        rel_branch: rel,
    })
}

/// Builds a trampoline containing relocated stolen prologue instructions followed by an
/// absolute jump back to `target + stolen_len`. Returns `(trampoline_bytes, stolen_len)`.
pub fn build_trampoline(
    target_addr: usize,
    tramp_addr: usize,
    target_bytes: &[u8],
    min_len: usize,
) -> Result<(Vec<u8>, usize), String> {
    if min_len == 0 {
        return Err("min_len must be > 0".to_string());
    }
    let mut decoded: Vec<(usize, DecodedInsn)> = Vec::new();
    let mut off = 0usize;
    while off < min_len {
        if off >= target_bytes.len() {
            return Err("target prologue too short".to_string());
        }
        let insn = decode_insn(&target_bytes[off..])
            .ok_or_else(|| format!("unsupported x64 instruction at target+0x{off:X}"))?;
        if insn.len == 0
            || off
                .checked_add(insn.len)
                .is_none_or(|e| e > target_bytes.len())
        {
            return Err(format!("truncated instruction at target+0x{off:X}"));
        }
        decoded.push((off, insn));
        off += insn.len;
    }
    let stolen_len = off;
    let t_end = target_addr
        .checked_add(stolen_len)
        .ok_or_else(|| "target address overflow".to_string())?;

    let mut out = Vec::with_capacity(stolen_len + 32);
    for (orig_off, insn) in &decoded {
        let orig_insn_addr = target_addr
            .checked_add(*orig_off)
            .ok_or_else(|| "target address overflow".to_string())?;
        let new_insn_addr = tramp_addr
            .checked_add(out.len())
            .ok_or_else(|| "trampoline address overflow".to_string())?;
        let mut bytes = target_bytes[*orig_off..*orig_off + insn.len].to_vec();

        if let Some(disp_off) = insn.riprel_disp_offset {
            if disp_off + 4 > bytes.len() {
                return Err("RIP-relative displacement out of instruction bounds".to_string());
            }
            let old_disp = i32::from_le_bytes(bytes[disp_off..disp_off + 4].try_into().unwrap());
            let orig_next = orig_insn_addr
                .checked_add(insn.len)
                .ok_or_else(|| "instruction address overflow".to_string())?;
            let new_next = new_insn_addr
                .checked_add(insn.len)
                .ok_or_else(|| "instruction address overflow".to_string())?;
            let new_disp_i64 = old_disp as i64 + orig_next as i64 - new_next as i64;
            let new_disp = i32::try_from(new_disp_i64)
                .map_err(|_| "relocated RIP-relative displacement out of range".to_string())?;
            bytes[disp_off..disp_off + 4].copy_from_slice(&new_disp.to_le_bytes());
        }

        if let Some(rel) = insn.rel_branch {
            let (disp_off, size) = match rel {
                RelBranch::Rel8 { offset } => (offset, 1usize),
                RelBranch::Rel32 { offset } => (offset, 4usize),
            };
            if disp_off + size > bytes.len() {
                return Err("branch displacement out of instruction bounds".to_string());
            }
            let old_disp: i64 = if size == 1 {
                i8::from_le_bytes([bytes[disp_off]]) as i64
            } else {
                i32::from_le_bytes(bytes[disp_off..disp_off + 4].try_into().unwrap()) as i64
            };
            let orig_next = orig_insn_addr as i64 + insn.len as i64;
            let abs_target = orig_next
                .checked_add(old_disp)
                .ok_or_else(|| "branch target overflow".to_string())?;
            if abs_target >= target_addr as i64 && abs_target < t_end as i64 {
                return Err("relative branch into stolen prologue is unsupported".to_string());
            }
            let new_next = new_insn_addr as i64 + insn.len as i64;
            let new_disp = abs_target - new_next;
            if size == 1 {
                let v = i8::try_from(new_disp)
                    .map_err(|_| "relocated rel8 branch out of range".to_string())?;
                bytes[disp_off] = v as u8;
            } else {
                let v = i32::try_from(new_disp)
                    .map_err(|_| "relocated rel32 branch out of range".to_string())?;
                bytes[disp_off..disp_off + 4].copy_from_slice(&v.to_le_bytes());
            }
        }

        out.extend_from_slice(&bytes);
    }

    // Absolute indirect jump back: FF 25 00 00 00 00 <target+stolen_len u64>
    out.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&(t_end as u64).to_le_bytes());
    Ok((out, stolen_len))
}

/// Builds the 14-byte absolute indirect jump patch plus NOP padding to `patch_len`.
pub fn build_abs_jump_patch(destination: usize, patch_len: usize) -> Result<Vec<u8>, String> {
    if patch_len < 14 {
        return Err("patch_len must be >= 14".to_string());
    }
    let mut patch = Vec::with_capacity(patch_len);
    patch.extend_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
    patch.extend_from_slice(&(destination as u64).to_le_bytes());
    patch.resize(patch_len, 0x90);
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_common_prologue_instructions() {
        let cases: &[(&[u8], usize)] = &[
            (&[0x48, 0x89, 0x5C, 0x24, 0x08], 5), // mov [rsp+8], rbx
            (&[0x48, 0x83, 0xEC, 0x28], 4),       // sub rsp, 0x28
            (&[0x4C, 0x8B, 0xDC], 3),             // mov r11, rsp
            (&[0x40, 0x53], 2),                   // push rbx (with REX)
            (&[0x55], 1),                         // push rbp
            (&[0x48, 0x8B, 0xC4], 3),             // mov rax, rsp
            (&[0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00], 7), // sub rsp, 0x100
            (&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8], 10), // mov rax, imm64
            (&[0xF3, 0x0F, 0x1E, 0xFA], 4),       // endbr64
            (&[0xC3], 1),                         // ret
            (&[0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00], 7), // lea rax, [rip+0x10]
            (&[0xFF, 0x25, 0x12, 0x34, 0x56, 0x78], 6), // jmp [rip+disp32]
            (&[0xE8, 0x01, 0x02, 0x03, 0x04], 5), // call rel32
            (&[0x0F, 0x84, 0x10, 0x00, 0x00, 0x00], 6), // je rel32
            (&[0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00], 7), // mov rax,[rip+0x10]
        ];
        for (bytes, expected_len) in cases {
            let d = decode_insn(bytes).unwrap_or_else(|| panic!("failed to decode {bytes:02X?}"));
            assert_eq!(d.len, *expected_len, "bytes={bytes:02X?}");
        }
        assert!(decode_insn(&[0xC5, 0xF8, 0x77]).is_none()); // VEX unsupported
        assert!(decode_insn(&[0xC4, 0xE2, 0x7D, 0x18]).is_none());
    }

    #[test]
    fn trampoline_relocates_rip_relative_and_appends_jump_back() {
        // mov rax, [rip+0x10] (7 bytes) + sub rsp, 0x28 (4) + mov [rsp+8], rbx (5) = 16 >= 14
        let code = [
            0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x5C,
            0x24, 0x08, 0xC3,
        ];
        let target = 0x1_0000usize;
        let tramp = 0x2_0000usize;
        let (bytes, stolen) = build_trampoline(target, tramp, &code, 14).unwrap();
        assert_eq!(stolen, 16);
        // Old next = 0x10007, new next = 0x20007, delta = -0x10000; new disp = 0x10 - 0x10000.
        let new_disp = i32::from_le_bytes(bytes[3..7].try_into().unwrap());
        assert_eq!(new_disp, 0x10 - 0x1_0000);
        assert_eq!(&bytes[7..11], &[0x48, 0x83, 0xEC, 0x28]);
        assert_eq!(&bytes[11..16], &[0x48, 0x89, 0x5C, 0x24, 0x08]);
        assert_eq!(&bytes[16..22], &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        let back = u64::from_le_bytes(bytes[22..30].try_into().unwrap());
        assert_eq!(back, (target + stolen) as u64);
    }

    #[test]
    fn trampoline_relocates_rel32_branch() {
        // call target+0x100 (rel32), then nops to reach >=14 bytes
        let code = [
            0xE8, 0xFB, 0x00, 0x00, 0x00, // call +0x100 from 0x1000 -> target 0x1100
            0x48, 0x83, 0xEC, 0x28, // 4
            0x48, 0x89, 0x5C, 0x24, 0x08, // 5
            0xC3,
        ];
        let target = 0x1000usize;
        let tramp = 0x2000usize;
        let (bytes, stolen) = build_trampoline(target, tramp, &code, 14).unwrap();
        assert_eq!(stolen, 14);
        let new_rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap());
        let new_next = tramp as i64 + 5;
        assert_eq!(new_next + new_rel as i64, 0x1100);
    }

    #[test]
    fn trampoline_rejects_unsupported_or_short_prologue() {
        // VEX at start
        let bad = [
            0xC5, 0xF8, 0x77, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ];
        assert!(build_trampoline(0x1000, 0x2000, &bad, 14).is_err());
        let short = [0x90, 0x90];
        assert!(build_trampoline(0x1000, 0x2000, &short, 14).is_err());
    }

    #[test]
    fn abs_jump_patch_layout() {
        let p = build_abs_jump_patch(0x1122_3344_5566_7788, 16).unwrap();
        assert_eq!(p.len(), 16);
        assert_eq!(&p[..6], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes(p[6..14].try_into().unwrap()),
            0x1122_3344_5566_7788
        );
        assert_eq!(&p[14..], &[0x90, 0x90]);
        assert!(build_abs_jump_patch(0, 13).is_err());
    }
}
