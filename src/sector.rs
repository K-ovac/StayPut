//! Engine 32m sector-packed world position format and engine ABI structs.

pub const SECTOR_SIZE: f32 = 32.0;
pub const SECTOR_CLAMP: f32 = 32000.0;

/// Unpacks the engine 16-byte sector-packed position (`entity + 0x70`):
/// `[f32 local_x, f32 local_y, f32 world_z, i16 sector_x | i16 sector_y << 16]` ->
/// `[local_x + sector_x * 32.0, local_y + sector_y * 32.0, world_z]`.
pub fn unpack_sector_pos(raw: [u32; 4]) -> [f32; 3] {
    let lx = f32::from_bits(raw[0]);
    let ly = f32::from_bits(raw[1]);
    let z = f32::from_bits(raw[2]);
    let sec_x = (raw[3] & 0xFFFF) as u16 as i16;
    let sec_y = ((raw[3] >> 16) & 0xFFFF) as u16 as i16;
    [
        lx + f32::from(sec_x) * SECTOR_SIZE,
        ly + f32::from(sec_y) * SECTOR_SIZE,
        z,
    ]
}

/// Packs `[world_x, world_y, world_z]` into the exact 16-byte 32m sector format,
/// clamping sector indices to ±32000.
pub fn pack_sector_pos(world: [f32; 3]) -> [u32; 4] {
    let sec_x = (world[0] / SECTOR_SIZE)
        .floor()
        .clamp(-SECTOR_CLAMP, SECTOR_CLAMP) as i32;
    let sec_y = (world[1] / SECTOR_SIZE)
        .floor()
        .clamp(-SECTOR_CLAMP, SECTOR_CLAMP) as i32;
    let sec_x = sec_x as i16;
    let sec_y = sec_y as i16;
    let lx = world[0] - f32::from(sec_x) * SECTOR_SIZE;
    let ly = world[1] - f32::from(sec_y) * SECTOR_SIZE;
    let packed_sec = u32::from(sec_x as u16) | (u32::from(sec_y as u16) << 16);
    [lx.to_bits(), ly.to_bits(), world[2].to_bits(), packed_sec]
}

/// 16-byte-aligned 64-byte `Mat34V` (`[right, forward, up, sector_packed_pos]`) for
/// `CEntity::SetMatrix`.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Mat34V {
    pub right: [f32; 4],
    pub forward: [f32; 4],
    pub up: [f32; 4],
    pub pos_packed: [u32; 4],
}

impl Mat34V {
    pub fn from_basis(
        right: [f32; 4],
        forward: [f32; 4],
        up: [f32; 4],
        world_pos: [f32; 3],
    ) -> Self {
        Self {
            right,
            forward,
            up,
            pos_packed: pack_sector_pos(world_pos),
        }
    }
}

/// 16-byte-aligned 4-float vector required by SSE/AVX engine entrypoints.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct Vec4A(pub [f32; 4]);

/// 16-byte-aligned entity script handle (`[u64; 2]`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScriptHandle(pub [u64; 2]);

impl ScriptHandle {
    pub fn is_valid(self) -> bool {
        if self.0[0] == 0 && self.0[1] == 0 {
            return false;
        }
        let lanes = [
            self.0[0] as u32,
            (self.0[0] >> 32) as u32,
            self.0[1] as u32,
            (self.0[1] >> 32) as u32,
        ];
        !lanes.contains(&u32::MAX)
    }
}

const _: () = assert!(std::mem::size_of::<Mat34V>() == 64);
const _: () = assert!(std::mem::align_of::<Mat34V>() == 16);
const _: () = assert!(std::mem::size_of::<Vec4A>() == 16);
const _: () = assert!(std::mem::align_of::<Vec4A>() == 16);
const _: () = assert!(std::mem::size_of::<ScriptHandle>() == 16);
const _: () = assert!(std::mem::align_of::<ScriptHandle>() == 16);

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f32, b: f32, eps: f32) -> bool {
        (a - b).abs() <= eps
    }

    #[test]
    fn pack_unpack_round_trip_typical_points() {
        let points = [
            [0.0_f32, 0.0, 0.0],
            [123.456, -789.125, 42.5],
            [-1.5, 31.75, -100.0],
            [-32000.0, 32000.0, 15.0],
            [-54321.75, 98765.5, 1234.25],
            [1.0e6, -2.0e6, 500.0],
        ];
        for p in points {
            let packed = pack_sector_pos(p);
            let out = unpack_sector_pos(packed);
            assert!(close(out[0], p[0], 0.01), "{p:?} -> {out:?}");
            assert!(close(out[1], p[1], 0.01), "{p:?} -> {out:?}");
            assert_eq!(out[2].to_bits(), p[2].to_bits());
        }
    }

    #[test]
    fn pack_unpack_round_trip_many_fractional_points() {
        let mut seed: u32 = 0x1234_5678;
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed as f32 / u32::MAX as f32) * 4000.0 - 2000.0
        };
        for _ in 0..2000 {
            let p = [next(), next(), next()];
            let out = unpack_sector_pos(pack_sector_pos(p));
            assert!(close(out[0], p[0], 0.005), "{p:?} -> {out:?}");
            assert!(close(out[1], p[1], 0.005), "{p:?} -> {out:?}");
            assert_eq!(out[2].to_bits(), p[2].to_bits());
        }
    }

    #[test]
    fn sector_fields_are_signed_i16_and_clamped() {
        let packed = pack_sector_pos([-33.0, 65.0, 1.0]);
        let sec_x = (packed[3] & 0xFFFF) as u16 as i16;
        let sec_y = ((packed[3] >> 16) & 0xFFFF) as u16 as i16;
        assert_eq!(sec_x, -2);
        assert_eq!(sec_y, 2);
        assert_eq!(unpack_sector_pos(packed)[0], -33.0);
        assert_eq!(unpack_sector_pos(packed)[1], 65.0);

        // Huge coordinates clamp sector indices to ±32000 while preserving local offset.
        let huge = [1.0e9_f32, -1.0e9, 0.0];
        let p = pack_sector_pos(huge);
        let sx = (p[3] & 0xFFFF) as u16 as i16;
        let sy = ((p[3] >> 16) & 0xFFFF) as u16 as i16;
        assert_eq!(sx, 32000);
        assert_eq!(sy, -32000);
        let out = unpack_sector_pos(p);
        assert!(close(out[0], huge[0], 64.0));
        assert!(close(out[1], huge[1], 64.0));
    }

    #[test]
    fn mat34v_layout_and_packing() {
        let m = Mat34V::from_basis(
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [10.0, 20.0, 30.0],
        );
        assert_eq!(m.right, [1.0, 0.0, 0.0, 0.0]);
        assert_eq!(m.pos_packed, pack_sector_pos([10.0, 20.0, 30.0]));
        assert_eq!((&m as *const Mat34V as usize) % 16, 0);
    }

    #[test]
    fn script_handle_validity() {
        assert!(!ScriptHandle([0, 0]).is_valid());
        assert!(ScriptHandle([1, 2]).is_valid());
        assert!(!ScriptHandle([u64::MAX, 1]).is_valid());
    }
}
