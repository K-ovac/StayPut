//! Verified game offsets and RVAs (relative to the runtime game image base).

// --- Globals ---
pub const RVA_LOCAL_PLAYER_PED: u64 = 0x0AB5_6E38;
pub const RVA_CURRENT_VEHICLE: u64 = 0x0AB7_60C8;
pub const RVA_G_IS_GAME_PAUSED: u64 = 0x0744_6278;

// --- Entity field offsets ---
pub const OFF_ENTITY_TYPE: u64 = 0x30;
pub const OFF_ENTITY_PH_INST: u64 = 0x38;
pub const OFF_RIGHT_VEC: u64 = 0x40;
pub const OFF_FORWARD_VEC: u64 = 0x50;
pub const OFF_UP_VEC: u64 = 0x60;
pub const OFF_POS_PACKED: u64 = 0x70;
pub const OFF_ENTITY_ID: u64 = 0x9C;

pub const ENTITY_TYPE_PED: u8 = 3;
pub const ENTITY_TYPE_VEHICLE: u8 = 2;

// --- Entity vtable offsets ---
pub const VTBL_SET_MATRIX: u64 = 0x170;
pub const VTBL_SET_POSITION: u64 = 0x178;

// --- Main tick hook ---
pub const RVA_MAIN_TICK_CALLSITE: u64 = 0x0B0C_9BD;
pub const RVA_MAIN_TICK_ORIG_TARGET: u64 = 0x2370_F50;

// --- Save/load file stack markers ---
// Observed in the game build whose main tick callsite is +0x0B0C9BD
// (game_scarlett_master.exe 1.0.2.1 / larp): SARC save files opened by the
// load path contain this return address in their CreateFileW stack.
pub const RVA_LOAD_FILE_STACK_MARKER: u64 = 0x0289_DD17;

// --- Functions ---
pub const RVA_FN_PED_TELEPORT: u64 = 0x1CAA_D90;
pub const RVA_FN_SET_ENTITY_VELOCITY_H: u64 = 0x5DAA_7E0;
pub const RVA_FN_SET_ENTITY_VELOCITY_FALLBACK: u64 = 0x028B_690;
pub const RVA_FN_GET_SCRIPT_HANDLE_FOR_ENTITY: u64 = 0x02A6_520;
pub const RVA_FN_PHYS_FREEZE: u64 = 0x2FF_4790;
pub const RVA_FN_PHYS_UNFREEZE: u64 = 0x2FF_4850;
pub const RVA_FN_GET_PHYS_SYNC_COMP: u64 = 0x50BB_780;
pub const RVA_FN_COMMIT_PHYS_SYNC: u64 = 0x208_0950;
pub const RVA_FN_SET_ENTITY_HEADING_H: u64 = 0x03C2_7550;
pub const RVA_FN_IS_GAME_PAUSED: u64 = 0x04F7_B6A0;
