use x86_64::instructions::segmentation::{Segment, CS};
use x86_64::PrivilegeLevel;

/// Interrupt vector reserved for legacy `int 0x80` Ring 3 syscall gate.
pub const SYSCALL_INT_VECTOR: u8 = 0x80;

/// Returns the current CPU privilege level (`Ring0` or `Ring3`).
pub fn current_privilege_level() -> PrivilegeLevel {
    CS::get_reg().rpl()
}
