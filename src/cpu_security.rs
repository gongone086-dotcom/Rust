use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::registers::control::{Cr4, Cr4Flags};

/// CPUID-detected hardware security feature status.
#[derive(Debug, Clone, Copy)]
pub struct SecurityFeatures {
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
    pub rdrand: bool,
    pub syscall_ext: bool,
}

static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);
static SMEP_ENABLED: AtomicBool = AtomicBool::new(false);
static UMIP_ENABLED: AtomicBool = AtomicBool::new(false);
static RDRAND_AVAILABLE: AtomicBool = AtomicBool::new(false);
static SYSCALL_EXT_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Probes CPUID and enables supported CR4 security mitigations (`SMEP`, `SMAP`, `UMIP`).
/// Checking CPUID first guarantees safe boot on any x86_64 CPU model.
pub fn init() -> SecurityFeatures {
    let max_leaf = __cpuid(0).eax;
    let max_ext_leaf = __cpuid(0x8000_0000).eax;

    let leaf1_ecx = if max_leaf >= 1 {
        __cpuid(1).ecx
    } else {
        0
    };
    let rdrand = (leaf1_ecx & (1 << 30)) != 0;

    let (leaf7_ebx, leaf7_ecx) = if max_leaf >= 7 {
        let res = __cpuid_count(7, 0);
        (res.ebx, res.ecx)
    } else {
        (0, 0)
    };

    let has_smep = (leaf7_ebx & (1 << 7)) != 0;
    let has_smap = (leaf7_ebx & (1 << 20)) != 0;
    let has_umip = (leaf7_ecx & (1 << 2)) != 0;

    let syscall_ext = if max_ext_leaf >= 0x8000_0001 {
        (__cpuid(0x8000_0001).edx & (1 << 11)) != 0
    } else {
        false
    };

    let mut cr4_add = Cr4Flags::empty();
    if has_smep {
        cr4_add |= Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION;
    }
    if has_smap {
        cr4_add |= Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION;
    }
    if has_umip {
        // CR4.UMIP is bit 11 (may not have a named constant in x86_64 0.14.2)
        cr4_add |= Cr4Flags::from_bits_truncate(1 << 11);
    }

    if !cr4_add.is_empty() {
        unsafe {
            Cr4::update(|flags| {
                flags.insert(cr4_add);
            });
        }
    }

    SMEP_ENABLED.store(has_smep, Ordering::Release);
    SMAP_ENABLED.store(has_smap, Ordering::Release);
    UMIP_ENABLED.store(has_umip, Ordering::Release);
    RDRAND_AVAILABLE.store(rdrand, Ordering::Release);
    SYSCALL_EXT_AVAILABLE.store(syscall_ext, Ordering::Release);

    SecurityFeatures {
        smep: has_smep,
        smap: has_smap,
        umip: has_umip,
        rdrand,
        syscall_ext,
    }
}

pub fn features() -> SecurityFeatures {
    SecurityFeatures {
        smep: SMEP_ENABLED.load(Ordering::Acquire),
        smap: SMAP_ENABLED.load(Ordering::Acquire),
        umip: UMIP_ENABLED.load(Ordering::Acquire),
        rdrand: RDRAND_AVAILABLE.load(Ordering::Acquire),
        syscall_ext: SYSCALL_EXT_AVAILABLE.load(Ordering::Acquire),
    }
}

pub fn syscall_ext_available() -> bool {
    SYSCALL_EXT_AVAILABLE.load(Ordering::Acquire)
}

/// Temporarily sets `RFLAGS.AC` so the kernel may access validated user pages under SMAP.
///
/// # Safety
/// Call only with interrupts disabled and immediately pair with `smap_end()`.
#[inline(always)]
pub unsafe fn smap_begin() {
    if SMAP_ENABLED.load(Ordering::Acquire) {
        unsafe {
            asm!("stac", options(nostack, nomem, preserves_flags));
        }
    }
}

/// Clears `RFLAGS.AC` to re-arm SMAP protection immediately after a user copy.
///
/// # Safety
/// Must pair with `smap_begin()`.
#[inline(always)]
pub unsafe fn smap_end() {
    if SMAP_ENABLED.load(Ordering::Acquire) {
        unsafe {
            asm!("clac", options(nostack, nomem, preserves_flags));
        }
    }
}

/// Reads the CPU timestamp counter (`RDTSC`).
#[inline]
pub fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack, nomem, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Attempts hardware randomness via `RDRAND` if supported by CPUID.
#[inline]
fn try_rdrand() -> Option<u64> {
    if !RDRAND_AVAILABLE.load(Ordering::Acquire) {
        return None;
    }
    let val: u64;
    let ok: u8;
    unsafe {
        asm!(
            "rdrand {val}",
            "setc {ok}",
            val = out(reg) val,
            ok = out(reg_byte) ok,
            options(nostack, nomem)
        );
    }
    if ok != 0 {
        Some(val)
    } else {
        None
    }
}

/// Mixes entropy using SplitMix64 finalizer (non-zero seed guaranteed).
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Generates a pseudo-random 64-bit value for simple ASLR using `RDRAND` mixed with `RDTSC`.
pub fn aslr_random_u64() -> u64 {
    let hw = try_rdrand().unwrap_or(0xA5A5_5A5A_C3C3_3C3C);
    let tsc = read_tsc();
    splitmix64(hw ^ tsc ^ tsc.rotate_left(17))
}

/// Returns a page-aligned ASLR slide in `[0, max_pages) * 4096`.
pub fn aslr_page_slide(max_pages: u64) -> u64 {
    if max_pages == 0 {
        return 0;
    }
    (aslr_random_u64() % max_pages) * 4096
}
