use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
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

    // Seed the ChaCha20 DRBG as early as possible (after RDRAND availability is known)
    // so the audit-log HMAC key and ASLR never rely on raw RDTSC output.
    interrupts::without_interrupts(|| {
        DRBG.lock().seed();
    });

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

/// Number of retries for `RDRAND` before giving up on a hardware random word.
const RDRAND_RETRIES: usize = 16;

/// Attempts hardware randomness via `RDRAND` if supported by CPUID, retrying while the
/// carry flag reports failure (up to `RDRAND_RETRIES` attempts).
#[inline]
fn rdrand_u64() -> Option<u64> {
    if !RDRAND_AVAILABLE.load(Ordering::Acquire) {
        return None;
    }
    for _ in 0..RDRAND_RETRIES {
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
            return Some(val);
        }
    }
    None
}

/// Mixes entropy using SplitMix64 finalizer (non-zero seed guaranteed).
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Full 20-round ChaCha20 block function (RFC 8439) over a 256-bit key, 64-bit counter,
/// and 64-bit nonce.
fn chacha20_block(key: &[u32; 8], counter: u64, nonce: u64, out: &mut [u8; 64]) {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646E;
    initial[2] = 0x7962_2D32;
    initial[3] = 0x6B20_6574;
    initial[4..12].copy_from_slice(key);
    initial[12] = counter as u32;
    initial[13] = (counter >> 32) as u32;
    initial[14] = nonce as u32;
    initial[15] = (nonce >> 32) as u32;

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

/// ChaCha20-based CSPRNG (DRBG) with automatic rekeying after every request.
///
/// Seeded from `RDRAND` (retried) mixed with `RDTSC` through SplitMix64. If the CPU lacks
/// `RDRAND`, the seed still passes through ChaCha20, but the caller should treat entropy
/// as best-effort (reported via `features().rdrand`).
struct ChaChaDrbg {
    key: [u32; 8],
    nonce: u64,
    counter: u64,
    seeded: bool,
}

impl ChaChaDrbg {
    const fn new() -> Self {
        Self {
            key: [0; 8],
            nonce: 0,
            counter: 0,
            seeded: false,
        }
    }

    fn seed(&mut self) {
        let mut seed_words = [0u32; 8];
        let mut tsc = read_tsc();
        for (i, slot) in seed_words.iter_mut().enumerate() {
            let hw = rdrand_u64().unwrap_or(0);
            tsc = tsc.wrapping_add(read_tsc().rotate_left(((i as u32 * 7 + 3) % 63) as u32));
            let mixed = splitmix64(
                hw ^ tsc ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            );
            *slot = (mixed >> 32) as u32 ^ mixed as u32;
        }
        self.key = seed_words;
        self.nonce = read_tsc().rotate_left(19) ^ 0xD1B5_4A32_D192_ED03;
        self.counter = 0;
        self.seeded = true;

        // Warm-up block, then rekey from the generator output so the raw seed is not
        // the key used for the first exposed output.
        let warm = self.next_block();
        self.absorb_rekey_block(&warm);
    }

    fn absorb_rekey_block(&mut self, block: &[u8; 64]) {
        for (i, word) in self.key.iter_mut().enumerate() {
            let b = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            *word ^= b;
        }
        self.counter = 0;
    }

    fn next_block(&mut self) -> [u8; 64] {
        let mut block = [0u8; 64];
        chacha20_block(&self.key, self.counter, self.nonce, &mut block);
        self.counter = self.counter.wrapping_add(1);
        block
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut offset = 0usize;
        while offset < out.len() {
            let block = self.next_block();
            let take = (out.len() - offset).min(block.len());
            out[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
        // Forward secrecy: rekey from a fresh block after every request.
        let rekey = self.next_block();
        self.absorb_rekey_block(&rekey);
    }
}

static DRBG: Mutex<ChaChaDrbg> = Mutex::new(ChaChaDrbg::new());

/// Fills `out` with cryptographically strong random bytes from the kernel ChaCha20 DRBG.
pub fn fill_random(out: &mut [u8]) {
    interrupts::without_interrupts(|| {
        let mut drbg = DRBG.lock();
        if !drbg.seeded {
            drbg.seed();
        }
        drbg.fill_bytes(out);
    });
}

/// Returns a cryptographically strong random 64-bit value from the kernel ChaCha20 DRBG.
pub fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill_random(&mut bytes);
    u64::from_le_bytes(bytes)
}

/// Generates a pseudo-random 64-bit value for ASLR from the kernel CSPRNG.
pub fn aslr_random_u64() -> u64 {
    random_u64()
}

/// Returns a page-aligned ASLR slide in `[0, max_pages) * 4096`.
pub fn aslr_page_slide(max_pages: u64) -> u64 {
    if max_pages == 0 {
        return 0;
    }
    (aslr_random_u64() % max_pages) * 4096
}
