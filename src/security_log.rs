use crate::serial;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;

/// Fixed capacity of the audit ring buffer (zero heap allocation inside IRQ/panic paths).
pub const LOG_CAPACITY: usize = 64;

/// Atomic drop counter incremented when `AUDIT_LOG.try_lock()` contends.
static CONTENTION_DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub enum Severity {
    Info = 1,
    Warning = 2,
    Critical = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub enum EventKind {
    Boot = 1,
    MemoryProtection = 2,
    Interrupt = 3,
    Syscall = 4,
    ProcessEvent = 5,
    SecurityViolation = 6,
    Panic = 7,
}

pub type Sha256Digest = [u8; 32];

#[derive(Debug, Clone, Copy)]
pub struct AuditEntry {
    pub seq: u64,
    pub tick: u64,
    pub severity: Severity,
    pub kind: EventKind,
    pub code: u64,
    pub message: &'static str,
    pub prev_hash: Sha256Digest,
    pub entry_hash: Sha256Digest,
}

/// Pure `no_std` FIPS 180-4 SHA-256 hasher.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut offset = 0usize;
        while offset < data.len() {
            let take = (64 - self.buf_len).min(data.len() - offset);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[offset..offset + take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> Sha256Digest {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256(data: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Verifies the SHA-256 implementation against the official NIST test vector for `"abc"`.
pub fn sha256_self_test() -> bool {
    const EXPECTED: Sha256Digest = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    sha256(b"abc") == EXPECTED
}

/// Pure `no_std` RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Sha256Digest {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Verifies HMAC-SHA256 against RFC 4231 Test Case 2 (`"Jefe"` / `"what do ya want for nothing?"`).
pub fn hmac_self_test() -> bool {
    const EXPECTED: Sha256Digest = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
    ];
    hmac_sha256(b"Jefe", b"what do ya want for nothing?") == EXPECTED
}

fn compute_entry_hash(
    hmac_key: &Sha256Digest,
    prev_hash: &Sha256Digest,
    seq: u64,
    tick: u64,
    severity: Severity,
    kind: EventKind,
    code: u64,
    message: &str,
) -> Sha256Digest {
    let mut k_block = [0u8; 64];
    k_block[..32].copy_from_slice(hmac_key);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(prev_hash);
    inner.update(&seq.to_le_bytes());
    inner.update(&tick.to_le_bytes());
    inner.update(&[severity as u8, kind as u8]);
    inner.update(&code.to_le_bytes());
    inner.update(&(message.len() as u32).to_le_bytes());
    inner.update(message.as_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

pub struct AuditLog {
    entries: [Option<AuditEntry>; LOG_CAPACITY],
    write_idx: usize,
    count: usize,
    next_seq: u64,
    current_tick: u64,
    overwritten_count: u64,
    /// Per-boot HMAC-SHA256 secret key initialized from RDRAND/RDTSC entropy.
    hmac_key: Sha256Digest,
    /// Anchor hash of the last evicted entry (or zeros before wrap), keeping chain integrity intact.
    anchor_hash: Sha256Digest,
    last_hash: Sha256Digest,
}

impl AuditLog {
    pub const fn new() -> Self {
        Self {
            entries: [None; LOG_CAPACITY],
            write_idx: 0,
            count: 0,
            next_seq: 1,
            current_tick: 0,
            overwritten_count: 0,
            hmac_key: [0; 32],
            anchor_hash: [0; 32],
            last_hash: [0; 32],
        }
    }

    /// Installs a per-boot secret HMAC key (must be called before recording entries,
    /// or re-chains existing stored entries under the new key).
    pub fn set_hmac_key(&mut self, key: Sha256Digest) {
        self.hmac_key = key;
        if self.count == 0 {
            return;
        }
        let start = if self.count < LOG_CAPACITY {
            0
        } else {
            self.write_idx
        };
        let mut prev = self.anchor_hash;
        for i in 0..self.count {
            let idx = (start + i) % LOG_CAPACITY;
            if let Some(entry) = self.entries[idx].as_mut() {
                entry.prev_hash = prev;
                entry.entry_hash = compute_entry_hash(
                    &self.hmac_key,
                    &prev,
                    entry.seq,
                    entry.tick,
                    entry.severity,
                    entry.kind,
                    entry.code,
                    entry.message,
                );
                prev = entry.entry_hash;
            }
        }
        self.last_hash = prev;
    }

    pub fn record(
        &mut self,
        severity: Severity,
        kind: EventKind,
        code: u64,
        message: &'static str,
    ) {
        let seq = self.next_seq;
        let tick = self.current_tick;
        let prev_hash = self.last_hash;
        let entry_hash = compute_entry_hash(
            &self.hmac_key,
            &prev_hash,
            seq,
            tick,
            severity,
            kind,
            code,
            message,
        );

        let entry = AuditEntry {
            seq,
            tick,
            severity,
            kind,
            code,
            message,
            prev_hash,
            entry_hash,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.last_hash = entry_hash;

        if self.count == LOG_CAPACITY {
            if let Some(evicted) = self.entries[self.write_idx] {
                self.anchor_hash = evicted.entry_hash;
            }
            self.overwritten_count = self.overwritten_count.saturating_add(1);
        } else {
            self.count += 1;
        }

        self.entries[self.write_idx] = Some(entry);
        self.write_idx = (self.write_idx + 1) % LOG_CAPACITY;
    }

    pub fn on_tick(&mut self) {
        self.current_tick = self.current_tick.saturating_add(1);
    }

    /// Verifies the full HMAC-SHA256 chain starting from `anchor_hash` through `last_hash`.
    pub fn verify_integrity(&self) -> bool {
        if self.count == 0 {
            return self.last_hash == self.anchor_hash;
        }
        let start = if self.count < LOG_CAPACITY {
            0
        } else {
            self.write_idx
        };

        let mut expected_prev = self.anchor_hash;
        for i in 0..self.count {
            let idx = (start + i) % LOG_CAPACITY;
            let Some(entry) = self.entries[idx] else {
                return false;
            };
            if entry.prev_hash != expected_prev {
                return false;
            }
            let recomputed = compute_entry_hash(
                &self.hmac_key,
                &entry.prev_hash,
                entry.seq,
                entry.tick,
                entry.severity,
                entry.kind,
                entry.code,
                entry.message,
            );
            if recomputed != entry.entry_hash {
                return false;
            }
            expected_prev = entry.entry_hash;
        }
        expected_prev == self.last_hash
    }

    /// Returns `(stored, total, overwritten, contention_dropped)`.
    pub fn stats(&self) -> (usize, u64, u64, u64) {
        (
            self.count,
            self.next_seq.saturating_sub(1),
            self.overwritten_count,
            CONTENTION_DROPPED.load(Ordering::Relaxed),
        )
    }

    pub fn anchor_prefix(&self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p.copy_from_slice(&self.anchor_hash[..8]);
        p
    }

    pub fn dump_to_serial_safe(&self) {
        let start = if self.count < LOG_CAPACITY {
            0
        } else {
            self.write_idx
        };

        serial::_print_panic(format_args!(
            "--- [RustOS HMAC-SHA256 Security Audit Log (anchor={:02x}{:02x}{:02x}{:02x}..)] ---\n",
            self.anchor_hash[0], self.anchor_hash[1], self.anchor_hash[2], self.anchor_hash[3]
        ));
        for i in 0..self.count {
            let idx = (start + i) % LOG_CAPACITY;
            if let Some(entry) = self.entries[idx] {
                serial::_print_panic(format_args!(
                    "  #{} [t={} {:?} {:?}] code=0x{:x} hmac={:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.. | {}\n",
                    entry.seq,
                    entry.tick,
                    entry.severity,
                    entry.kind,
                    entry.code,
                    entry.entry_hash[0],
                    entry.entry_hash[1],
                    entry.entry_hash[2],
                    entry.entry_hash[3],
                    entry.entry_hash[4],
                    entry.entry_hash[5],
                    entry.message
                ));
            }
        }
        let contention = CONTENTION_DROPPED.load(Ordering::Relaxed);
        serial::_print_panic(format_args!(
            "--- [End Audit Log: stored={}, total={}, overwritten={}, contention_dropped={}] ---\n",
            self.count,
            self.next_seq.saturating_sub(1),
            self.overwritten_count,
            contention
        ));
    }
}

pub static AUDIT_LOG: Mutex<AuditLog> = Mutex::new(AuditLog::new());

/// Keys the audit log with 256 bits from the kernel ChaCha20 DRBG (RDRAND + RDTSC seeded,
/// rekeyed after every request) instead of exposing raw RDTSC output.
pub fn init_hmac_key() {
    let mut key = [0u8; 32];
    crate::cpu_security::fill_random(&mut key);
    interrupts::without_interrupts(|| {
        AUDIT_LOG.lock().set_hmac_key(key);
    });
}

pub fn record(severity: Severity, kind: EventKind, code: u64, message: &'static str) {
    interrupts::without_interrupts(|| {
        if let Some(mut log) = AUDIT_LOG.try_lock() {
            log.record(severity, kind, code, message);
        } else {
            CONTENTION_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    });
}

pub fn on_tick() {
    if let Some(mut log) = AUDIT_LOG.try_lock() {
        log.on_tick();
    }
}

pub fn verify_integrity() -> bool {
    interrupts::without_interrupts(|| {
        AUDIT_LOG
            .try_lock()
            .map(|l| l.verify_integrity())
            .unwrap_or(false)
    })
}

pub fn stats() -> (usize, u64, u64, u64) {
    interrupts::without_interrupts(|| {
        AUDIT_LOG
            .try_lock()
            .map(|l| l.stats())
            .unwrap_or((0, 0, 0, CONTENTION_DROPPED.load(Ordering::Relaxed)))
    })
}

pub fn anchor_prefix() -> [u8; 8] {
    interrupts::without_interrupts(|| {
        AUDIT_LOG
            .try_lock()
            .map(|l| l.anchor_prefix())
            .unwrap_or([0; 8])
    })
}

pub fn dump_to_serial_safe() {
    interrupts::without_interrupts(|| {
        if let Some(log) = AUDIT_LOG.try_lock() {
            log.dump_to_serial_safe();
        }
    });
}

/// Snapshot of the most recent CPU exception or kernel panic, kept for post-mortem
/// inspection (`crash` shell command, audit log, crash-dump tooling).
#[derive(Clone, Copy)]
pub struct CrashInfo {
    pub kind: &'static str,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub pid: u32,
}

static LAST_CRASH: Mutex<Option<CrashInfo>> = Mutex::new(None);

/// Records crash metadata (lock-free fallback if the slot is busy during a fault).
pub fn record_crash(info: CrashInfo) {
    interrupts::without_interrupts(|| {
        if let Some(mut slot) = LAST_CRASH.try_lock() {
            *slot = Some(info);
        }
    });
}

/// Returns the most recent crash record, if any.
pub fn crash_info() -> Option<CrashInfo> {
    interrupts::without_interrupts(|| LAST_CRASH.try_lock().and_then(|slot| *slot))
}

/// Self-test for the crash-record slot: records a synthetic entry, reads it back, and
/// restores the previous value.
pub fn self_test_crash_record() -> bool {
    let previous = crash_info();
    let probe = CrashInfo {
        kind: "self_test",
        vector: 0xDE,
        error_code: 0xAD,
        rip: 0x4000_0042,
        cr2: 0x1234_5678,
        cr3: 0x9999_0000,
        pid: 7,
    };
    record_crash(probe);
    let ok = match crash_info() {
        Some(c) => {
            c.vector == 0xDE
                && c.error_code == 0xAD
                && c.rip == 0x4000_0042
                && c.cr2 == 0x1234_5678
                && c.cr3 == 0x9999_0000
                && c.pid == 7
                && c.kind == "self_test"
        }
        None => false,
    };
    interrupts::without_interrupts(|| {
        if let Some(mut slot) = LAST_CRASH.try_lock() {
            *slot = previous;
        }
    });
    ok
}
