//! User accounts and password authentication (v2.36.0).
//!
//! Accounts are static; passwords are stored only as salted SHA-256 digests
//! (`SHA-256("rustos-v1:<name>" || password)`), verified in constant time.

use crate::security_log::sha256;

pub struct UserAccount {
    pub uid: u32,
    pub gid: u32,
    pub name: &'static str,
    /// SHA-256 of `"rustos-v1:" || name || password`.
    pub password_hash: [u8; 32],
}

pub static USERS: [UserAccount; 3] = [
    UserAccount {
        uid: 0,
        gid: 0,
        name: "root",
        password_hash: [
            0xb4, 0x45, 0xeb, 0xe4, 0xae, 0x79, 0x32, 0x6b, 0x15, 0x2f, 0xc5, 0x93, 0x25, 0x08,
            0xa8, 0xb1, 0xbb, 0x22, 0xb5, 0x2f, 0x35, 0xd3, 0x3a, 0x66, 0x4e, 0x93, 0x3b, 0x84,
            0x54, 0xf9, 0x79, 0x66,
        ],
    },
    UserAccount {
        uid: 1000,
        gid: 1000,
        name: "user",
        password_hash: [
            0x16, 0x15, 0x07, 0x93, 0x2c, 0xc5, 0x3d, 0x5b, 0x37, 0xc8, 0xf1, 0xa0, 0x48, 0x9f,
            0x1a, 0x5f, 0xfc, 0xf9, 0x01, 0x82, 0x2c, 0x1d, 0x38, 0x8c, 0xa9, 0x6d, 0xde, 0x7a,
            0xf5, 0xee, 0xea, 0x1e,
        ],
    },
    UserAccount {
        uid: 1001,
        gid: 1001,
        name: "guest",
        password_hash: [
            0x75, 0x47, 0x03, 0xc8, 0xd0, 0xcc, 0xd0, 0xf5, 0x99, 0x2c, 0xea, 0x94, 0xc4, 0xf4,
            0xdc, 0x7c, 0x42, 0xce, 0x24, 0xf3, 0x2f, 0x40, 0xda, 0x50, 0x32, 0x71, 0xac, 0x66,
            0xbf, 0x38, 0x70, 0x9b,
        ],
    },
];

pub fn lookup_name(name: &str) -> Option<&'static UserAccount> {
    USERS.iter().find(|u| u.name == name)
}

pub fn name_of(uid: u32) -> &'static str {
    USERS
        .iter()
        .find(|u| u.uid == uid)
        .map(|u| u.name)
        .unwrap_or("unknown")
}

/// Verifies `name`/`password`; returns `(uid, gid)` on success.
pub fn authenticate(name: &str, password: &str) -> Option<(u32, u32)> {
    let user = lookup_name(name)?;
    let mut buf = [0u8; 128];
    let mut len = 0usize;
    for part in [&b"rustos-v1:"[..], name.as_bytes(), password.as_bytes()] {
        if len + part.len() > buf.len() {
            return None;
        }
        buf[len..len + part.len()].copy_from_slice(part);
        len += part.len();
    }
    let digest = sha256(&buf[..len]);
    // Constant-time comparison of the 32-byte digest.
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= digest[i] ^ user.password_hash[i];
    }
    if diff == 0 {
        Some((user.uid, user.gid))
    } else {
        None
    }
}

/// Self-test: valid credentials authenticate to the right UID/GID, invalid ones fail.
pub fn self_test() -> bool {
    authenticate("root", "root") == Some((0, 0))
        && authenticate("user", "user") == Some((1000, 1000))
        && authenticate("guest", "guest") == Some((1001, 1001))
        && authenticate("user", "wrong").is_none()
        && authenticate("root", "user").is_none()
        && authenticate("nobody", "x").is_none()
        && authenticate("", "").is_none()
        && name_of(0) == "root"
        && name_of(1000) == "user"
        && name_of(1001) == "guest"
        && name_of(42) == "unknown"
}
