use spin::Mutex;
use x86_64::instructions::interrupts;

/// Maximum number of kernel IPC message channels.
pub const MAX_CHANNELS: usize = 8;
/// Maximum queued messages per channel.
pub const CHANNEL_QUEUE_LEN: usize = 8;
/// Maximum payload bytes per IPC message.
pub const MAX_MSG_SIZE: usize = 128;

/// Typed receive errors so the syscall layer can map them to precise error codes
/// while guaranteeing the queued message is never lost on failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    InvalidChannel,
    NotActive,
    PermissionDenied,
    /// Caller buffer is smaller than the queued message: nothing is copied or dequeued.
    BufferTooSmall,
    /// Copying to user memory failed: the message stays queued at the head.
    UserCopyFailed,
}

#[derive(Clone, Copy)]
struct IpcMessage {
    sender_pid: u32,
    len: usize,
    data: [u8; MAX_MSG_SIZE],
}

impl IpcMessage {
    const fn empty() -> Self {
        Self {
            sender_pid: 0,
            len: 0,
            data: [0; MAX_MSG_SIZE],
        }
    }
}

struct IpcChannel {
    active: bool,
    /// Owning PID; `0` marks a shared/system channel accessible from any process.
    owner_pid: u32,
    head: usize,
    tail: usize,
    count: usize,
    messages: [IpcMessage; CHANNEL_QUEUE_LEN],
}

impl IpcChannel {
    const fn empty() -> Self {
        Self {
            active: false,
            owner_pid: 0,
            head: 0,
            tail: 0,
            count: 0,
            messages: [IpcMessage::empty(); CHANNEL_QUEUE_LEN],
        }
    }

    fn can_access(&self, caller_pid: u32) -> bool {
        // PID 0 is the kernel shell and may inspect every channel.
        caller_pid == 0 || self.owner_pid == 0 || self.owner_pid == caller_pid
    }

    fn reset(&mut self, owner_pid: u32) {
        self.active = true;
        self.owner_pid = owner_pid;
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
}

struct IpcTable {
    channels: [IpcChannel; MAX_CHANNELS],
}

impl IpcTable {
    const fn new() -> Self {
        Self {
            channels: [
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
                IpcChannel::empty(),
            ],
        }
    }
}

static IPC_TABLE: Mutex<IpcTable> = Mutex::new(IpcTable::new());

/// Initializes channel 0 as the default shared system IPC channel (owner = kernel).
pub fn init() {
    interrupts::without_interrupts(|| {
        IPC_TABLE.lock().channels[0].reset(0);
    });
}

/// Creates a new IPC channel owned by `owner_pid` and returns its channel ID.
/// Channels created by a Ring 3 process are private to that process.
pub fn create_channel(owner_pid: u32) -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        for (idx, ch) in table.channels.iter_mut().enumerate() {
            if !ch.active {
                ch.reset(owner_pid);
                return Ok(idx);
            }
        }
        Err("no free IPC channels")
    })
}

/// Destroys a channel (only its owner or the kernel may do so). Channel 0 cannot be destroyed.
pub fn destroy_channel(channel_id: usize, caller_pid: u32) -> Result<(), &'static str> {
    if channel_id >= MAX_CHANNELS || channel_id == 0 {
        return Err("invalid channel id");
    }
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        let ch = &mut table.channels[channel_id];
        if !ch.active {
            return Err("channel not active");
        }
        if caller_pid != 0 && ch.owner_pid != caller_pid {
            return Err("permission denied");
        }
        *ch = IpcChannel::empty();
        Ok(())
    })
}

/// Sends a message payload into `channel_id`.
pub fn send(channel_id: usize, sender_pid: u32, payload: &[u8]) -> Result<usize, &'static str> {
    if channel_id >= MAX_CHANNELS {
        return Err("invalid channel id");
    }
    if payload.is_empty() || payload.len() > MAX_MSG_SIZE {
        return Err("invalid IPC payload length");
    }
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        let ch = &mut table.channels[channel_id];
        if !ch.active {
            return Err("channel not active");
        }
        if !ch.can_access(sender_pid) {
            return Err("permission denied");
        }
        if ch.count >= CHANNEL_QUEUE_LEN {
            return Err("channel queue full");
        }
        let slot = ch.tail;
        let msg = &mut ch.messages[slot];
        msg.sender_pid = sender_pid;
        msg.len = payload.len();
        msg.data[..payload.len()].copy_from_slice(payload);
        ch.tail = (ch.tail + 1) % CHANNEL_QUEUE_LEN;
        ch.count += 1;
        Ok(payload.len())
    })
}

/// Lossless receive: the head message is dequeued **only** after `copy_out` succeeds.
///
/// - `max_len` is the caller's buffer capacity; messages larger than this are rejected with
///   [`RecvError::BufferTooSmall`] (never truncated) and stay queued.
/// - If `copy_out` returns `false` (e.g. invalid user pointer), the message stays queued at
///   the head and [`RecvError::UserCopyFailed`] is returned.
/// - Returns `Ok(None)` when the channel is empty.
pub fn recv_with<F>(
    channel_id: usize,
    caller_pid: u32,
    max_len: usize,
    copy_out: F,
) -> Result<Option<(u32, usize)>, RecvError>
where
    F: FnOnce(&[u8]) -> bool,
{
    if channel_id >= MAX_CHANNELS {
        return Err(RecvError::InvalidChannel);
    }
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        let ch = &mut table.channels[channel_id];
        if !ch.active {
            return Err(RecvError::NotActive);
        }
        if !ch.can_access(caller_pid) {
            return Err(RecvError::PermissionDenied);
        }
        if ch.count == 0 {
            return Ok(None);
        }
        let msg = &ch.messages[ch.head];
        let sender = msg.sender_pid;
        let len = msg.len;
        if max_len == 0 || len > max_len {
            return Err(RecvError::BufferTooSmall);
        }
        if !copy_out(&msg.data[..len]) {
            return Err(RecvError::UserCopyFailed);
        }
        ch.head = (ch.head + 1) % CHANNEL_QUEUE_LEN;
        ch.count -= 1;
        Ok(Some((sender, len)))
    })
}

/// Returns `(active_channels, queued_messages)`.
pub fn stats() -> (usize, usize) {
    interrupts::without_interrupts(|| {
        let table = IPC_TABLE.lock();
        let mut active = 0usize;
        let mut queued = 0usize;
        for ch in table.channels.iter() {
            if ch.active {
                active += 1;
                queued += ch.count;
            }
        }
        (active, queued)
    })
}

/// Quick kernel self-test for IPC FIFO ordering, no-loss failure paths, and ownership.
pub fn self_test() -> bool {
    let payload = b"ipc-ping";
    if send(0, 99, payload).is_err() {
        return false;
    }

    // 1. Too-small buffer must fail without truncating or dequeuing the message.
    let mut small = [0u8; 4];
    if recv_with(0, 99, small.len(), |msg| {
        small[..msg.len()].copy_from_slice(msg);
        true
    }) != Err(RecvError::BufferTooSmall)
    {
        return false;
    }
    if stats().1 == 0 {
        return false;
    }

    // 2. Failed user copy (invalid pointer) must keep the message queued.
    if recv_with(0, 99, 32, |_| false) != Err(RecvError::UserCopyFailed) {
        return false;
    }
    if stats().1 == 0 {
        return false;
    }

    // 3. Successful receive delivers the complete payload exactly once.
    let mut buf = [0u8; 32];
    let ok = match recv_with(0, 99, buf.len(), |msg| {
        buf[..msg.len()].copy_from_slice(msg);
        true
    }) {
        Ok(Some((99, n))) => n == payload.len() && &buf[..n] == payload,
        _ => false,
    };
    if !ok || !matches!(recv_with(0, 99, 32, |_| true), Ok(None)) {
        return false;
    }

    // 4. Ownership: a channel created by PID 7 is private to PID 7.
    let Ok(ch) = create_channel(7) else {
        return false;
    };
    let ownership_ok = send(ch, 8, b"nope").is_err()
        && matches!(
            recv_with(ch, 8, 32, |_| true),
            Err(RecvError::PermissionDenied)
        )
        && send(ch, 7, b"priv").is_ok();
    let mut pbuf = [0u8; 8];
    let recv_ok = match recv_with(ch, 7, pbuf.len(), |msg| {
        pbuf[..msg.len()].copy_from_slice(msg);
        true
    }) {
        Ok(Some((7, 4))) => &pbuf[..4] == b"priv",
        _ => false,
    };
    let destroyed = destroy_channel(ch, 7).is_ok();
    ownership_ok && recv_ok && destroyed
}
