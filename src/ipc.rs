use spin::Mutex;
use x86_64::instructions::interrupts;

/// Maximum number of kernel IPC message channels.
pub const MAX_CHANNELS: usize = 8;
/// Maximum queued messages per channel.
pub const CHANNEL_QUEUE_LEN: usize = 8;
/// Maximum payload bytes per IPC message.
pub const MAX_MSG_SIZE: usize = 128;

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
    head: usize,
    tail: usize,
    count: usize,
    messages: [IpcMessage; CHANNEL_QUEUE_LEN],
}

impl IpcChannel {
    const fn empty() -> Self {
        Self {
            active: false,
            head: 0,
            tail: 0,
            count: 0,
            messages: [IpcMessage::empty(); CHANNEL_QUEUE_LEN],
        }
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

/// Initializes channel 0 as the default system IPC channel.
pub fn init() {
    interrupts::without_interrupts(|| {
        IPC_TABLE.lock().channels[0].active = true;
    });
}

/// Creates a new IPC channel and returns its channel ID.
pub fn create_channel() -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        for (idx, ch) in table.channels.iter_mut().enumerate() {
            if !ch.active {
                ch.active = true;
                ch.head = 0;
                ch.tail = 0;
                ch.count = 0;
                return Ok(idx);
            }
        }
        Err("no free IPC channels")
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

/// Receives the next queued message from `channel_id` into `out`.
/// Returns `Ok(Some((sender_pid, bytes_copied)))`, `Ok(None)` if empty, or `Err`.
pub fn recv(channel_id: usize, out: &mut [u8]) -> Result<Option<(u32, usize)>, &'static str> {
    if channel_id >= MAX_CHANNELS {
        return Err("invalid channel id");
    }
    interrupts::without_interrupts(|| {
        let mut table = IPC_TABLE.lock();
        let ch = &mut table.channels[channel_id];
        if !ch.active {
            return Err("channel not active");
        }
        if ch.count == 0 {
            return Ok(None);
        }
        let msg = &ch.messages[ch.head];
        let copy_len = msg.len.min(out.len());
        out[..copy_len].copy_from_slice(&msg.data[..copy_len]);
        let sender = msg.sender_pid;
        ch.head = (ch.head + 1) % CHANNEL_QUEUE_LEN;
        ch.count -= 1;
        Ok(Some((sender, copy_len)))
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

/// Quick kernel self-test for IPC send/receive FIFO ordering.
pub fn self_test() -> bool {
    let payload = b"ipc-ping";
    if send(0, 99, payload).is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    match recv(0, &mut buf) {
        Ok(Some((99, n))) => n == payload.len() && &buf[..n] == payload,
        _ => false,
    }
}
