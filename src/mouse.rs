//! PS/2 mouse driver (i8042 auxiliary port, IRQ12): initializes the controller, decodes
//! 3-byte movement packets and tracks cursor position/buttons for future GUI support.

use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

const DATA_PORT: u16 = 0x60;
const STATUS_PORT: u16 = 0x64;
const CMD_PORT: u16 = 0x64;

#[derive(Clone, Copy)]
pub struct MouseState {
    pub enabled: bool,
    pub x: i32,
    pub y: i32,
    pub buttons: u8,
    pub packets: u64,
    pub resyncs: u64,
}

const INITIAL: MouseState = MouseState {
    enabled: false,
    x: 0,
    y: 0,
    buttons: 0,
    packets: 0,
    resyncs: 0,
};

static MOUSE: Mutex<MouseState> = Mutex::new(INITIAL);

fn status() -> u8 {
    unsafe { Port::<u8>::new(STATUS_PORT).read() }
}

fn wait_input_clear() -> bool {
    for _ in 0..100_000u32 {
        if (status() & 0x02) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_output_full() -> bool {
    for _ in 0..100_000u32 {
        if (status() & 0x01) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn read_data() -> Option<u8> {
    if wait_output_full() {
        Some(unsafe { Port::<u8>::new(DATA_PORT).read() })
    } else {
        None
    }
}

fn write_cmd(cmd: u8) {
    if wait_input_clear() {
        unsafe { Port::<u8>::new(CMD_PORT).write(cmd) };
    }
}

fn write_data(data: u8) {
    if wait_input_clear() {
        unsafe { Port::<u8>::new(DATA_PORT).write(data) };
    }
}

/// Sends a byte to the auxiliary (mouse) device and waits for its ACK (0xFA).
fn mouse_write(byte: u8) -> bool {
    write_cmd(0xD4);
    write_data(byte);
    for _ in 0..4 {
        match read_data() {
            Some(0xFA) => return true,
            Some(_) => continue,
            None => return false,
        }
    }
    false
}

/// Initializes the i8042 auxiliary port and enables IRQ12 + mouse data reporting.
pub fn init() -> bool {
    interrupts::without_interrupts(|| {
        // Drain any stale output bytes.
        for _ in 0..64 {
            if (status() & 0x01) == 0 {
                break;
            }
            let _ = unsafe { Port::<u8>::new(DATA_PORT).read() };
        }
        // Enable the auxiliary device (mouse port).
        write_cmd(0xA8);
        // Read controller configuration byte, enable IRQ12 (bit 1), enable aux clock (bit 5 = 0).
        write_cmd(0x20);
        let Some(config) = read_data() else {
            return false;
        };
        let new_config = (config | 0x02) & !0x20;
        write_cmd(0x60);
        write_data(new_config);
        // Set defaults (0xF6) then enable data reporting (0xF4).
        if !mouse_write(0xF6) || !mouse_write(0xF4) {
            return false;
        }
        *MOUSE.lock() = MouseState {
            enabled: true,
            ..INITIAL
        };
        true
    })
}

fn packet_byte() -> Option<u8> {
    interrupts::without_interrupts(|| read_data())
}

/// Called from the IRQ12 handler for every byte received from the auxiliary port.
pub fn on_irq() {
    let Some(byte) = packet_byte() else {
        return;
    };
    if let Some(mut m) = MOUSE.try_lock() {
        on_byte(&mut m, byte);
    }
}

fn on_byte(state: &mut MouseState, byte: u8) {
    // Packet reassembly using a small state encoded in `buttons` high bits is avoided:
    // we track the packet index via `packets` counter low bits (0..2) in a separate field.
    // Reuse `resyncs`? Instead store index in the top bits of `buttons` is hacky; use a
    // dedicated static index through `PACKET_INDEX`.
    let idx = PACKET_INDEX.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % 3;
    match idx {
        0 => {
            // First byte must have bit 3 set; otherwise resynchronize.
            if (byte & 0x08) == 0 {
                state.resyncs += 1;
                PACKET_INDEX.store(0, core::sync::atomic::Ordering::Relaxed);
                return;
            }
            PACKET0.store(byte, core::sync::atomic::Ordering::Relaxed);
        }
        1 => {
            PACKET1.store(byte, core::sync::atomic::Ordering::Relaxed);
        }
        _ => {
            let b0 = PACKET0.load(core::sync::atomic::Ordering::Relaxed);
            let b1 = PACKET1.load(core::sync::atomic::Ordering::Relaxed);
            let dx = b1 as i32 - if (b0 & 0x10) != 0 { 256 } else { 0 };
            let dy_raw = byte as i32 - if (b0 & 0x20) != 0 { 256 } else { 0 };
            state.x = (state.x + dx).clamp(-2048, 2048);
            state.y = (state.y + dy_raw).clamp(-2048, 2048);
            state.buttons = b0 & 0x07;
            state.packets += 1;
        }
    }
}

static PACKET_INDEX: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PACKET0: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static PACKET1: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Returns the current mouse state snapshot.
pub fn state() -> MouseState {
    interrupts::without_interrupts(|| *MOUSE.lock())
}

/// Self-test: the i8042 auxiliary port was initialized and the mouse acknowledged commands.
pub fn self_test() -> bool {
    let s = state();
    s.enabled
}
