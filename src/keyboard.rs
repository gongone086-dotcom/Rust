use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

const BUF_CAP: usize = 256;

struct KeyRingBuffer {
    buf: [u8; BUF_CAP],
    head: usize,
    tail: usize,
    count: usize,
    shift: bool,
    caps_lock: bool,
    extended: bool,
}

impl KeyRingBuffer {
    const fn new() -> Self {
        Self {
            buf: [0; BUF_CAP],
            head: 0,
            tail: 0,
            count: 0,
            shift: false,
            caps_lock: false,
            extended: false,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.count < BUF_CAP {
            self.buf[self.tail] = byte;
            self.tail = (self.tail + 1) % BUF_CAP;
            self.count += 1;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % BUF_CAP;
        self.count -= 1;
        Some(b)
    }

    fn handle_scancode(&mut self, sc: u8) {
        if sc == 0xE0 {
            self.extended = true;
            return;
        }
        if self.extended {
            self.extended = false;
            return;
        }

        // Key release codes have bit 7 set.
        if (sc & 0x80) != 0 {
            let code = sc & 0x7F;
            if code == 0x2A || code == 0x36 {
                self.shift = false;
            }
            return;
        }

        match sc {
            0x2A | 0x36 => {
                self.shift = true;
                return;
            }
            0x3A => {
                self.caps_lock = !self.caps_lock;
                return;
            }
            _ => {}
        }

        if let Some(ch) = decode_scancode_set1(sc, self.shift, self.caps_lock) {
            self.push(ch);
        }
    }
}

static KEY_BUF: Mutex<KeyRingBuffer> = Mutex::new(KeyRingBuffer::new());

fn decode_scancode_set1(sc: u8, shift: bool, caps: bool) -> Option<u8> {
    let base = match sc {
        0x02 => (b'1', b'!'),
        0x03 => (b'2', b'@'),
        0x04 => (b'3', b'#'),
        0x05 => (b'4', b'$'),
        0x06 => (b'5', b'%'),
        0x07 => (b'6', b'^'),
        0x08 => (b'7', b'&'),
        0x09 => (b'8', b'*'),
        0x0A => (b'9', b'('),
        0x0B => (b'0', b')'),
        0x0C => (b'-', b'_'),
        0x0D => (b'=', b'+'),
        0x0E => return Some(0x08), // Backspace
        0x0F => return Some(b'\t'),
        0x10 => return Some(letter(b'q', shift, caps)),
        0x11 => return Some(letter(b'w', shift, caps)),
        0x12 => return Some(letter(b'e', shift, caps)),
        0x13 => return Some(letter(b'r', shift, caps)),
        0x14 => return Some(letter(b't', shift, caps)),
        0x15 => return Some(letter(b'y', shift, caps)),
        0x16 => return Some(letter(b'u', shift, caps)),
        0x17 => return Some(letter(b'i', shift, caps)),
        0x18 => return Some(letter(b'o', shift, caps)),
        0x19 => return Some(letter(b'p', shift, caps)),
        0x1A => (b'[', b'{'),
        0x1B => (b']', b'}'),
        0x1C => return Some(b'\n'),
        0x1E => return Some(letter(b'a', shift, caps)),
        0x1F => return Some(letter(b's', shift, caps)),
        0x20 => return Some(letter(b'd', shift, caps)),
        0x21 => return Some(letter(b'f', shift, caps)),
        0x22 => return Some(letter(b'g', shift, caps)),
        0x23 => return Some(letter(b'h', shift, caps)),
        0x24 => return Some(letter(b'j', shift, caps)),
        0x25 => return Some(letter(b'k', shift, caps)),
        0x26 => return Some(letter(b'l', shift, caps)),
        0x27 => (b';', b':'),
        0x28 => (b'\'', b'"'),
        0x29 => (b'`', b'~'),
        0x2B => (b'\\', b'|'),
        0x2C => return Some(letter(b'z', shift, caps)),
        0x2D => return Some(letter(b'x', shift, caps)),
        0x2E => return Some(letter(b'c', shift, caps)),
        0x2F => return Some(letter(b'v', shift, caps)),
        0x30 => return Some(letter(b'b', shift, caps)),
        0x31 => return Some(letter(b'n', shift, caps)),
        0x32 => return Some(letter(b'm', shift, caps)),
        0x33 => (b',', b'<'),
        0x34 => (b'.', b'>'),
        0x35 => (b'/', b'?'),
        0x39 => return Some(b' '),
        _ => return None,
    };
    Some(if shift { base.1 } else { base.0 })
}

#[inline]
fn letter(lower: u8, shift: bool, caps: bool) -> u8 {
    if shift ^ caps {
        lower - 32
    } else {
        lower
    }
}

/// Called from `keyboard_interrupt_handler` (IRQ1) to decode and enqueue a scancode.
pub fn on_scancode(scancode: u8) {
    if let Some(mut kb) = KEY_BUF.try_lock() {
        kb.handle_scancode(scancode);
    }
}

/// Pops the next buffered ASCII byte from the PS/2 keyboard ring buffer.
pub fn pop_byte() -> Option<u8> {
    interrupts::without_interrupts(|| KEY_BUF.try_lock().and_then(|mut kb| kb.pop()))
}

/// Non-blocking poll for a byte arriving on COM1 serial (`0x3F8`), allowing
/// interactive shell sessions over `-serial stdio` as well as PS/2 keyboard.
pub fn poll_serial_byte() -> Option<u8> {
    unsafe {
        let mut lsr: Port<u8> = Port::new(0x3F8 + 5);
        if (lsr.read() & 0x01) != 0 {
            let mut data: Port<u8> = Port::new(0x3F8);
            let b = data.read();
            return Some(if b == b'\r' { b'\n' } else { b });
        }
    }
    None
}

/// Pops a byte from PS/2 keyboard buffer or IRQ4-buffered COM1 serial RX.
pub fn pop_input_byte() -> Option<u8> {
    pop_byte()
        .or_else(crate::serial::pop_rx_byte)
        .or_else(poll_serial_byte)
}
