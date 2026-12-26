use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

/// Keyboard input ring buffer capacity (bytes). Large enough to absorb burst typing
/// while the shell is busy executing a command.
pub const BUF_CAP: usize = 1024;

/// Active scancode-to-character layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Us,
    Arabic,
}

impl Layout {
    pub fn name(self) -> &'static str {
        match self {
            Layout::Us => "us",
            Layout::Arabic => "ar",
        }
    }
}

struct KeyRingBuffer {
    buf: [u8; BUF_CAP],
    head: usize,
    tail: usize,
    count: usize,
    dropped: usize,
    shift: bool,
    caps_lock: bool,
    extended: bool,
    layout: Layout,
}

impl KeyRingBuffer {
    const fn new() -> Self {
        Self {
            buf: [0; BUF_CAP],
            head: 0,
            tail: 0,
            count: 0,
            dropped: 0,
            shift: false,
            caps_lock: false,
            extended: false,
            layout: Layout::Us,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if self.count + bytes.len() > BUF_CAP {
            // Buffer full: never overwrite queued input; account for every dropped byte.
            self.dropped = self.dropped.saturating_add(bytes.len());
            return;
        }
        for &byte in bytes {
            self.buf[self.tail] = byte;
            self.tail = (self.tail + 1) % BUF_CAP;
            self.count += 1;
        }
    }

    fn push_byte(&mut self, byte: u8) {
        self.push_bytes(&[byte]);
    }

    fn push_char(&mut self, ch: char) {
        let mut tmp = [0u8; 4];
        let encoded = ch.encode_utf8(&mut tmp);
        self.push_bytes(encoded.as_bytes());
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

    fn toggle_layout(&mut self) {
        self.layout = match self.layout {
            Layout::Us => Layout::Arabic,
            Layout::Arabic => Layout::Us,
        };
    }

    fn handle_scancode(&mut self, sc: u8) {
        if sc == 0xE0 {
            self.extended = true;
            return;
        }
        if self.extended {
            self.extended = false;
            // Extended key release codes have bit 7 set; ignore them.
            if (sc & 0x80) != 0 {
                return;
            }
            match sc {
                // Right Alt toggles between US and Arabic layouts.
                0x38 => self.toggle_layout(),
                // Arrow / navigation keys are translated to standard ANSI escape sequences.
                0x48 => self.push_bytes(b"\x1b[A"), // Up
                0x50 => self.push_bytes(b"\x1b[B"), // Down
                0x4D => self.push_bytes(b"\x1b[C"), // Right
                0x4B => self.push_bytes(b"\x1b[D"), // Left
                0x47 => self.push_bytes(b"\x1b[H"), // Home
                0x4F => self.push_bytes(b"\x1b[F"), // End
                0x53 => self.push_bytes(b"\x1b[3~"), // Delete
                _ => {}
            }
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

        // Arabic layout: the B key (0x30) emits the two-codepoint ligature "لا".
        if self.layout == Layout::Arabic && sc == 0x30 {
            self.push_bytes("لا".as_bytes());
            return;
        }

        if let Some(ch) = decode_scancode_set1(sc, self.shift, self.caps_lock, self.layout) {
            self.push_char(ch);
        }
    }
}

static KEY_BUF: Mutex<KeyRingBuffer> = Mutex::new(KeyRingBuffer::new());

/// US QWERTY scancode set 1 decoding (unchanged legacy behaviour).
fn decode_us(sc: u8, shift: bool, caps: bool) -> Option<char> {
    let base = match sc {
        0x02 => ('1', '!'),
        0x03 => ('2', '@'),
        0x04 => ('3', '#'),
        0x05 => ('4', '$'),
        0x06 => ('5', '%'),
        0x07 => ('6', '^'),
        0x08 => ('7', '&'),
        0x09 => ('8', '*'),
        0x0A => ('9', '('),
        0x0B => ('0', ')'),
        0x0C => ('-', '_'),
        0x0D => ('=', '+'),
        0x0E => return Some('\u{0008}'), // Backspace
        0x0F => return Some('\t'),
        0x10 => return Some(letter('q', shift, caps)),
        0x11 => return Some(letter('w', shift, caps)),
        0x12 => return Some(letter('e', shift, caps)),
        0x13 => return Some(letter('r', shift, caps)),
        0x14 => return Some(letter('t', shift, caps)),
        0x15 => return Some(letter('y', shift, caps)),
        0x16 => return Some(letter('u', shift, caps)),
        0x17 => return Some(letter('i', shift, caps)),
        0x18 => return Some(letter('o', shift, caps)),
        0x19 => return Some(letter('p', shift, caps)),
        0x1A => ('[', '{'),
        0x1B => (']', '}'),
        0x1C => return Some('\n'),
        0x1E => return Some(letter('a', shift, caps)),
        0x1F => return Some(letter('s', shift, caps)),
        0x20 => return Some(letter('d', shift, caps)),
        0x21 => return Some(letter('f', shift, caps)),
        0x22 => return Some(letter('g', shift, caps)),
        0x23 => return Some(letter('h', shift, caps)),
        0x24 => return Some(letter('j', shift, caps)),
        0x25 => return Some(letter('k', shift, caps)),
        0x26 => return Some(letter('l', shift, caps)),
        0x27 => (';', ':'),
        0x28 => ('\'', '"'),
        0x29 => ('`', '~'),
        0x2B => ('\\', '|'),
        0x2C => return Some(letter('z', shift, caps)),
        0x2D => return Some(letter('x', shift, caps)),
        0x2E => return Some(letter('c', shift, caps)),
        0x2F => return Some(letter('v', shift, caps)),
        0x30 => return Some(letter('b', shift, caps)),
        0x31 => return Some(letter('n', shift, caps)),
        0x32 => return Some(letter('m', shift, caps)),
        0x33 => (',', '<'),
        0x34 => ('.', '>'),
        0x35 => ('/', '?'),
        0x39 => return Some(' '),
        _ => return None,
    };
    Some(if shift { base.1 } else { base.0 })
}

/// Standard Arabic 101 keyboard layout (scancode set 1). Arabic letters have no case, so
/// Shift only affects digits/punctuation; Arabic-Indic digits are produced unshifted.
fn decode_arabic(sc: u8, shift: bool) -> Option<char> {
    let ch = match sc {
        0x02 => {
            if shift {
                '!'
            } else {
                '١'
            }
        }
        0x03 => {
            if shift {
                '@'
            } else {
                '٢'
            }
        }
        0x04 => {
            if shift {
                '#'
            } else {
                '٣'
            }
        }
        0x05 => {
            if shift {
                '$'
            } else {
                '٤'
            }
        }
        0x06 => {
            if shift {
                '%'
            } else {
                '٥'
            }
        }
        0x07 => {
            if shift {
                '^'
            } else {
                '٦'
            }
        }
        0x08 => {
            if shift {
                '&'
            } else {
                '٧'
            }
        }
        0x09 => {
            if shift {
                '*'
            } else {
                '٨'
            }
        }
        0x0A => {
            if shift {
                '('
            } else {
                '٩'
            }
        }
        0x0B => {
            if shift {
                ')'
            } else {
                '٠'
            }
        }
        0x0C => {
            if shift {
                '_'
            } else {
                '-'
            }
        }
        0x0D => {
            if shift {
                '+'
            } else {
                '='
            }
        }
        0x0E => return Some('\u{0008}'), // Backspace
        0x0F => return Some('\t'),
        0x10 => 'ض',
        0x11 => 'ص',
        0x12 => 'ث',
        0x13 => 'ق',
        0x14 => 'ف',
        0x15 => 'غ',
        0x16 => 'ع',
        0x17 => 'ه',
        0x18 => 'خ',
        0x19 => 'ح',
        0x1A => 'ج',
        0x1B => 'د',
        0x1C => return Some('\n'),
        0x1E => 'ش',
        0x1F => 'س',
        0x20 => 'ي',
        0x21 => 'ب',
        0x22 => 'ل',
        0x23 => 'ا',
        0x24 => 'ت',
        0x25 => 'ن',
        0x26 => 'م',
        0x27 => 'ك',
        0x28 => 'ط',
        0x29 => {
            if shift {
                'ّ'
            } else {
                'ذ'
            }
        }
        0x2B => {
            if shift {
                '|'
            } else {
                '\\'
            }
        }
        0x2C => 'ئ',
        0x2D => 'ء',
        0x2E => 'ؤ',
        0x2F => 'ر',
        // 0x30 produces the two-letter ligature "لا" and is emitted as raw UTF-8 bytes
        // in `handle_scancode` before character decoding.
        0x30 => return None,
        0x31 => 'ى',
        0x32 => 'ة',
        0x33 => 'و',
        0x34 => 'ز',
        0x35 => 'ظ',
        0x39 => return Some(' '),
        _ => return None,
    };
    Some(ch)
}

fn decode_scancode_set1(sc: u8, shift: bool, caps: bool, layout: Layout) -> Option<char> {
    match layout {
        Layout::Us => decode_us(sc, shift, caps),
        Layout::Arabic => decode_arabic(sc, shift),
    }
}

#[inline]
fn letter(lower: char, shift: bool, caps: bool) -> char {
    if shift ^ caps {
        ((lower as u8) - 32) as char
    } else {
        lower
    }
}

/// Called from `keyboard_interrupt_handler` (IRQ1) to decode and enqueue a scancode.
pub fn on_scancode(scancode: u8) {
    // IRQ1 runs with interrupts disabled; the main input path only locks inside
    // `without_interrupts`, so a blocking lock here is deadlock-free and never drops keys.
    KEY_BUF.lock().handle_scancode(scancode);
}

/// Pops the next buffered byte from the PS/2 keyboard ring buffer.
pub fn pop_byte() -> Option<u8> {
    interrupts::without_interrupts(|| KEY_BUF.lock().pop())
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

/// Selects the active keyboard layout.
pub fn set_layout(layout: Layout) {
    interrupts::without_interrupts(|| {
        KEY_BUF.lock().layout = layout;
    });
}

/// Returns the active keyboard layout.
pub fn layout() -> Layout {
    interrupts::without_interrupts(|| KEY_BUF.lock().layout)
}

/// Returns `(buffered_bytes, dropped_bytes_due_to_full_buffer)`.
pub fn stats() -> (usize, usize) {
    interrupts::without_interrupts(|| {
        let kb = KEY_BUF.lock();
        (kb.count, kb.dropped)
    })
}

/// Self-test covering US/Arabic decoding, extended arrow keys, layout toggle, and
/// full-buffer drop accounting. Leaves the buffer empty and layout reset to US.
pub fn self_test() -> bool {
    interrupts::without_interrupts(|| {
        let mut kb = KEY_BUF.lock();
        kb.head = 0;
        kb.tail = 0;
        kb.count = 0;
        kb.dropped = 0;
        kb.shift = false;
        kb.caps_lock = false;
        kb.extended = false;
        kb.layout = Layout::Us;

        // US layout: 'a', Shift+'a' => 'A', then Left arrow => ESC [ D.
        kb.handle_scancode(0x1E);
        kb.handle_scancode(0x2A);
        kb.handle_scancode(0x1E);
        kb.handle_scancode(0xAA);
        kb.handle_scancode(0xE0);
        kb.handle_scancode(0x4B);
        let us_ok = kb.pop() == Some(b'a')
            && kb.pop() == Some(b'A')
            && kb.pop() == Some(0x1b)
            && kb.pop() == Some(b'[')
            && kb.pop() == Some(b'D');

        // Right Alt toggles to Arabic: 0x23 => 'ا' (D8 A7), 0x10 => 'ض' (D8 B6).
        kb.handle_scancode(0xE0);
        kb.handle_scancode(0x38);
        kb.handle_scancode(0x23);
        kb.handle_scancode(0x10);
        let arabic_ok = kb.layout == Layout::Arabic
            && kb.pop() == Some(0xD8)
            && kb.pop() == Some(0xA7)
            && kb.pop() == Some(0xD8)
            && kb.pop() == Some(0xB6);

        // Right Alt again returns to US.
        kb.handle_scancode(0xE0);
        kb.handle_scancode(0x38);
        let toggle_ok = kb.layout == Layout::Us;

        // Full-buffer accounting: extra bytes are counted as dropped, not silently lost.
        for _ in 0..BUF_CAP {
            kb.push_byte(b'x');
        }
        kb.push_bytes(b"yz");
        let overflow_ok = kb.count == BUF_CAP && kb.dropped == 2;

        // Reset state for the interactive shell.
        kb.head = 0;
        kb.tail = 0;
        kb.count = 0;
        kb.dropped = 0;
        kb.shift = false;
        kb.caps_lock = false;
        kb.extended = false;
        kb.layout = Layout::Us;

        us_ok && arabic_ok && toggle_ok && overflow_ok
    })
}
