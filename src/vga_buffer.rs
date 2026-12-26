use core::fmt;
use lazy_static::lazy_static;
use spin::Mutex;
use volatile::Volatile;
use x86_64::instructions::interrupts;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Color {
    Black = 0,
    Blue = 1,
    Green = 2,
    Cyan = 3,
    Red = 4,
    Magenta = 5,
    Brown = 6,
    LightGray = 7,
    DarkGray = 8,
    LightBlue = 9,
    LightGreen = 10,
    LightCyan = 11,
    LightRed = 12,
    Pink = 13,
    Yellow = 14,
    White = 15,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
struct ColorCode(u8);

impl ColorCode {
    fn new(foreground: Color, background: Color) -> ColorCode {
        ColorCode((background as u8) << 4 | (foreground as u8))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct ScreenChar {
    ascii_character: u8,
    color_code: ColorCode,
}

const BUFFER_HEIGHT: usize = 25;
const BUFFER_WIDTH: usize = 80;

#[repr(transparent)]
struct Buffer {
    chars: [[Volatile<ScreenChar>; BUFFER_WIDTH]; BUFFER_HEIGHT],
}

pub struct Writer {
    column_position: usize,
    color_code: ColorCode,
    buffer: &'static mut Buffer,
}

impl Writer {
    pub fn write_byte(&mut self, byte: u8) {
        match byte {
            b'\n' => self.new_line(),
            byte => {
                if self.column_position >= BUFFER_WIDTH {
                    self.new_line();
                }

                let row = BUFFER_HEIGHT - 1;
                let col = self.column_position;
                let color_code = self.color_code;

                self.buffer.chars[row][col].write(ScreenChar {
                    ascii_character: byte,
                    color_code,
                });
                self.column_position += 1;
            }
        }
    }

    pub fn write_string(&mut self, s: &str) {
        for byte in s.bytes() {
            match byte {
                // المحارف المسموح بطباعتها في ASCII أو سطر جديد
                0x20..=0x7e | b'\n' => self.write_byte(byte),
                // أي بايت خارج النطاق يطبع مربع
                _ => self.write_byte(0xfe),
            }
        }
    }

    pub fn clear_screen(&mut self) {
        for row in 0..BUFFER_HEIGHT {
            self.clear_row(row);
        }
        self.column_position = 0;
    }

    pub fn set_color(&mut self, foreground: Color, background: Color) {
        self.color_code = ColorCode::new(foreground, background);
    }

    /// Redraws the bottom input line as `prompt + line` and places the cursor at `cursor`
    /// (byte offset into `line`). Non-ASCII bytes are shown as `?` because VGA text mode
    /// has no Arabic glyphs; serial output still receives the raw UTF-8 bytes.
    pub fn redraw_input(&mut self, prompt: &str, line: &[u8], cursor: usize) {
        let row = BUFFER_HEIGHT - 1;
        let color_code = self.color_code;
        let mut col = 0usize;
        for byte in prompt.bytes() {
            if col < BUFFER_WIDTH {
                self.buffer.chars[row][col].write(ScreenChar {
                    ascii_character: byte,
                    color_code,
                });
            }
            col += 1;
        }
        for &byte in line {
            let ch = if (0x20..=0x7E).contains(&byte) { byte } else { b'?' };
            if col < BUFFER_WIDTH {
                self.buffer.chars[row][col].write(ScreenChar {
                    ascii_character: ch,
                    color_code,
                });
            }
            col += 1;
        }
        let end_col = col.min(BUFFER_WIDTH);
        for c in end_col..BUFFER_WIDTH {
            self.buffer.chars[row][c].write(ScreenChar {
                ascii_character: b' ',
                color_code,
            });
        }
        let cursor_col = prompt.len().saturating_add(cursor);
        self.column_position = cursor_col.min(BUFFER_WIDTH - 1);
    }

    fn new_line(&mut self) {
        for row in 1..BUFFER_HEIGHT {
            for col in 0..BUFFER_WIDTH {
                let character = self.buffer.chars[row][col].read();
                self.buffer.chars[row - 1][col].write(character);
            }
        }
        self.clear_row(BUFFER_HEIGHT - 1);
        self.column_position = 0;
    }

    fn clear_row(&mut self, row: usize) {
        let blank = ScreenChar {
            ascii_character: b' ',
            color_code: self.color_code,
        };
        for col in 0..BUFFER_WIDTH {
            self.buffer.chars[row][col].write(blank);
        }
    }
}

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_string(s);
        Ok(())
    }
}

lazy_static! {
    pub static ref WRITER: Mutex<Writer> = Mutex::new(Writer {
        column_position: 0,
        color_code: ColorCode::new(Color::White, Color::Black),
        buffer: unsafe { &mut *(0xb8000 as *mut Buffer) },
    });
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::vga_buffer::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}

/// طباعة محمية من الـ Deadlock مع المقاطعات ومن غير unwrap()
#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    use core::fmt::Write;
    interrupts::without_interrupts(|| {
        let _ = WRITER.lock().write_fmt(args);
    });
}

/// طباعة آمنة مخصصة للـ Panic Handler باستخدام try_lock
#[doc(hidden)]
pub fn _print_panic(args: fmt::Arguments) {
    use core::fmt::Write;
    if let Some(mut writer) = WRITER.try_lock() {
        let _ = writer.write_fmt(args);
    }
}

pub fn clear_screen() {
    interrupts::without_interrupts(|| {
        WRITER.lock().clear_screen();
    });
}

pub fn set_color(foreground: Color, background: Color) {
    interrupts::without_interrupts(|| {
        WRITER.lock().set_color(foreground, background);
    });
}

pub fn try_set_color(foreground: Color, background: Color) {
    if let Some(mut writer) = WRITER.try_lock() {
        writer.set_color(foreground, background);
    }
}

/// Redraws the interactive input line on VGA with the cursor at `cursor` bytes into `line`.
pub fn redraw_input(prompt: &str, line: &[u8], cursor: usize) {
    interrupts::without_interrupts(|| {
        WRITER.lock().redraw_input(prompt, line, cursor);
    });
}
