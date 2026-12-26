#!/usr/bin/env python3
"""Assembles minimal Ring 3 x86_64 user programs and packs them as strict W^X
ELF64 executables into src/initrd.rs.

Each ELF64 uses separate 4KiB-aligned PT_LOAD segments:
  - 0x4000_0000: PF_R | PF_X  (code)
  - 0x4000_1000: PF_R         (rodata strings)
  - 0x4000_2000: PF_R | PF_W  (optional writable data/bss)
"""

import os
import struct
import subprocess
import tempfile

USER_CODE_VA = 0x4000_0000
USER_RODATA_VA = 0x4000_1000
USER_DATA_VA = 0x4000_2000

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
EM_X86_64 = 62
PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4


def assemble_flat(asm_src: str) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        s_path = os.path.join(td, "prog.s")
        o_path = os.path.join(td, "prog.o")
        b_path = os.path.join(td, "prog.bin")
        with open(s_path, "w") as f:
            f.write(".intel_syntax noprefix\n.text\n.global _start\n_start:\n")
            f.write(asm_src)
            f.write("\n")
        subprocess.run(["as", "--64", s_path, "-o", o_path], check=True)
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", o_path, b_path], check=True)
        with open(b_path, "rb") as f:
            return f.read()


def natural_p_align(vaddr: int, offset: int, cap: int = 0x1000) -> int:
    """Largest power-of-two alignment (capped at `cap`) that satisfies the ELF
    congruence rule `p_vaddr % p_align == p_offset % p_align` for a hand-packed image."""
    v = vaddr | offset
    if v == 0:
        return cap
    return min(v & -v, cap)


def build_elf64(code: bytes, rodata: bytes, with_rw_data: bool = False) -> bytes:
    phdrs = []
    segs = []

    phdrs.append((PF_R | PF_X, USER_CODE_VA, code, len(code)))
    if rodata:
        phdrs.append((PF_R, USER_RODATA_VA, rodata, len(rodata)))
    if with_rw_data:
        phdrs.append((PF_R | PF_W, USER_DATA_VA, b"", 4096))

    ehdr_size = 64
    phdr_size = 56
    data_offset = ehdr_size + phdr_size * len(phdrs)

    ph_bytes = bytearray()
    payload = bytearray()
    cur_off = data_offset

    for flags, vaddr, content, memsz in phdrs:
        filesz = len(content)
        off = cur_off if filesz > 0 else 0
        p_align = natural_p_align(vaddr, off if filesz > 0 else 0)
        ph_bytes += struct.pack(
            "<IIQQQQQQ",
            PT_LOAD,
            flags,
            off,
            vaddr,
            vaddr,
            filesz,
            memsz,
            p_align,
        )
        if filesz > 0:
            payload += content
            cur_off += filesz

    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        ET_EXEC,
        EM_X86_64,
        1,
        USER_CODE_VA,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phdr_size,
        len(phdrs),
        0,
        0,
        0,
    )
    return ehdr + bytes(ph_bytes) + bytes(payload)


def build_pie_elf() -> bytes:
    """Builds pie.elf: an ET_DYN (PIE) test program without needing an assembler.

    The code uses RIP-relative addressing so it runs correctly at any load base chosen by
    the kernel's PIE loader (prints PIE_OK then exits via int 0x80).
    """
    msg = b"PIE_OK\n"
    code = bytes([
        0xb8, 0x01, 0x00, 0x00, 0x00,              # mov eax, 1 (SYS_WRITE)
        0x48, 0x8d, 0x3d, 0xf4, 0x0f, 0x00, 0x00,  # lea rdi, [rip+0xff4] -> rodata at +0x1000
        0x48, 0xc7, 0xc6, 0x07, 0x00, 0x00, 0x00,  # mov rsi, 7
        0xcd, 0x80,                                # int 0x80
        0xb8, 0x04, 0x00, 0x00, 0x00,              # mov eax, 4 (SYS_EXIT)
        0x31, 0xff,                                # xor edi, edi
        0xcd, 0x80,                                # int 0x80
        0xeb, 0xfe,                                # jmp $
    ])
    phnum = 2
    data_offset = 64 + 56 * phnum
    phdrs = [
        (1, PF_R | PF_X, data_offset, 0x0, len(code), len(code), 1),
        (1, PF_R, data_offset + len(code), 0x1000, len(msg), len(msg), 1),
    ]
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, 3, EM_X86_64, 1, 0, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(
        struct.pack("<IIQQQQQQ", t, f, off, va, va, fsz, msz, al)
        for (t, f, off, va, fsz, msz, al) in phdrs
    )
    return ehdr + ph + code + msg


def build_thread_elf() -> bytes:
    """Builds thread.elf: Ring 3 SYS_CLONE test (leader clones a thread sharing a counter)."""
    msg = b"THREAD_OK\n"
    code = bytearray()

    def mov_eax(v): code.extend(b"\xb8" + struct.pack("<I", v))
    def mov_edi(v): code.extend(b"\xbf" + struct.pack("<I", v))
    def mov_esi(v): code.extend(b"\xbe" + struct.pack("<I", v))
    def mov_ebx(v): code.extend(b"\xbb" + struct.pack("<I", v))
    def int80(): code.extend(b"\xcd\x80")
    def do_yield(): mov_eax(3); int80()
    def xor_edi(): code.extend(b"\x31\xff")

    mov_eax(12); mov_edi(0x40000100); mov_esi(0x40003FF0); int80()
    code.extend(b"\x85\xc0")  # test eax, eax
    js_pos = len(code); code.extend(b"\x0f\x88\x00\x00\x00\x00")
    wait_pos = len(code)
    do_yield()
    mov_ebx(0x40002000)
    code.extend(b"\x83\x3b\x02")  # cmp dword [rbx], 2
    jb_pos = len(code); code.extend(b"\x0f\x82\x00\x00\x00\x00")
    mov_eax(1); mov_edi(0x40001000); mov_esi(len(msg)); int80()
    mov_eax(4); xor_edi(); int80()
    fail_pos = len(code)
    mov_eax(4); mov_edi(1); int80()
    code.extend(b"\xeb\xfe")
    struct.pack_into("<i", code, js_pos + 2, fail_pos - (js_pos + 6))
    struct.pack_into("<i", code, jb_pos + 2, wait_pos - (jb_pos + 6))
    code.extend(b"\x90" * (0x100 - len(code)))
    # Thread entry at code offset 0x100: counter=1; yield; counter+=1; exit(0)
    mov_ebx(0x40002000)
    code.extend(b"\xc7\x03\x01\x00\x00\x00")
    do_yield()
    code.extend(b"\xff\x03")
    mov_eax(4); xor_edi(); int80()
    code.extend(b"\xeb\xfe")

    segs = [
        (PF_R | PF_X, 0x40000000, bytes(code), len(code)),
        (PF_R, 0x40001000, msg, len(msg)),
        (PF_R | PF_W, 0x40002000, b"", 0x2000),
    ]
    phnum = len(segs)
    data_offset = 64 + 56 * phnum
    cur = data_offset
    phdrs, payload = [], bytearray()
    for flags, vaddr, content, memsz in segs:
        filesz = len(content)
        off = cur if filesz > 0 else 0
        phdrs.append((PT_LOAD, flags, off, vaddr, vaddr, filesz, memsz, 1))
        if filesz > 0:
            payload += content
            cur += filesz
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, ET_EXEC, EM_X86_64, 1, 0x40000000, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + ph + bytes(payload)


def build_signal_elf() -> bytes:
    """Builds signal.elf: writes SIGNAL_SELF, then SYS_KILL(getpid(), 15) (default terminate)."""
    msg = b"SIGNAL_SELF\n"
    code = bytearray()
    def mov_eax(v): code.extend(b"\xb8" + struct.pack("<I", v))
    def mov_edi(v): code.extend(b"\xbf" + struct.pack("<I", v))
    def mov_esi(v): code.extend(b"\xbe" + struct.pack("<I", v))
    def int80(): code.extend(b"\xcd\x80")
    mov_eax(1); mov_edi(0x40001000); mov_esi(len(msg)); int80()
    mov_eax(2); int80()
    code.extend(b"\x48\x89\xc7")  # mov rdi, rax
    mov_eax(13); mov_esi(15); int80()
    mov_eax(4); mov_edi(99); int80()
    code.extend(b"\xeb\xfe")
    segs = [(PF_R | PF_X, 0x40000000, bytes(code), len(code)), (PF_R, 0x40001000, msg, len(msg))]
    phnum = len(segs)
    cur = 64 + 56 * phnum
    phdrs, payload = [], bytearray()
    for flags, vaddr, content, memsz in segs:
        filesz = len(content)
        off = cur if filesz > 0 else 0
        phdrs.append((PT_LOAD, flags, off, vaddr, vaddr, filesz, memsz, 1))
        if filesz > 0:
            payload += content
            cur += filesz
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, ET_EXEC, EM_X86_64, 1, 0x40000000, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + ph + bytes(payload)



def build_sighandler_elf() -> bytes:
    """Builds sighandler.elf: SYS_SIGACTION + SYS_SIGPROCMASK + self SYS_KILL; the signal is
    queued while blocked, delivered when unblocked on syscall return, the user handler prints
    SIG_HANDLED and returns via SYS_SIGRETURN which restores RIP/RSP/RFLAGS/RDI/mask."""
    m_main = b"SIG_MAIN\n"
    m_blocked = b"SIG_BLOCKED\n"
    m_handled = b"SIG_HANDLED\n"
    m_ret = b"SIG_RETURNED\n"
    off_main = 0
    off_blocked = len(m_main)
    off_handled = off_blocked + len(m_blocked)
    off_ret = off_handled + len(m_handled)
    ro = m_main + m_blocked + m_handled + m_ret
    VA = 0x40001000
    code = bytearray()
    def mov_eax(v): code.extend(b"\xb8" + struct.pack("<I", v))
    def mov_edi(v): code.extend(b"\xbf" + struct.pack("<I", v))
    def mov_esi(v): code.extend(b"\xbe" + struct.pack("<I", v))
    def int80(): code.extend(b"\xcd\x80")
    def write(off, length):
        mov_eax(1); mov_edi(VA + off); mov_esi(length); int80()
    write(off_main, len(m_main))
    mov_eax(2); int80()                       # SYS_GETPID -> rax
    code.extend(b"\x89\xc3")                  # mov ebx, eax (pid)
    mov_eax(17); mov_edi(10); mov_esi(0)      # SYS_SIGACTION(SIGUSR1=10, handler)
    patch = len(code) - 4
    int80()
    mov_eax(19); mov_edi(1 << 10); int80()    # SYS_SIGPROCMASK(block SIGUSR1)
    mov_eax(13); code.extend(b"\x89\xdf")     # SYS_KILL(pid, 10): mov edi, ebx
    mov_esi(10); int80()
    write(off_blocked, len(m_blocked))        # still blocked: handler must NOT run yet
    mov_eax(19); mov_edi(0); int80()          # unblock -> delivery on syscall return
    write(off_ret, len(m_ret))
    mov_eax(4); mov_edi(0); int80()           # SYS_EXIT(0)
    code.extend(b"\xeb\xfe")
    handler_va = 0x40000000 + len(code)
    code[patch:patch + 4] = struct.pack("<I", handler_va)
    write(off_handled, len(m_handled))
    mov_eax(18); int80()                      # SYS_SIGRETURN
    code.extend(b"\xeb\xfe")
    segs = [(PF_R | PF_X, 0x40000000, bytes(code), len(code)), (PF_R, 0x40001000, ro, len(ro))]
    phnum = len(segs)
    cur = 64 + 56 * phnum
    phdrs, payload = [], bytearray()
    for flags, vaddr, content, memsz in segs:
        filesz = len(content)
        off = cur if filesz > 0 else 0
        phdrs.append((PT_LOAD, flags, off, vaddr, vaddr, filesz, memsz, 1))
        if filesz > 0:
            payload += content
            cur += filesz
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, ET_EXEC, EM_X86_64, 1, 0x40000000, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + ph + bytes(payload)

def build_futex_elf() -> bytes:
    """Builds futex.elf: SYS_CLONE + SYS_FUTEX wait/wake + SYS_WAITPID join test."""
    msg = b"FUTEX_OK\nJOIN_OK\n"
    code = bytearray()
    def mov_eax(v): code.extend(b"\xb8" + struct.pack("<I", v))
    def mov_edi(v): code.extend(b"\xbf" + struct.pack("<I", v))
    def mov_esi(v): code.extend(b"\xbe" + struct.pack("<I", v))
    def mov_ebx(v): code.extend(b"\xbb" + struct.pack("<I", v))
    def int80(): code.extend(b"\xcd\x80")
    mov_eax(12); mov_edi(0x40000100); mov_esi(0x40003FF0); int80()
    code.extend(b"\x85\xc0")
    js_pos = len(code); code.extend(b"\x0f\x88\x00\x00\x00\x00")
    code.extend(b"\x41\x89\xc4")  # mov r12d, eax
    wait_pos = len(code)
    mov_eax(14); mov_edi(0x40002000); code.extend(b"\x31\xf6"); code.extend(b"\x31\xd2"); int80()
    code.extend(b"\x83\xf8\xf9")  # cmp eax, -7
    je1 = len(code); code.extend(b"\x0f\x84\x00\x00\x00\x00")
    code.extend(b"\x85\xc0")
    je2 = len(code); code.extend(b"\x0f\x84\x00\x00\x00\x00")
    jmp_pos = len(code); code.extend(b"\xe9\x00\x00\x00\x00")
    wait_done = len(code)
    mov_eax(1); mov_edi(0x40001000); mov_esi(9); int80()
    mov_eax(15); code.extend(b"\x44\x89\xe7"); int80()  # waitpid(r12d)
    mov_eax(1); mov_edi(0x40001009); mov_esi(8); int80()
    mov_eax(4); code.extend(b"\x31\xff"); int80()
    fail_pos = len(code)
    mov_eax(4); mov_edi(1); int80(); code.extend(b"\xeb\xfe")
    struct.pack_into("<i", code, js_pos + 2, fail_pos - (js_pos + 6))
    struct.pack_into("<i", code, je1 + 2, wait_done - (je1 + 6))
    struct.pack_into("<i", code, je2 + 2, wait_done - (je2 + 6))
    struct.pack_into("<i", code, jmp_pos + 1, wait_pos - (jmp_pos + 5))
    code.extend(b"\x90" * (0x100 - len(code)))
    mov_ebx(0x40002000); code.extend(b"\xc7\x03\x01\x00\x00\x00")
    mov_eax(14); mov_edi(0x40002000); mov_esi(1); code.extend(b"\xba\x01\x00\x00\x00"); int80()
    mov_eax(4); code.extend(b"\x31\xff"); int80(); code.extend(b"\xeb\xfe")
    segs = [
        (PF_R | PF_X, 0x40000000, bytes(code), len(code)),
        (PF_R, 0x40001000, msg, len(msg)),
        (PF_R | PF_W, 0x40002000, b"", 0x2000),
    ]
    phnum = len(segs)
    cur = 64 + 56 * phnum
    phdrs, payload = [], bytearray()
    for flags, vaddr, content, memsz in segs:
        filesz = len(content)
        off = cur if filesz > 0 else 0
        phdrs.append((PT_LOAD, flags, off, vaddr, vaddr, filesz, memsz, 1))
        if filesz > 0:
            payload += content
            cur += filesz
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, ET_EXEC, EM_X86_64, 1, 0x40000000, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + ph + bytes(payload)


def build_tls_elf() -> bytes:
    """Builds tls.elf: per-thread TLS (IA32_FS_BASE) isolation test with SYS_CLONE."""
    msg = b"TLS_OK\n"
    code = bytearray()
    def mov_eax(v): code.extend(b"\xb8" + struct.pack("<I", v))
    def mov_edi(v): code.extend(b"\xbf" + struct.pack("<I", v))
    def mov_esi(v): code.extend(b"\xbe" + struct.pack("<I", v))
    def mov_ebx(v): code.extend(b"\xbb" + struct.pack("<I", v))
    def int80(): code.extend(b"\xcd\x80")
    code.extend(b"\xc7\x04\x25\x00\x20\x00\x40\x11\x11\x00\x00")
    code.extend(b"\xc7\x04\x25\x10\x20\x00\x40\x22\x22\x00\x00")
    mov_eax(16); mov_edi(0x40002000); int80()
    mov_eax(12); mov_edi(0x40000100); mov_esi(0x40003FF0); int80()
    code.extend(b"\x85\xc0")
    js_pos = len(code); code.extend(b"\x0f\x88\x00\x00\x00\x00")
    code.extend(b"\x41\x89\xc4")
    mov_eax(15); code.extend(b"\x44\x89\xe7"); int80()
    code.extend(b"\x64\x48\x8b\x04\x25\x00\x00\x00\x00")
    code.extend(b"\x48\x3d\x11\x11\x00\x00")
    jne1 = len(code); code.extend(b"\x0f\x85\x00\x00\x00\x00")
    mov_ebx(0x40002020); code.extend(b"\x83\x3b\x01")
    jne2 = len(code); code.extend(b"\x0f\x85\x00\x00\x00\x00")
    mov_eax(1); mov_edi(0x40001000); mov_esi(len(msg)); int80()
    mov_eax(4); code.extend(b"\x31\xff"); int80()
    fail = len(code)
    mov_eax(4); mov_edi(1); int80(); code.extend(b"\xeb\xfe")
    struct.pack_into("<i", code, js_pos + 2, fail - (js_pos + 6))
    struct.pack_into("<i", code, jne1 + 2, fail - (jne1 + 6))
    struct.pack_into("<i", code, jne2 + 2, fail - (jne2 + 6))
    code.extend(b"\x90" * (0x100 - len(code)))
    mov_eax(16); mov_edi(0x40002010); int80()
    code.extend(b"\x64\x48\x8b\x04\x25\x00\x00\x00\x00")
    code.extend(b"\x48\x3d\x22\x22\x00\x00")
    jne_t = len(code); code.extend(b"\x0f\x85\x00\x00\x00\x00")
    mov_ebx(0x40002020); code.extend(b"\xc7\x03\x01\x00\x00\x00")
    mov_eax(4); code.extend(b"\x31\xff"); int80(); code.extend(b"\xeb\xfe")
    t_fail = len(code)
    mov_eax(4); mov_edi(2); int80(); code.extend(b"\xeb\xfe")
    struct.pack_into("<i", code, jne_t + 2, t_fail - (jne_t + 6))
    segs = [
        (PF_R | PF_X, 0x40000000, bytes(code), len(code)),
        (PF_R, 0x40001000, msg, len(msg)),
        (PF_R | PF_W, 0x40002000, b"", 0x2000),
    ]
    phnum = len(segs)
    cur = 64 + 56 * phnum
    phdrs, payload = [], bytearray()
    for flags, vaddr, content, memsz in segs:
        filesz = len(content)
        off = cur if filesz > 0 else 0
        phdrs.append((PT_LOAD, flags, off, vaddr, vaddr, filesz, memsz, 1))
        if filesz > 0:
            payload += content
            cur += filesz
    e_ident = ELF_MAGIC + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, ET_EXEC, EM_X86_64, 1, 0x40000000, 64, 0, 0, 64, 56, phnum, 0, 0, 0
    )
    ph = b"".join(struct.pack("<IIQQQQQQ", *p) for p in phdrs)
    return ehdr + ph + bytes(payload)


def fmt_rust_array(name: str, data: bytes, comment: str) -> str:
    lines = [f"/// {comment}", f"pub const {name}: &[u8] = &["]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("];\n")
    return "\n".join(lines)


def main():
    # 1. hello.elf (int 0x80)
    msg_hello = b"Hello from Ring3 ELF (int 0x80)!\n"
    hello_code = assemble_flat(f"""
        mov eax, 2          # SYS_GETPID
        int 0x80
        test rax, rax
        jz fail
        mov eax, 1          # SYS_WRITE
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_hello)}
        int 0x80
        mov eax, 4          # SYS_EXIT
        xor edi, edi
        int 0x80
    fail:
        mov eax, 4
        mov edi, 1
        int 0x80
        jmp fail
    """)
    hello_elf = build_elf64(hello_code, msg_hello)

    # 2. fast.elf (SYSCALL/SYSRET + SYS_BRK + W^X MMAP check)
    msg_fast1 = b"Fast SYSCALL/SYSRET OK!\n"
    msg_fast2 = b"BRK+MMAP+WX OK!\n"
    fast_code = assemble_flat(f"""
        # SYS_GETPID via syscall
        mov eax, 2
        syscall
        test rax, rax
        jz fail_exit
        # SYS_WRITE banner
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_fast1)}
        syscall
        # SYS_BRK grow heap by 1 page
        mov eax, 6
        mov rdi, 0x40201000
        syscall
        mov rcx, 0x40201000
        cmp rax, rcx
        jne fail_exit
        mov rbx, 0x40200000
        mov dword ptr [rbx], 0xCAFEBABE
        cmp dword ptr [rbx], 0xCAFEBABE
        jne fail_exit
        # SYS_MMAP with PROT_WRITE | PROT_EXEC (6) MUST FAIL (-4)
        mov eax, 7
        xor edi, edi
        mov esi, 4096
        mov edx, 6
        syscall
        cmp rax, -4
        jne fail_exit
        # SYS_MMAP with PROT_READ | PROT_WRITE (3) MUST SUCCEED
        mov eax, 7
        xor edi, edi
        mov esi, 4096
        mov edx, 3
        syscall
        test rax, rax
        js fail_exit
        mov byte ptr [rax], 0x42
        cmp byte ptr [rax], 0x42
        jne fail_exit
        # SYS_MUNMAP
        mov rdi, rax
        mov eax, 11
        mov esi, 4096
        syscall
        # SYS_WRITE confirmation
        mov eax, 1
        mov rdi, {USER_RODATA_VA + len(msg_fast1)}
        mov rsi, {len(msg_fast2)}
        syscall
        mov eax, 4
        xor edi, edi
        syscall
    fail_exit:
        mov eax, 4
        mov edi, 9
        syscall
        jmp fail_exit
    """)
    fast_elf = build_elf64(fast_code, msg_fast1 + msg_fast2)

    # 3. ipc_tx.elf (sends message on channel 0 via SYS_IPC_SEND)
    msg_ipc = b"IPC_PING_FROM_RING3"
    msg_tx_done = b"IPC_TX done\n"
    ipc_tx_code = assemble_flat(f"""
        mov eax, 8          # SYS_IPC_SEND
        xor edi, edi        # channel 0
        mov rsi, {USER_RODATA_VA}
        mov rdx, {len(msg_ipc)}
        syscall
        cmp rax, {len(msg_ipc)}
        jne fail_tx
        mov eax, 3          # SYS_YIELD
        syscall
        mov eax, 1          # SYS_WRITE
        mov rdi, {USER_RODATA_VA + len(msg_ipc)}
        mov rsi, {len(msg_tx_done)}
        syscall
        mov eax, 4          # SYS_EXIT(0)
        xor edi, edi
        syscall
    fail_tx:
        mov eax, 4
        mov edi, 2
        syscall
        jmp fail_tx
    """)
    ipc_tx_elf = build_elf64(ipc_tx_code, msg_ipc + msg_tx_done)

    # 4. ipc_rx.elf (receives from channel 0 into RW buffer and prints it)
    msg_rx_prefix = b"IPC_RX got: "
    msg_nl = b"\n"
    ipc_rx_code = assemble_flat(f"""
        mov r12, 32         # max retries
    retry:
        mov eax, 9          # SYS_IPC_RECV
        xor edi, edi        # channel 0
        mov rsi, {USER_DATA_VA}
        mov rdx, 64
        syscall
        test rax, rax
        jg got_msg
        dec r12
        jz fail_rx
        mov eax, 3          # SYS_YIELD
        syscall
        jmp retry
    got_msg:
        mov r13, rax        # save received len
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_rx_prefix)}
        syscall
        mov eax, 1
        mov rdi, {USER_DATA_VA}
        mov rsi, r13
        syscall
        mov eax, 1
        mov rdi, {USER_RODATA_VA + len(msg_rx_prefix)}
        mov rsi, 1
        syscall
        mov eax, 4
        xor edi, edi
        syscall
    fail_rx:
        mov eax, 4
        mov edi, 3
        syscall
        jmp fail_rx
    """)
    ipc_rx_elf = build_elf64(ipc_rx_code, msg_rx_prefix + msg_nl, with_rw_data=True)

    # 5. fault_pf.elf (triggers Ring 3 #PF writing unmapped address)
    msg_pf = b"Ring3 triggering #PF...\n"
    pf_code = assemble_flat(f"""
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_pf)}
        syscall
        mov rax, 0x50000000
        mov qword ptr [rax], 0xDEAD
        mov eax, 4
        mov edi, 99
        syscall
    """)
    fault_pf_elf = build_elf64(pf_code, msg_pf)

    # 6. fault_gp.elf (triggers Ring 3 #GP executing privileged cli)
    msg_gp = b"Ring3 triggering #GP...\n"
    gp_code = assemble_flat(f"""
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_gp)}
        syscall
        cli
        mov eax, 4
        mov edi, 99
        syscall
    """)
    fault_gp_elf = build_elf64(gp_code, msg_gp)

    # 7. sandbox.elf (spawned with CAPS_SANDBOX_USER; verifies SYS_MMAP denied)
    msg_sb_ok = b"SANDBOX CAP_DENY OK\n"
    sb_code = assemble_flat(f"""
        mov eax, 7          # SYS_MMAP (denied by CAPS_SANDBOX_USER)
        xor edi, edi
        mov esi, 4096
        mov edx, 3
        syscall
        cmp rax, -4         # PermissionDenied
        jne sb_fail
        mov eax, 1          # SYS_WRITE (allowed)
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_sb_ok)}
        syscall
        mov eax, 4          # SYS_EXIT(0) (allowed)
        xor edi, edi
        syscall
    sb_fail:
        mov eax, 4
        mov edi, 7
        syscall
        jmp sb_fail
    """)
    sandbox_elf = build_elf64(sb_code, msg_sb_ok)

    # 10. pie.elf (ET_DYN position-independent executable; kernel picks a random load base)
    pie_elf = build_pie_elf()

    # 11. thread.elf (SYS_CLONE thread test sharing a counter in RW BSS)
    thread_elf = build_thread_elf()

    # 12. signal.elf (SYS_KILL self-signal test)
    signal_elf = build_signal_elf()

    # 13. futex.elf (SYS_CLONE + SYS_FUTEX wait/wake + SYS_WAITPID join test)
    futex_elf = build_futex_elf()

    # 14. tls.elf (per-thread TLS IA32_FS_BASE isolation test)
    tls_elf = build_tls_elf()

    # 15. sighandler.elf (user-space signal handler + SYS_SIGPROCMASK + SYS_SIGRETURN)
    sighandler_elf = build_sighandler_elf()

    # 8. iso_a.elf (writes secret to 0x4000_2000, yields repeatedly, verifies it stayed intact)
    msg_iso_a_ok = b"ISO_A_INTACT\n"
    iso_a_code = assemble_flat(f"""
        mov r14, {USER_DATA_VA}
        mov r15, 0x1337C0DEDEADBEEF
        mov [r14], r15
        mov r12, 12
    loop_a:
        mov eax, 3          # SYS_YIELD
        syscall
        dec r12
        jnz loop_a
        cmp [r14], r15
        jne iso_a_fail
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_iso_a_ok)}
        syscall
        mov eax, 4
        xor edi, edi
        syscall
    iso_a_fail:
        mov eax, 4
        mov edi, 42
        syscall
        jmp iso_a_fail
    """)
    iso_a_elf = build_elf64(iso_a_code, msg_iso_a_ok, with_rw_data=True)

    # 9. iso_b.elf (uses SAME virtual address 0x4000_2000; verifies it never sees iso_a's secret)
    msg_iso_b_ok = b"ISO_B_ISOLATED\n"
    iso_b_code = assemble_flat(f"""
        mov r14, {USER_DATA_VA}
        mov r13, 0x1337C0DEDEADBEEF
        cmp [r14], r13
        je iso_b_fail
        mov r15, 0xAAAABBBBCCCCDDDD
        mov [r14], r15
        mov eax, 3          # SYS_YIELD
        syscall
        cmp [r14], r15
        jne iso_b_fail
        mov eax, 1
        mov rdi, {USER_RODATA_VA}
        mov rsi, {len(msg_iso_b_ok)}
        syscall
        mov eax, 4
        xor edi, edi
        syscall
    iso_b_fail:
        mov eax, 4
        mov edi, 43
        syscall
        jmp iso_b_fail
    """)
    iso_b_elf = build_elf64(iso_b_code, msg_iso_b_ok, with_rw_data=True)

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rust_app_path = os.path.join(
        repo_root, "userland", "rust_app", "target", "x86_64-rust_os", "release", "rust_app"
    )
    if not os.path.exists(rust_app_path):
        raise FileNotFoundError(f"Missing compiled rust_app ELF64 at {rust_app_path}")
    with open(rust_app_path, "rb") as f:
        rust_app_elf = f.read()
    net_app_path = os.path.join(
        repo_root, "userland", "net_app", "target", "x86_64-rust_os", "release", "net_app"
    )
    if os.path.exists(net_app_path):
        with open(net_app_path, "rb") as f:
            net_app_elf = f.read()
    else:
        net_app_elf = b""
    fs_app_path = os.path.join(
        repo_root, "userland", "fs_app", "target", "x86_64-rust_os", "release", "fs_app"
    )
    if os.path.exists(fs_app_path):
        with open(fs_app_path, "rb") as f:
            fs_app_elf = f.read()
    else:
        fs_app_elf = b""
    tcp_app_path = os.path.join(
        repo_root, "userland", "tcp_app", "target", "x86_64-rust_os", "release", "tcp_app"
    )
    if os.path.exists(tcp_app_path):
        with open(tcp_app_path, "rb") as f:
            tcp_app_elf = f.read()
    else:
        tcp_app_elf = b""
    perm_app_path = os.path.join(
        repo_root, "userland", "perm_app", "target", "x86_64-rust_os", "release", "perm_app"
    )
    if os.path.exists(perm_app_path):
        with open(perm_app_path, "rb") as f:
            perm_app_elf = f.read()
    else:
        perm_app_elf = b""
    login_app_path = os.path.join(
        repo_root, "userland", "login_app", "target", "x86_64-rust_os", "release", "login_app"
    )
    if os.path.exists(login_app_path):
        with open(login_app_path, "rb") as f:
            login_app_elf = f.read()
    else:
        login_app_elf = b""
    spawn_app_path = os.path.join(
        repo_root, "userland", "spawn_app", "target", "x86_64-rust_os", "release", "spawn_app"
    )
    if os.path.exists(spawn_app_path):
        with open(spawn_app_path, "rb") as f:
            spawn_app_elf = f.read()
    else:
        spawn_app_elf = b""
    tcpretrans_app_path = os.path.join(
        repo_root, "userland", "tcpretrans_app", "target", "x86_64-rust_os", "release", "tcpretrans_app"
    )
    if os.path.exists(tcpretrans_app_path):
        with open(tcpretrans_app_path, "rb") as f:
            tcpretrans_app_elf = f.read()
    else:
        tcpretrans_app_elf = b""
    canary_app_path = os.path.join(
        repo_root, "userland", "canary_app", "target", "x86_64-rust_os", "release", "canary_app"
    )
    if os.path.exists(canary_app_path):
        with open(canary_app_path, "rb") as f:
            canary_app_elf = f.read()
    else:
        canary_app_elf = b""

    out = [
        "//! Embedded static x86_64 ELF64 initrd images generated by `scripts/build_initrd.py`.",
        "//! Every image uses page-aligned strict W^X PT_LOAD segments (RX code, RO rodata, optional RW data).\n",
        fmt_rust_array("ELF_HELLO", hello_elf, "hello.elf: Ring 3 int 0x80 GETPID + WRITE + EXIT"),
        fmt_rust_array("ELF_FAST", fast_elf, "fast.elf: Ring 3 SYSCALL/SYSRET + BRK + MMAP + W^X test"),
        fmt_rust_array("ELF_RUST_APP", rust_app_elf, "rust_app.elf: Real Rust no_std Ring 3 ELF64 program"),
        fmt_rust_array("ELF_ISO_A", iso_a_elf, "iso_a.elf: CR3 isolation writer/verifier at 0x4000_2000"),
        fmt_rust_array("ELF_ISO_B", iso_b_elf, "iso_b.elf: CR3 isolation peer at 0x4000_2000"),
        fmt_rust_array("ELF_IPC_TX", ipc_tx_elf, "ipc_tx.elf: Ring 3 IPC sender on channel 0"),
        fmt_rust_array("ELF_IPC_RX", ipc_rx_elf, "ipc_rx.elf: Ring 3 IPC receiver on channel 0"),
        fmt_rust_array("ELF_FAULT_PF", fault_pf_elf, "fault_pf.elf: Intentional Ring 3 #PF isolation test"),
        fmt_rust_array("ELF_FAULT_GP", fault_gp_elf, "fault_gp.elf: Intentional Ring 3 #GP isolation test"),
        fmt_rust_array("ELF_SANDBOX", sandbox_elf, "sandbox.elf: Restricted capability allowlist test"),
        fmt_rust_array("ELF_PIE", pie_elf, "pie.elf: ET_DYN position-independent Ring 3 ELF64 (randomized load base)"),
        fmt_rust_array("ELF_THREAD", thread_elf, "thread.elf: Ring 3 SYS_CLONE thread test (shared counter)"),
        fmt_rust_array("ELF_SIGNAL", signal_elf, "signal.elf: Ring 3 SYS_KILL self-signal (SIGTERM default terminate)"),
        fmt_rust_array("ELF_FUTEX", futex_elf, "futex.elf: Ring 3 futex wait/wake + SYS_WAITPID join test"),
        fmt_rust_array("ELF_TLS", tls_elf, "tls.elf: Ring 3 per-thread TLS (IA32_FS_BASE) isolation test"),
        fmt_rust_array("ELF_SIGHANDLER", sighandler_elf, "sighandler.elf: Ring 3 user signal handler + SIGPROCMASK + SIGRETURN"),
        fmt_rust_array("ELF_NET_APP", net_app_elf, "net_app.elf: Ring 3 UDP loopback echo + NET_INFO + DNS test (rustos-sdk)"),
        fmt_rust_array("ELF_FS_APP", fs_app_elf, "fs_app.elf: Ring 3 VFS fd test (open/write/close/read/EOF/size via rustos-sdk)"),
        fmt_rust_array("ELF_TCP_APP", tcp_app_elf, "tcp_app.elf: Ring 3 TCP echo test (connect/send/recv/close via rustos-sdk)"),
        fmt_rust_array("ELF_PERM_APP", perm_app_elf, "perm_app.elf: Ring 3 credentials/permissions/symlink test (rustos-sdk)"),
        fmt_rust_array("ELF_LOGIN_APP", login_app_elf, "login_app.elf: Ring 3 user account login test (rustos-sdk)"),
        fmt_rust_array("ELF_SPAWN_APP", spawn_app_elf, "spawn_app.elf: Ring 3 process spawn / detached threads / kernel stacks test (rustos-sdk)"),
        fmt_rust_array("ELF_TCPRETRANS_APP", tcpretrans_app_elf, "tcpretrans_app.elf: Ring 3 TCP retransmission recovery test over lossy loopback (rustos-sdk)"),
        fmt_rust_array("ELF_CANARY_APP", canary_app_elf, "canary_app.elf: Ring 3 stack-canary overflow test (rustos-sdk, -Z stack-protector=strong)"),
        """/// Looks up an embedded ELF64 image by name in the ramdisk table.
pub fn lookup(name: &str) -> Option<(&'static str, &'static [u8])> {
    match name {
        "hello" => Some(("hello.elf", ELF_HELLO)),
        "fast" => Some(("fast.elf", ELF_FAST)),
        "rust_app" => Some(("rust_app.elf", ELF_RUST_APP)),
        "iso_a" => Some(("iso_a.elf", ELF_ISO_A)),
        "iso_b" => Some(("iso_b.elf", ELF_ISO_B)),
        "ipc_tx" => Some(("ipc_tx.elf", ELF_IPC_TX)),
        "ipc_rx" => Some(("ipc_rx.elf", ELF_IPC_RX)),
        "fault_pf" => Some(("fault_pf.elf", ELF_FAULT_PF)),
        "fault_gp" => Some(("fault_gp.elf", ELF_FAULT_GP)),
        "sandbox" => Some(("sandbox.elf", ELF_SANDBOX)),
        "pie" => Some(("pie.elf", ELF_PIE)),
        "thread" => Some(("thread.elf", ELF_THREAD)),
        "signal" => Some(("signal.elf", ELF_SIGNAL)),
        "futex" => Some(("futex.elf", ELF_FUTEX)),
        "tls" => Some(("tls.elf", ELF_TLS)),
        "sighandler" => Some(("sighandler.elf", ELF_SIGHANDLER)),
        "net_app" => Some(("net_app.elf", ELF_NET_APP)),
        "fs_app" => Some(("fs_app.elf", ELF_FS_APP)),
        "tcp_app" => Some(("tcp_app.elf", ELF_TCP_APP)),
        "perm_app" => Some(("perm_app.elf", ELF_PERM_APP)),
        "login_app" => Some(("login_app.elf", ELF_LOGIN_APP)),
        "spawn_app" => Some(("spawn_app.elf", ELF_SPAWN_APP)),
        "tcpretrans_app" => Some(("tcpretrans_app.elf", ELF_TCPRETRANS_APP)),
        "canary_app" => Some(("canary_app.elf", ELF_CANARY_APP)),
        _ => None,
    }
}

/// Names of all available embedded ELF64 programs.
pub const PROGRAM_NAMES: &[&str] = &[
    "hello",
    "fast",
    "rust_app",
    "iso_a",
    "iso_b",
    "ipc_tx",
    "ipc_rx",
    "fault_pf",
    "fault_gp",
    "sandbox",
    "pie",
    "thread",
    "signal",
    "futex",
    "tls",
    "sighandler",
    "net_app",
    "fs_app",
    "tcp_app",
    "perm_app",
    "login_app",
    "spawn_app",
    "tcpretrans_app",
    "canary_app",
];
""",
    ]

    target = os.path.join(repo_root, "src", "initrd.rs")
    with open(target, "w") as f:
        f.write("\n".join(out))
    total = sum(len(x) for x in [hello_elf, fast_elf, rust_app_elf, iso_a_elf, iso_b_elf, ipc_tx_elf, ipc_rx_elf, fault_pf_elf, fault_gp_elf, sandbox_elf])
    print(f"Generated {target} ({total} bytes total ELF payload)")


if __name__ == "__main__":
    main()
