ENTRY(_start)

SECTIONS
{
    . = 0x40000000;
    .text ALIGN(0x1000) : {
        *(.text._start)
        *(.text .text.*)
    } :text

    . = 0x40001000;
    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    } :rodata

    . = 0x40002000;
    .data ALIGN(0x1000) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(0x1000) : {
        *(.bss .bss.*)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}

PHDRS
{
    text PT_LOAD FLAGS(5);   /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data PT_LOAD FLAGS(6);   /* PF_R | PF_W */
}
