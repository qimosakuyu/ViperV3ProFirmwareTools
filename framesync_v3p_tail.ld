MEMORY
{
    SLOT_T01   (rwx) : ORIGIN = 0x20022018, LENGTH = 832      /* Flash 0x17CF0..0x18030 */
    SLOT_T02   (rwx) : ORIGIN = 0x20022478, LENGTH = 800      /* Flash 0x18150..0x18470 */
    SLOT_T03   (rwx) : ORIGIN = 0x200228B8, LENGTH = 812      /* Flash 0x18590..0x188BC */
    SLOT_T04   (rwx) : ORIGIN = 0x20022D04, LENGTH = 810      /* Flash 0x189DC..0x18D06 */
    SLOT_T05   (rwx) : ORIGIN = 0x20023168, LENGTH = 784      /* Flash 0x18E40..0x19150 */
    TAIL_FLASH (rx)  : ORIGIN = 0x0002A000, LENGTH = 0x060000 /* Blank Flash 0x2A000..0x89FFF (384 KB, below 0x8A000 NVM) */
}

SECTIONS
{
    .text.hot : ALIGN(4)
    {
        KEEP(*(.text.hot.entry))
        KEEP(*(.text.hot))
    } > SLOT_T01

    .text.cmd : ALIGN(4)
    {
        KEEP(*(.text.cmd.entry))
        KEEP(*(.text.cmd))
    } > SLOT_T02

    .text.spi : ALIGN(4)
    {
        KEEP(*(.text.spi))
    } > SLOT_T03

    .text.pll : ALIGN(4)
    {
        KEEP(*(.text.pll))
    } > SLOT_T04

    .text.aux : ALIGN(4)
    {
        KEEP(*(.text.aux))
    } > SLOT_T05

    .text.wl_tail : ALIGN(4)
    {
        KEEP(*(.text.wl.entry))
        KEEP(*(.text.wl))
        . = ALIGN(4);
        KEEP(*(.text.wlcmd.entry))
        KEEP(*(.text.wlcmd))
    } > TAIL_FLASH

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.attributes*)
        *(.comment*)
    }
}
