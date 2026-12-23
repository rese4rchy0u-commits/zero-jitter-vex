/* STM32U585 (Arduino Uno Q, ARM Cortex-M33 r0p4) bare-metal linker script.
 *
 * Placed safely in blank Bank 2 Flash (0x081E0000, 128 KB) so stock Arduino/Zephyr
 * Bank 1 Flash (0x08000000..0x081DFFFF) remains 100% untouched.
 *
 * ARMv8-M PMSAv8 MPU Memory Layout:
 *   FLASH_BANK2  : 0x081E0000 - 0x081FFFFF (128 KB, Region 0: RO+X all)
 *   CORE_SRAM    : 0x20000000 - 0x20007FFF ( 32 KB, Region 1: Priv RW, XN=1)
 *   CORE_SECRET  : 0x20008000 - 0x20008FFF (  4 KB, Region 2: Priv RW, Unpriv NO ACCESS, XN=1)
 *   SANDBOX_SRAM : 0x20020000 - 0x2002FFFF ( 64 KB, Region 3: Priv+Unpriv RW, XN=1)
 *   MAILBOX_SRAM : 0x20040000 - 0x2005FFFF (128 KB, Priv RW telemetry dump read via SWD)
 */

ENTRY(Reset_Handler)

MEMORY
{
    FLASH_BANK2  (rx)  : ORIGIN = 0x081E0000, LENGTH = 128K
    CORE_SRAM    (rw)  : ORIGIN = 0x20000000, LENGTH = 32K
    CORE_SECRET  (rw)  : ORIGIN = 0x20008000, LENGTH = 4K
    SANDBOX_SRAM (rw)  : ORIGIN = 0x20020000, LENGTH = 64K
    MAILBOX_SRAM (rw)  : ORIGIN = 0x20040000, LENGTH = 128K
}

_estack = ORIGIN(CORE_SRAM) + LENGTH(CORE_SRAM);
_sandbox_stack_top = ORIGIN(SANDBOX_SRAM) + LENGTH(SANDBOX_SRAM);

SECTIONS
{
    .isr_vector : ALIGN(256)
    {
        KEEP(*(.isr_vector))
    } > FLASH_BANK2

    .text : ALIGN(4)
    {
        *(.text*)
        *(.rodata*)
    } > FLASH_BANK2

    _sidata = LOADADDR(.data);

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data*)
        _edata = .;
    } > CORE_SRAM AT > FLASH_BANK2

    .bss (NOLOAD) : ALIGN(4)
    {
        _sbss = .;
        *(.bss*)
        *(COMMON)
        _ebss = .;
    } > CORE_SRAM

    .core_secret (NOLOAD) : ALIGN(4096)
    {
        _score_secret = .;
        KEEP(*(.core_secret*))
        _ecore_secret = .;
    } > CORE_SECRET

    .sandbox_arena (NOLOAD) : ALIGN(65536)
    {
        _ssandbox = .;
        KEEP(*(.sandbox_arena*))
        _esandbox = .;
    } > SANDBOX_SRAM

    .telemetry_mailbox (NOLOAD) : ALIGN(4096)
    {
        _smailbox = .;
        KEEP(*(.telemetry_mailbox*))
        _emailbox = .;
    } > MAILBOX_SRAM
}
