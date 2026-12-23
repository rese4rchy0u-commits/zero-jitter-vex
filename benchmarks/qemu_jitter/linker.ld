/* ARM Cortex-M3 (QEMU mps2-an385) linker script with MPU-aligned isolation domains.
 *
 * Memory map (mps2-an385):
 *   FLASH        : 0x00000000 - 0x0003FFFF (256 KB, MPU Region 0: RO+X all)
 *   CORE_SRAM    : 0x20000000 - 0x20007FFF ( 32 KB, privileged core .data/.bss/MSP)
 *   CORE_SECRET  : 0x20008000 - 0x20008FFF (  4 KB, MPU Region 2: Priv RW, Unpriv NO ACCESS)
 *   SANDBOX_SRAM : 0x20020000 - 0x2002FFFF ( 64 KB, MPU Region 3: Priv+Unpriv RW, XN=1)
 */

ENTRY(Reset_Handler)

MEMORY
{
    FLASH        (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    CORE_SRAM    (rwx) : ORIGIN = 0x20000000, LENGTH = 32K
    CORE_SECRET  (rw)  : ORIGIN = 0x20008000, LENGTH = 4K
    SANDBOX_SRAM (rw)  : ORIGIN = 0x20020000, LENGTH = 64K
}

_estack = ORIGIN(CORE_SRAM) + LENGTH(CORE_SRAM);
_sandbox_stack_top = ORIGIN(SANDBOX_SRAM) + LENGTH(SANDBOX_SRAM);

SECTIONS
{
    .isr_vector : ALIGN(256)
    {
        KEEP(*(.isr_vector))
    } > FLASH

    .text : ALIGN(4)
    {
        *(.text*)
        *(.rodata*)
    } > FLASH

    _sidata = LOADADDR(.data);

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data*)
        _edata = .;
    } > CORE_SRAM AT > FLASH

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
}
