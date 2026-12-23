/* Bare-metal ARM Cortex-M3 (mps2-an385) startup, UART0, semihosting, MPU & SVC/MemManage handlers. */

#include <stddef.h>
#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;
extern uint32_t _sandbox_stack_top;

int main(void);

/* ARMv7-M System Control Block (SCB) & MPU MMIO registers */
#define SCB_SHCSR  (*(volatile uint32_t *)0xE000ED24u)
#define SCB_CFSR   (*(volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR   (*(volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR  (*(volatile uint32_t *)0xE000ED34u)

#define MPU_TYPE   (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL   (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR    (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR   (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RASR   (*(volatile uint32_t *)0xE000EDA0u)

/* CMSDK APB UART0 on QEMU mps2-an385 */
#define UART0_DATA  (*(volatile uint32_t *)0x40004000u)
#define UART0_STATE (*(volatile uint32_t *)0x40004004u)
#define UART0_CTRL  (*(volatile uint32_t *)0x40004008u)
#define UART0_BAUD  (*(volatile uint32_t *)0x40004010u)

/* Sandbox recovery state saved in Privileged Core SRAM */
volatile uint32_t g_core_saved_msp = 0;
volatile uint32_t g_core_return_pc = 0;
volatile uint32_t g_memmanage_count = 0;
volatile uint32_t g_last_cfsr = 0;
volatile uint32_t g_last_mmfar = 0;
volatile uint32_t g_svc_count = 0;

/* Dedicated privileged handler stack so C handlers never overlap g_core_saved_msp - 32 */
__attribute__((aligned(8)))
static uint32_t g_handler_stack[256];
uint32_t * const g_handler_stack_top = &g_handler_stack[256];

void uart0_init(void) {
    UART0_BAUD = 16u;
    UART0_CTRL = 0x01u; /* TX enable */
}

void uart0_putc(char c) {
    while (UART0_STATE & 0x01u) {
        /* wait while TX buffer full */
    }
    UART0_DATA = (uint32_t)(uint8_t)c;
}

void uart0_puts(const char *s) {
    while (*s) {
        uart0_putc(*s++);
    }
}

void uart0_put_u32(uint32_t val) {
    char buf[12];
    int i = 0;
    if (val == 0u) {
        uart0_putc('0');
        return;
    }
    while (val > 0u) {
        buf[i++] = (char)('0' + (val % 10u));
        val /= 10u;
    }
    while (i > 0) {
        uart0_putc(buf[--i]);
    }
}

void uart0_put_hex32(uint32_t val) {
    static const char hex[] = "0123456789abcdef";
    uart0_puts("0x");
    for (int shift = 28; shift >= 0; shift -= 4) {
        uart0_putc(hex[(val >> shift) & 0xFu]);
    }
}

/* ARM semihosting v2 clean QEMU shutdown (SYS_EXIT_EXTENDED = 0x20, ADP_Stopped_ApplicationExit = 0x20026) */
void qemu_exit(int code) {
    volatile uint32_t params[2];
    params[0] = 0x20026u;
    params[1] = (uint32_t)code;
    register uint32_t r0 __asm__("r0") = 0x20u; /* SYS_EXIT_EXTENDED */
    register uint32_t r1 __asm__("r1") = (uint32_t)params;
    __asm__ volatile("bkpt #0xAB" :: "r"(r0), "r"(r1) : "memory");
    for (;;) {
        __asm__ volatile("wfi");
    }
}

/* Bare-metal libc primitives needed by MbedTLS sha256.c */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n--) {
        *d++ = (uint8_t)c;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (n--) {
        if (*pa != *pb) {
            return (int)*pa - (int)*pb;
        }
        pa++;
        pb++;
    }
    return 0;
}

/* Build a clean Cortex-M3 exception return frame on the saved privileged MSP. */
static uint32_t *prepare_core_return_frame(uint32_t retval) {
    /* Lock down Sandbox Arena (Region 3) before returning to trusted core. */
    MPU_RNR = 3u;
    MPU_RASR = 0u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    /* Switch Thread mode privilege back to Privileged + MSP (CONTROL = 0). */
    __asm__ volatile("msr control, %0\n\tisb" :: "r"(0u) : "memory");

    uint32_t *frame = (uint32_t *)(g_core_saved_msp - 32u);
    frame[0] = retval;               /* r0 */
    frame[1] = 0u;                   /* r1 */
    frame[2] = 0u;                   /* r2 */
    frame[3] = 0u;                   /* r3 */
    frame[4] = 0u;                   /* r12 */
    frame[5] = 0u;                   /* lr */
    frame[6] = g_core_return_pc & ~1u; /* pc (bit 0 cleared per ARMv7-M stack frame) */
    frame[7] = 0x01000000u;          /* xPSR (Thumb bit T=1) */
    return frame;
}

uint32_t svc_handle_c(uint32_t *psp_frame) {
    g_svc_count++;
    uint32_t retval = psp_frame[0];
    return (uint32_t)prepare_core_return_frame(retval);
}

uint32_t memmanage_handle_c(void) {
    uint32_t cfsr = SCB_CFSR;
    uint32_t mmfar = SCB_MMFAR;
    g_last_cfsr = cfsr;
    g_last_mmfar = mmfar;
    g_memmanage_count++;
    /* Clear sticky fault status bits (write-1-to-clear) */
    SCB_CFSR = cfsr;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    return (uint32_t)prepare_core_return_frame(0xFFFFFFFFu);
}

__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "mrs r0, psp\n\t"
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "bl svc_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t" /* Return to Thread mode using MSP (Privileged) */
        "bx lr\n\t"
    );
}

__attribute__((naked)) void MemManage_Handler(void) {
    __asm__ volatile(
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "bl memmanage_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t" /* Recover to Privileged Thread mode on MSP */
        "bx lr\n\t"
    );
}

void HardFault_Handler(void) {
    uart0_puts("FATAL_HARDFAULT cfsr=");
    uart0_put_hex32(SCB_CFSR);
    uart0_puts(" hfsr=");
    uart0_put_hex32(SCB_HFSR);
    uart0_puts("\n");
    qemu_exit(2);
}

void BusFault_Handler(void) {
    uart0_puts("FATAL_BUSFAULT cfsr=");
    uart0_put_hex32(SCB_CFSR);
    uart0_puts("\n");
    qemu_exit(3);
}

void UsageFault_Handler(void) {
    uart0_puts("FATAL_USAGEFAULT cfsr=");
    uart0_put_hex32(SCB_CFSR);
    uart0_puts("\n");
    qemu_exit(4);
}

void Default_Handler(void) {
    for (;;) {
        __asm__ volatile("wfi");
    }
}

void Reset_Handler(void) {
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }
    dst = &_sbss;
    while (dst < &_ebss) {
        *dst++ = 0u;
    }

    /* Enable MemManage, BusFault, and UsageFault exceptions explicitly */
    SCB_SHCSR |= (1u << 16) | (1u << 17) | (1u << 18);
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    uart0_init();
    int rc = main();
    qemu_exit(rc);
}

/* Constant-instruction-path ARMv7-M MPU + Unprivileged Thread Mode trampoline.
 *
 * Arguments:
 *   r0 = sandboxed function pointer (Thumb)
 *   r1 = arg0 (pointer inside sandbox arena)
 *   r2 = arg1 (length or integer)
 *   r3 = arg2 (output pointer inside sandbox arena)
 *
 * Returns:
 *   r0 = return value of fn(arg0, arg1, arg2), or 0xFFFFFFFF if MemManage trapped.
 */
__attribute__((naked, noinline))
uint32_t mpu_sandbox_call(uint32_t (*fn)(void *, uint32_t, void *) __attribute__((unused)),
                          void *arg0 __attribute__((unused)),
                          uint32_t arg1 __attribute__((unused)),
                          void *arg2 __attribute__((unused))) {
    __asm__ volatile(
        "push {r4-r11, lr}\n\t"

        /* Save privileged MSP and return resume label in core SRAM */
        "ldr r4, =g_core_saved_msp\n\t"
        "mrs r5, msp\n\t"
        "str r5, [r4]\n\t"
        "ldr r4, =g_core_return_pc\n\t"
        "adr r5, 1f\n\t"
        "orr r5, r5, #1\n\t"
        "str r5, [r4]\n\t"

        /* Enable MPU Region 3: Sandbox Arena 0x20020000, 64KB, AP=011 (RW all), XN=1 */
        "ldr r4, =0xE000ED98\n\t" /* MPU_RNR */
        "movs r5, #3\n\t"
        "str r5, [r4]\n\t"
        "ldr r5, =0x20020000\n\t" /* MPU_RBAR */
        "str r5, [r4, #4]\n\t"
        "ldr r5, =0x1300001F\n\t" /* XN=1, AP=011 (RW/RW), SIZE=15 (64KB), EN=1 */
        "str r5, [r4, #8]\n\t"
        "dsb\n\t"
        "isb\n\t"

        /* Load sandbox PSP and drop to Unprivileged Thread Mode on PSP (CONTROL=3) */
        "ldr r4, =_sandbox_stack_top\n\t"
        "msr psp, r4\n\t"
        "mov r4, r0\n\t"          /* save fn in r4 */
        "mov r0, r1\n\t"          /* arg0 -> r0 */
        "mov r1, r2\n\t"          /* arg1 -> r1 */
        "mov r2, r3\n\t"          /* arg2 -> r2 */
        "movs r5, #3\n\t"         /* SPSEL=1, nPRIV=1 */
        "msr control, r5\n\t"
        "isb\n\t"

        /* Execute untrusted/sandboxed kernel in Unprivileged mode */
        "blx r4\n\t"

        /* Constant-instruction-count hardware return gate to privileged core */
        "svc #0\n\t"

        /* Privileged return resume point (restored by SVC_Handler or MemManage_Handler) */
        ".balign 4\n\t"
        "1:\n\t"
        "pop {r4-r11, pc}\n\t"
    );
}

__attribute__((section(".isr_vector"), used))
const uint32_t g_isr_vector[16] = {
    (uint32_t)&_estack,
    (uint32_t)Reset_Handler,
    (uint32_t)Default_Handler,     /* NMI */
    (uint32_t)HardFault_Handler,   /* HardFault */
    (uint32_t)MemManage_Handler,   /* MemManage (ARMv7-M MPU trap!) */
    (uint32_t)BusFault_Handler,    /* BusFault */
    (uint32_t)UsageFault_Handler,  /* UsageFault */
    0u, 0u, 0u, 0u,
    (uint32_t)SVC_Handler,         /* SVCall (privileged return gate) */
    (uint32_t)Default_Handler,     /* DebugMon */
    0u,
    (uint32_t)Default_Handler,     /* PendSV */
    (uint32_t)Default_Handler,     /* SysTick */
};
