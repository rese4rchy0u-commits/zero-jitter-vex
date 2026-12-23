/* Bare-metal STM32U585 (ARMv8-M Cortex-M33 r0p4) startup, PMSAv8 MPU trampoline,
 * and SVC / MemManage exception recovery handlers.
 */

#include <stddef.h>
#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;
extern uint32_t _sandbox_stack_top;

int main(void);

/* ARMv8-M SCB & PMSAv8 MPU MMIO registers */
#define SCB_VTOR   (*(volatile uint32_t *)0xE000ED08u)
#define SCB_SHCSR  (*(volatile uint32_t *)0xE000ED24u)
#define SCB_CFSR   (*(volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR   (*(volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR  (*(volatile uint32_t *)0xE000ED34u)

#define MPU_TYPE   (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL   (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR    (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR   (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RLAR   (*(volatile uint32_t *)0xE000EDA0u)
#define MPU_MAIR0  (*(volatile uint32_t *)0xE000EDC0u)

/* Sandbox recovery state in Privileged Core SRAM */
volatile uint32_t g_core_saved_msp = 0;
volatile uint32_t g_core_return_pc = 0;
volatile uint32_t g_memmanage_count = 0;
volatile uint32_t g_last_cfsr = 0;
volatile uint32_t g_last_mmfar = 0;
volatile uint32_t g_svc_count = 0;
volatile uint32_t g_fatal_fault = 0;

/* Dedicated privileged handler stack so C handlers never overlap g_core_saved_msp - 32 */
__attribute__((aligned(8)))
static uint32_t g_handler_stack[256];
uint32_t * const g_handler_stack_top = &g_handler_stack[256];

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

/* Build clean ARMv8-M exception return frame on saved privileged MSP */
static uint32_t *prepare_core_return_frame(uint32_t retval) {
    /* Disable PMSAv8 MPU Region 3 (Sandbox Arena) before returning to core */
    MPU_RNR = 3u;
    MPU_RLAR = 0u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    /* Restore Privileged Thread mode on MSP (CONTROL = 0) */
    __asm__ volatile("msr control, %0\n\tisb" :: "r"(0u) : "memory");

    uint32_t *frame = (uint32_t *)(g_core_saved_msp - 32u);
    frame[0] = retval;                  /* r0 */
    frame[1] = 0u;                      /* r1 */
    frame[2] = 0u;                      /* r2 */
    frame[3] = 0u;                      /* r3 */
    frame[4] = 0u;                      /* r12 */
    frame[5] = 0u;                      /* lr */
    frame[6] = g_core_return_pc & ~1u;  /* pc */
    frame[7] = 0x01000000u;             /* xPSR (Thumb bit T=1) */
    return frame;
}

uint32_t svc_handle_c(uint32_t *psp_frame) {
    g_svc_count++;
    return (uint32_t)prepare_core_return_frame(psp_frame[0]);
}

uint32_t memmanage_handle_c(void) {
    uint32_t cfsr = SCB_CFSR;
    uint32_t mmfar = SCB_MMFAR;
    g_last_cfsr = cfsr;
    g_last_mmfar = mmfar;
    g_memmanage_count++;
    SCB_CFSR = cfsr; /* write-1-to-clear */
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
        "ldr lr, =0xFFFFFFF9\n\t"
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
        "ldr lr, =0xFFFFFFF9\n\t"
        "bx lr\n\t"
    );
}

void HardFault_Handler(void) {
    g_fatal_fault = 0xDEAD0001u | (SCB_CFSR & 0xFFFFu);
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

void BusFault_Handler(void) {
    g_fatal_fault = 0xDEAD0002u;
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

void UsageFault_Handler(void) {
    g_fatal_fault = 0xDEAD0003u;
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

void Default_Handler(void) {
    for (;;) {
        __asm__ volatile("wfi");
    }
}

extern const uint32_t g_isr_vector[16];

void Reset_Handler(void) {
    /* Clear ARMv8-M stack limit registers & disable all external NVIC IRQs (keep PRIMASK=0 for SVC/MemManage!) */
    __asm__ volatile(
        "movs r0, #0\n\t"
        "msr msplim, r0\n\t"
        "msr psplim, r0\n\t"
        "cpsie i\n\t"
        ::: "r0", "memory"
    );
    volatile uint32_t *nvic_icer = (volatile uint32_t *)0xE000E180u;
    for (uint32_t i = 0u; i < 8u; i++) {
        nvic_icer[i] = 0xFFFFFFFFu;
    }
    /* Ensure SysTick IRQ is off */
    *(volatile uint32_t *)0xE000E010u = 0u;

    /* Point VTOR to our Bank 2 vector table at 0x081E0000 */
    SCB_VTOR = (uint32_t)&g_isr_vector[0];
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst++ = *src++;
    }
    dst = &_sbss;
    while (dst < &_ebss) {
        *dst++ = 0u;
    }

    /* Enable MemManage, BusFault, UsageFault exceptions explicitly */
    SCB_SHCSR |= (1u << 16) | (1u << 17) | (1u << 18);
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    (void)main();

    /* Clean software breakpoint for OpenOCD telemetry harvest */
    __asm__ volatile("dsb\n\tisb\n\tbkpt #0" ::: "memory");
    for (;;) {
        __asm__ volatile("wfi");
    }
}

/* Constant-instruction-path ARMv8-M PMSAv8 MPU + Unprivileged Thread Mode trampoline.
 *
 * Region 3 (Sandbox Arena 0x20020000..0x2002FFFF, 64 KB):
 *   RBAR = 0x20020000 | (AP=0b01 << 1) | (XN=1) = 0x20020003
 *   RLAR = 0x2002FFE0 | (AttrIndx=0 << 1) | (EN=1) = 0x2002FFE1
 */
__attribute__((naked, noinline))
uint32_t mpu_sandbox_call(uint32_t (*fn)(void *, uint32_t, void *) __attribute__((unused)),
                          void *arg0 __attribute__((unused)),
                          uint32_t arg1 __attribute__((unused)),
                          void *arg2 __attribute__((unused))) {
    __asm__ volatile(
        "push {r4-r11, lr}\n\t"

        /* Save privileged MSP and resume PC */
        "ldr r4, =g_core_saved_msp\n\t"
        "mrs r5, msp\n\t"
        "str r5, [r4]\n\t"
        "ldr r4, =g_core_return_pc\n\t"
        "adr r5, 1f\n\t"
        "orr r5, r5, #1\n\t"
        "str r5, [r4]\n\t"

        /* Program PMSAv8 MPU Region 3: Sandbox Arena RW all, XN=1 */
        "ldr r4, =0xE000ED98\n\t" /* MPU_RNR */
        "movs r5, #3\n\t"
        "str r5, [r4]\n\t"
        "ldr r5, =0x20020003\n\t" /* MPU_RBAR: base=0x20020000, SH=0, AP=01(RW/RW), XN=1 */
        "str r5, [r4, #4]\n\t"
        "ldr r5, =0x2002FFE1\n\t" /* MPU_RLAR: limit=0x2002FFE0, Attr0, EN=1 */
        "str r5, [r4, #8]\n\t"
        "dsb\n\t"
        "isb\n\t"

        /* Switch to Sandbox PSP and Unprivileged Thread Mode (CONTROL = 3) */
        "ldr r4, =_sandbox_stack_top\n\t"
        "msr psp, r4\n\t"
        "mov r4, r0\n\t"
        "mov r0, r1\n\t"
        "mov r1, r2\n\t"
        "mov r2, r3\n\t"
        "movs r5, #3\n\t"
        "msr control, r5\n\t"
        "isb\n\t"

        /* Execute sandboxed kernel in Unprivileged mode */
        "blx r4\n\t"

        /* Constant-instruction-count hardware return gate */
        "svc #0\n\t"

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
    (uint32_t)MemManage_Handler,   /* MemManage (ARMv8-M PMSAv8 MPU trap!) */
    (uint32_t)BusFault_Handler,    /* BusFault */
    (uint32_t)UsageFault_Handler,  /* UsageFault */
    0u, 0u, 0u, 0u,
    (uint32_t)SVC_Handler,         /* SVCall */
    (uint32_t)Default_Handler,     /* DebugMon */
    0u,
    (uint32_t)Default_Handler,     /* PendSV */
    (uint32_t)Default_Handler,     /* SysTick */
};
