/* Bare-metal STM32U585 (ARMv8-M Cortex-M33 r0p4) startup, hardened PMSAv8 MPU +
 * PSPLIM trampoline, and unified SVC / MemManage / BusFault / UsageFault / HardFault
 * exception recovery handlers.
 *
 * Security hardening:
 *   - Soft-float ABI (-mfloat-abi=soft) with FPU explicitly disabled (SCB->CPACR = 0),
 *     eliminating lazy FP stacking / FP register leakage.
 *   - Preemption-safe critical section (cpsid i ... cpsie i) around trampoline state
 *     and PMSAv8 MPU updates, restoring PRIMASK=0 immediately before unprivileged drop.
 *   - Defeats privileged PushStack PSP stack-pivot attacks from BOTH directions:
 *       (a) Sets hardware PSPLIM = 0x20020000 before dropping privilege (catches any
 *           below-arena pivot into Core SRAM/Core Secret via UsageFault STKOF).
 *       (b) Disables Regions 1 & 2 (Core SRAM & Core Secret -> RLAR=0) and clears
 *           MPU_CTRL.PRIVDEFENA=0 (MPU_CTRL=0x01) before dropping privilege, leaving
 *           Region 3 (Sandbox Arena 0x20020000..0x2002FFFF) as the ONLY writable
 *           memory in the entire 4 GB address space (catches above-arena pivots into
 *           Mailbox SRAM or privileged MMIO via MemManage MSTKERR / BusFault STKERR).
 *   - Scrubs r3, r5-r12 to zero on an O(1) constant path before blx r4.
 *   - Handler prologues restore MPU_CTRL=0x05 (ENABLE|PRIVDEFENA) in pure assembly
 *     before any RAM/stack access, then switch MSP to g_handler_stack_top.
 *   - SVC handler strictly bounds-checks PSP in [0x20020000, 0x2002FFE0] before deref.
 */

#include <stddef.h>
#include <stdint.h>

extern uint32_t _estack;
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;
extern uint32_t _sandbox_stack_top;

int main(void);

/* ARMv8-M SCB & PMSAv8 MPU MMIO registers */
#define SCB_VTOR   (*(volatile uint32_t *)0xE000ED08u)
#define SCB_SHPR1  (*(volatile uint32_t *)0xE000ED18u)
#define SCB_SHPR2  (*(volatile uint32_t *)0xE000ED1Cu)
#define SCB_SHCSR  (*(volatile uint32_t *)0xE000ED24u)
#define SCB_CFSR   (*(volatile uint32_t *)0xE000ED28u)
#define SCB_HFSR   (*(volatile uint32_t *)0xE000ED2Cu)
#define SCB_MMFAR  (*(volatile uint32_t *)0xE000ED34u)
#define SCB_BFAR   (*(volatile uint32_t *)0xE000ED38u)
#define SCB_CPACR  (*(volatile uint32_t *)0xE000ED88u)

#define MPU_TYPE   (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL   (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR    (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR   (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RLAR   (*(volatile uint32_t *)0xE000EDA0u)
#define MPU_MAIR0  (*(volatile uint32_t *)0xE000EDC0u)

#define SANDBOX_BASE_ADDR 0x20020000u
#define SANDBOX_FRAME_MAX 0x2002FFE0u /* psp + 32 <= 0x20030000 */

#define FAULT_KIND_MEMMANAGE  1u
#define FAULT_KIND_BUSFAULT   2u
#define FAULT_KIND_USAGEFAULT 3u
#define FAULT_KIND_HARDFAULT  4u

/* Sandbox recovery state in Privileged Core SRAM */
volatile uint32_t g_core_saved_msp = 0;
volatile uint32_t g_core_return_pc = 0;
volatile uint32_t g_in_sandbox = 0;
volatile uint32_t g_memmanage_count = 0;
volatile uint32_t g_busfault_count = 0;
volatile uint32_t g_usagefault_count = 0;
volatile uint32_t g_hardfault_count = 0;
volatile uint32_t g_fault_count = 0;
volatile uint32_t g_last_fault_kind = 0;
volatile uint32_t g_last_cfsr = 0;
volatile uint32_t g_last_mmfar = 0;
volatile uint32_t g_last_bfar = 0;
volatile uint32_t g_svc_count = 0;
volatile uint32_t g_fatal_fault = 0;

/* Dedicated privileged handler stack so C handlers never overlap g_core_saved_msp - 32 */
__attribute__((aligned(8)))
static uint32_t g_handler_stack[256];
uint32_t * const g_handler_stack_top = &g_handler_stack[256];

/* Bare-metal libc primitives needed by MbedTLS sha256.c and asn1parse.c */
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
    g_in_sandbox = 0u;

    /* Clear ARMv8-M PSPLIM before returning to trusted core */
    __asm__ volatile("msr psplim, %0" :: "r"(0u) : "memory");

    /* Restore Region 1 (Core SRAM, Priv RW, XN=1) and Region 2 (Core Secret, Priv RW, XN=1) */
    MPU_RNR = 1u;
    MPU_RBAR = 0x20000000u | (0u << 1) | 1u;
    MPU_RLAR = 0x20007FE0u | (0u << 1) | 1u;

    MPU_RNR = 2u;
    MPU_RBAR = 0x20008000u | (0u << 1) | 1u;
    MPU_RLAR = 0x20008FE0u | (0u << 1) | 1u;

    /* Disable PMSAv8 MPU Region 3 (Sandbox Arena) before returning to core */
    MPU_RNR = 3u;
    MPU_RLAR = 0u;
    MPU_CTRL = 0x05u; /* ENABLE=1, PRIVDEFENA=1 */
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

uint32_t svc_handle_c(uint32_t psp) {
    g_svc_count++;
    /* Defense-in-depth strict bounds check on PSP BEFORE dereferencing sandbox frame */
    if (psp < SANDBOX_BASE_ADDR || psp > SANDBOX_FRAME_MAX || (psp & 0x3u) != 0u) {
        return (uint32_t)prepare_core_return_frame(0xFFFFFFFFu);
    }
    uint32_t retval = ((const uint32_t *)psp)[0];
    return (uint32_t)prepare_core_return_frame(retval);
}

uint32_t fault_handle_c(uint32_t fault_kind) {
    uint32_t cfsr = SCB_CFSR;
    uint32_t mmfar = (cfsr & 0x00000080u) ? SCB_MMFAR : 0u;
    uint32_t bfar  = (cfsr & 0x00008000u) ? SCB_BFAR  : 0u;
    g_last_fault_kind = fault_kind;
    g_last_cfsr = cfsr;
    g_last_mmfar = mmfar;
    g_last_bfar = bfar;
    g_fault_count++;
    if (fault_kind == FAULT_KIND_MEMMANAGE) {
        g_memmanage_count++;
    } else if (fault_kind == FAULT_KIND_BUSFAULT) {
        g_busfault_count++;
    } else if (fault_kind == FAULT_KIND_USAGEFAULT) {
        g_usagefault_count++;
    } else {
        g_hardfault_count++;
    }
    /* Clear sticky fault status bits (write-1-to-clear) and cancel any pending SVCall
     * that triggered a derived PushStack fault (STKOF/MSTKERR/STKERR) so it cannot
     * tail-chain into SVC_Handler upon recovery.
     */
    SCB_CFSR = cfsr;
    if (fault_kind == FAULT_KIND_HARDFAULT) {
        SCB_HFSR = SCB_HFSR;
    }
    SCB_SHCSR &= ~(1u << 15); /* clear SVCALLPENDED */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    return (uint32_t)prepare_core_return_frame(0xFFFFFFFFu);
}

void hardfault_fatal_c(void) {
    g_fatal_fault = 0xDEAD0001u | (SCB_CFSR & 0xFFFFu);
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

/* All exception prologues restore MPU_CTRL=0x05 (ENABLE|PRIVDEFENA) in pure assembly
 * BEFORE any Core SRAM / handler-stack access.
 */
__attribute__((naked)) void SVC_Handler(void) {
    __asm__ volatile(
        "mrs r0, psp\n\t"
        "ldr r1, =0xE000ED94\n\t"
        "movs r2, #5\n\t"
        "str r2, [r1]\n\t"
        "dsb\n\t"
        "isb\n\t"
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
        "ldr r1, =0xE000ED94\n\t"
        "movs r2, #5\n\t"
        "str r2, [r1]\n\t"
        "dsb\n\t"
        "isb\n\t"
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "movs r0, #1\n\t"
        "bl fault_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t"
        "bx lr\n\t"
    );
}

__attribute__((naked)) void BusFault_Handler(void) {
    __asm__ volatile(
        "ldr r1, =0xE000ED94\n\t"
        "movs r2, #5\n\t"
        "str r2, [r1]\n\t"
        "dsb\n\t"
        "isb\n\t"
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "movs r0, #2\n\t"
        "bl fault_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t"
        "bx lr\n\t"
    );
}

__attribute__((naked)) void UsageFault_Handler(void) {
    __asm__ volatile(
        "ldr r1, =0xE000ED94\n\t"
        "movs r2, #5\n\t"
        "str r2, [r1]\n\t"
        "dsb\n\t"
        "isb\n\t"
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "movs r0, #3\n\t"
        "bl fault_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t"
        "bx lr\n\t"
    );
}

__attribute__((naked)) void HardFault_Handler(void) {
    __asm__ volatile(
        "ldr r1, =0xE000ED94\n\t"
        "movs r2, #5\n\t"
        "str r2, [r1]\n\t"
        "dsb\n\t"
        "isb\n\t"
        "ldr r1, =g_handler_stack_top\n\t"
        "ldr r1, [r1]\n\t"
        "msr msp, r1\n\t"
        "ldr r1, =g_in_sandbox\n\t"
        "ldr r1, [r1]\n\t"
        "cmp r1, #0\n\t"
        "beq 1f\n\t"
        "movs r0, #4\n\t"
        "bl fault_handle_c\n\t"
        "msr msp, r0\n\t"
        "ldr lr, =0xFFFFFFF9\n\t"
        "bx lr\n\t"
        "1:\n\t"
        "bl hardfault_fatal_c\n\t"
    );
}

void Default_Handler(void) {
    for (;;) {
        __asm__ volatile("wfi");
    }
}

extern const uint32_t g_isr_vector[16];

void Reset_Handler(void) {
    /* Clear ARMv8-M stack limit registers & disable all external NVIC IRQs (keep PRIMASK=0 for SVC/faults!) */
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
    /* Ensure SysTick IRQ is off and FPU is explicitly disabled (soft-float ABI, CPACR=0) */
    *(volatile uint32_t *)0xE000E010u = 0u;
    SCB_CPACR = 0u;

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

    /* Priority ordering: MemManage/BusFault/UsageFault = 0 (highest configurable),
     * SVCall = 0x80 (strictly lower so stacking faults on SVC #0 dispatch directly
     * to UsageFault/MemManage/BusFault without escalating).
     */
    SCB_SHPR1 = 0x00000000u;
    SCB_SHPR2 = 0x80000000u;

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

/* Constant-instruction-path hardened ARMv8-M PMSAv8 MPU + PSPLIM + Unprivileged Thread Mode trampoline.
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

        /* Preemption-safe critical section for trampoline state + MPU updates */
        "cpsid i\n\t"

        /* Save privileged MSP, resume PC, and active sandbox flag in Core SRAM */
        "ldr r4, =g_core_saved_msp\n\t"
        "mrs r5, msp\n\t"
        "str r5, [r4]\n\t"
        "ldr r4, =g_core_return_pc\n\t"
        "adr r5, 1f\n\t"
        "orr r5, r5, #1\n\t"
        "str r5, [r4]\n\t"
        "ldr r4, =g_in_sandbox\n\t"
        "movs r5, #1\n\t"
        "str r5, [r4]\n\t"

        /* Configure PMSAv8 MPU:
         *   Region 3 (Sandbox Arena 0x20020000..0x2002FFFF, RW all, XN=1) = ENABLED
         *   Region 1 (Core SRAM) = DISABLED (prevents privileged PushStack writes!)
         *   Region 2 (Core Secret) = DISABLED (prevents privileged PushStack writes!)
         *   MPU_CTRL = 0x01 (ENABLE=1, PRIVDEFENA=0 -> ONLY Region 3 is writable!)
         */
        "ldr r4, =0xE000ED94\n\t" /* MPU_CTRL (+4=RNR, +8=RBAR, +12=RLAR) */
        "movs r5, #3\n\t"
        "str r5, [r4, #4]\n\t"
        "ldr r5, =0x20020003\n\t" /* MPU_RBAR: base=0x20020000, SH=0, AP=01(RW/RW), XN=1 */
        "str r5, [r4, #8]\n\t"
        "ldr r5, =0x2002FFE1\n\t" /* MPU_RLAR: limit=0x2002FFE0, Attr0, EN=1 */
        "str r5, [r4, #12]\n\t"

        "movs r5, #1\n\t"
        "str r5, [r4, #4]\n\t"
        "movs r5, #0\n\t"
        "str r5, [r4, #12]\n\t"   /* Disable Region 1 (Core SRAM) */

        "movs r5, #2\n\t"
        "str r5, [r4, #4]\n\t"
        "movs r5, #0\n\t"
        "str r5, [r4, #12]\n\t"   /* Disable Region 2 (Core Secret) */

        "movs r5, #1\n\t"         /* ENABLE=1, HFNMIENA=0, PRIVDEFENA=0 */
        "str r5, [r4]\n\t"
        "dsb\n\t"
        "isb\n\t"

        /* Set Sandbox PSP and ARMv8-M hardware PSPLIM = 0x20020000 */
        "ldr r4, =_sandbox_stack_top\n\t"
        "msr psp, r4\n\t"
        "ldr r5, =0x20020000\n\t"
        "msr psplim, r5\n\t"

        /* Move fn & args; scrub r3, r6-r12 to zero (O(1) constant path, zero leakage) */
        "mov r4, r0\n\t"
        "mov r0, r1\n\t"
        "mov r1, r2\n\t"
        "mov r2, r3\n\t"
        "movs r3, #0\n\t"
        "movs r6, #0\n\t"
        "movs r7, #0\n\t"
        "mov r8, r3\n\t"
        "mov r9, r3\n\t"
        "mov r10, r3\n\t"
        "mov r11, r3\n\t"
        "mov r12, r3\n\t"

        /* Re-enable PRIMASK=0 (required for SVC #0), drop to Unprivileged Thread on PSP */
        "movs r5, #3\n\t"
        "cpsie i\n\t"
        "msr control, r5\n\t"
        "isb\n\t"
        "movs r5, #0\n\t"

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
    (uint32_t)BusFault_Handler,    /* BusFault (SCS/PPB & STKERR trap!) */
    (uint32_t)UsageFault_Handler,  /* UsageFault (ARMv8-M PSPLIM STKOF trap!) */
    0u, 0u, 0u, 0u,
    (uint32_t)SVC_Handler,         /* SVCall */
    (uint32_t)Default_Handler,     /* DebugMon */
    0u,
    (uint32_t)Default_Handler,     /* PendSV */
    (uint32_t)Default_Handler,     /* SysTick */
};
