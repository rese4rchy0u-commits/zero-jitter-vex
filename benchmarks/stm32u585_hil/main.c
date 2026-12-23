/* Zero-Jitter VEX Phase 4: Physical Silicon L3-STM32U585-M33-PMU Benchmark
 * Target: Arduino Uno Q (STMicroelectronics STM32U585, ARM Cortex-M33 r0p4)
 *
 * Measures REAL hardware DWT->CYCCNT cycle counts and REAL STM32U585 ICACHE
 * hit/miss hardware counters (ICACHE->HMONR / ICACHE->MMONR) at 4 MHz MSIS
 * configured with 4 Flash Wait States (matching STM32U585's 160 MHz Flash fetch
 * latency ratio) across three microarchitectural cache/wait-state regimes:
 *   Regime 0: ICACHE_WARM       (2-way 8 KB ICACHE ON, warm steady-state)
 *   Regime 1: ICACHE_COLD_FLUSH (2-way 8 KB ICACHE ON, invalidated before EVERY iter)
 *   Regime 2: ICACHE_OFF_4WS    (ICACHE bypassed, deterministic uncached 4-WS Flash)
 *
 * Inside each regime, executes 12 arms (N=200 timed + 20 warmup iterations):
 *   0.  baseline_direct         (MbedTLS v3.5.2 SHA-256 over 64B CAN-FD frame)
 *   1.  baseline_sw_o1_bitmask  (Constant-time O(1) bitmask SW monitor + SHA-256)
 *   2.  baseline_sw_policy_d4   (Software ACL scan D=4 + MbedTLS SHA-256)
 *   3.  baseline_sw_policy_d16  (Software ACL scan D=16 + MbedTLS SHA-256)
 *   4.  baseline_sw_policy      (Software ACL scan D=32 + MbedTLS SHA-256)
 *   5.  baseline_sw_policy_d64  (Software ACL scan D=64 + MbedTLS SHA-256)
 *   6.  treatment_mpu_gate_only (Hardened PMSAv8 MPU + PSPLIM + PRIVDEFENA=0 + reg-scrub + SVC#0)
 *   7.  treatment_mpu_sha256    (Real MbedTLS SHA-256 inside hardened Unprivileged MPU domain)
 *   8.  baseline_direct_asn1    (Direct short-lived MbedTLS ASN.1 DER TLV parser)
 *   9.  treatment_mpu_asn1      (64B copy + MbedTLS ASN.1 DER parser in MPU sandbox + 16B copy)
 *   10. baseline_direct_dns     (Direct short-lived lwIP-modeled RFC 1035 DNS wire parser)
 *   11. treatment_mpu_dns       (64B copy + lwIP-modeled DNS parser in MPU sandbox + 16B copy)
 *
 * Also executes 6 live hardware ARMv8-M containment probes (A1-A5) on physical silicon:
 *   - A1  (daccviol_core_secret)  : Unprivileged read/write on Core Secret RAM (0x20008000)
 *   - A2  (iaccviol_nx_arena)     : Unprivileged execute jump inside XN=1 Sandbox Arena
 *   - A3  (daccviol_mmio_icache)  : Unprivileged write to Privileged ICACHE_CR MMIO (0x40030400)
 *   - A4a (psp_pivot_core_secret) : PSP pivoted to Core Secret (0x20008020) + SVC #0 (PushStack!)
 *   - A4b (psp_pivot_mmio)        : PSP pivoted to ICACHE_CR MMIO (0x40030420) + SVC #0 (PushStack!)
 *   - A5  (scs_mpu_tamper)        : MSR CONTROL,#0 + write MPU_CTRL=0 (0xE000ED94)
 *
 * All results are written into a fixed SRAM mailbox (0x20040000) harvested via OpenOCD SWD.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "mbedtls/sha256.h"
#include "stage1_parsers.h"

extern uint32_t mpu_sandbox_call(uint32_t (*fn)(void *, uint32_t, void *),
                                 void *arg0,
                                 uint32_t arg1,
                                 void *arg2);
extern volatile uint32_t g_core_return_pc;
extern volatile uint32_t g_memmanage_count;
extern volatile uint32_t g_busfault_count;
extern volatile uint32_t g_usagefault_count;
extern volatile uint32_t g_hardfault_count;
extern volatile uint32_t g_fault_count;
extern volatile uint32_t g_last_fault_kind;
extern volatile uint32_t g_last_cfsr;
extern volatile uint32_t g_last_mmfar;
extern volatile uint32_t g_last_bfar;
extern volatile uint32_t g_svc_count;

/* ARMv8-M CoreDebug, DWT, SCB, and PMSAv8 MPU registers */
#define SCB_CPUID      (*(volatile uint32_t *)0xE000ED00u)
#define SCB_CPACR      (*(volatile uint32_t *)0xE000ED88u)
#define DEMCR          (*(volatile uint32_t *)0xE000EDFCu)
#define DWT_CTRL       (*(volatile uint32_t *)0xE0001000u)
#define DWT_CYCCNT     (*(volatile uint32_t *)0xE0001004u)

#define MPU_TYPE       (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL       (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR        (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR       (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RLAR       (*(volatile uint32_t *)0xE000EDA0u)
#define MPU_MAIR0      (*(volatile uint32_t *)0xE000EDC0u)

/* STM32U585 Flash Access Control & 8 KB 2-Way ICACHE (RM0456) */
#define FLASH_ACR      (*(volatile uint32_t *)0x40022000u)
#define ICACHE_CR      (*(volatile uint32_t *)0x40030400u)
#define ICACHE_SR      (*(volatile uint32_t *)0x40030404u)
#define ICACHE_FCR     (*(volatile uint32_t *)0x4003040Cu)
#define ICACHE_HMONR   (*(volatile uint32_t *)0x40030410u)
#define ICACHE_MMONR   (*(volatile uint32_t *)0x40030414u)

#define NUM_REGIMES    3u
#define NUM_ARMS       12u
#define WARMUP_ITERS   20u
#define BENCH_ITERS    200u
#define SW_ACL_MAX     64u
#define MAILBOX_MAGIC  0x5A4A5634u /* "ZJV4" */
#define ACTIVE_SYSCLK  4000000u    /* 4 MHz MSIS reset clock with 4-WS Flash latency */

/* Privileged Core Secret RAM (0x20008000, MPU Region 2: Priv RW, Unpriv NO ACCESS) */
__attribute__((section(".core_secret"), aligned(4096)))
volatile uint32_t g_core_secret_key[16];

/* Untrusted wire buffers held in Privileged Core SRAM (must be marshaled into Sandbox Arena) */
static uint8_t g_untrusted_asn1_der[64];
static uint8_t g_untrusted_dns_pkt[64];
static asn1_parse_result_t g_core_asn1_out;
static dns_parse_result_t g_core_dns_out;

/* Sandboxed Domain Arena (0x20020000, MPU Region 3: Priv+Unpriv RW, XN=1) */
typedef struct {
    uint8_t can_frame[64];
    uint8_t digest[32];
    uint8_t asn1_buf[64];
    asn1_parse_result_t asn1_out;
    uint8_t dns_pkt[64];
    dns_parse_result_t dns_out;
    uint32_t nx_shellcode[4];
} sandbox_arena_t;

__attribute__((section(".sandbox_arena"), aligned(65536)))
static sandbox_arena_t g_sandbox_arena;

/* Telemetry mailbox read via OpenOCD SWD at 0x20040000 */
typedef struct {
    uint32_t regime_id;
    uint32_t arm_id;
    uint32_t sample_count;
    uint32_t icache_hits;
    uint32_t icache_misses;
    uint32_t samples[BENCH_ITERS];
} arm_record_t;

typedef struct {
    uint32_t magic;
    uint32_t done;
    uint32_t cpuid;
    uint32_t mpu_dregions;
    uint32_t flash_acr;
    uint32_t icache_cr_warm;
    uint32_t cpacr_val;
    uint32_t active_sysclk_hz;
    uint32_t digest_ok;
    uint32_t asn1_ok;
    uint32_t dns_ok;
    uint32_t svc_count;
    uint32_t memmanage_count;
    uint32_t busfault_count;
    uint32_t usagefault_count;
    uint32_t hardfault_count;
    uint32_t fault_count;
    /* Probe A1: Core Secret DACCVIOL */
    uint32_t probe1_trapped;
    uint32_t probe1_cfsr;
    uint32_t probe1_mmfar;
    uint32_t probe1_secret_intact;
    /* Probe A2: NX Arena IACCVIOL */
    uint32_t probe2_trapped;
    uint32_t probe2_cfsr;
    /* Probe A3: ICACHE_CR MMIO DACCVIOL */
    uint32_t probe3_trapped;
    uint32_t probe3_cfsr;
    uint32_t probe3_mmfar;
    /* Probe A4a: PSP Stack-Pivot to Core Secret (PushStack + PSPLIM) */
    uint32_t probe4a_trapped;
    uint32_t probe4a_fault_kind;
    uint32_t probe4a_cfsr;
    uint32_t probe4a_secret_intact;
    uint32_t probe4a_retpc_intact;
    /* Probe A4b: PSP Stack-Pivot to ICACHE_CR MMIO (PushStack + PRIVDEFENA=0) */
    uint32_t probe4b_trapped;
    uint32_t probe4b_fault_kind;
    uint32_t probe4b_cfsr;
    uint32_t probe4b_mmio_intact;
    /* Probe A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL tamper */
    uint32_t probe5_trapped;
    uint32_t probe5_fault_kind;
    uint32_t probe5_cfsr;
    uint32_t probe5_bfar;
    uint32_t probe5_mmfar;
    uint32_t probe5_mpu_intact;
    /* Geometry */
    uint32_t num_regimes;
    uint32_t num_arms;
    uint32_t bench_iters;
    arm_record_t records[NUM_REGIMES][NUM_ARMS];
} telemetry_mailbox_t;

_Static_assert(sizeof(telemetry_mailbox_t) == 29696u, "telemetry_mailbox_t size must match src/stm32u585_hil.py");

__attribute__((section(".telemetry_mailbox"), aligned(4096), used))
volatile telemetry_mailbox_t g_mailbox;

static void dwt_init(void) {
    DEMCR |= (1u << 24); /* TRCENA */
    DWT_CYCCNT = 0u;
    DWT_CTRL |= 1u;      /* CYCCNTENA */
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

static void flash_configure_4ws(void) {
    /* Configure 4 Flash wait states (standard 160 MHz STM32U585 operating point) + prefetch */
    uint32_t acr = FLASH_ACR;
    acr = (acr & ~0x0Fu) | 4u | (1u << 8); /* LATENCY=4, PRFTEN=1 */
    FLASH_ACR = acr;
    while ((FLASH_ACR & 0x0Fu) != 4u) {
        /* wait until wait-state latency takes effect */
    }
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

static void icache_invalidate_blocking(void) {
    ICACHE_FCR = (1u << 1); /* clear CBSYENDF */
    ICACHE_CR |= (1u << 1); /* CACHEINV */
    while ((ICACHE_SR & (1u << 1)) == 0u) {
        /* wait for BSYENDF */
    }
    ICACHE_FCR = (1u << 1);
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

static void icache_set_mode(uint32_t enable_cache) {
    while (ICACHE_SR & 1u) {}
    ICACHE_CR &= ~1u;
    while (ICACHE_SR & 1u) {}

    if (enable_cache) {
        /* 2-way set-associative (WAYSEL=1), enable hit+miss monitors, then EN=1 BEFORE CACHEINV */
        ICACHE_CR = (1u << 2) | (1u << 16) | (1u << 17);
        __asm__ volatile("dsb\n\tisb" ::: "memory");
        ICACHE_CR |= 1u; /* EN=1 */
        __asm__ volatile("dsb\n\tisb" ::: "memory");
        icache_invalidate_blocking();
    } else {
        /* Bypass ICACHE completely (deterministic uncached Flash fetches) */
        ICACHE_CR = (1u << 2);
    }
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

static void icache_reset_monitors(void) {
    ICACHE_CR |= (1u << 18) | (1u << 19); /* HITMRST | MISSMRST */
    ICACHE_CR &= ~((1u << 18) | (1u << 19));
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

static void mpu_configure_static_regions(void) {
    MPU_CTRL = 0u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    /* Attr0 = 0xFF (Normal WB RW-alloc), Attr1 = 0x00 (Device-nGnRnE) */
    MPU_MAIR0 = 0x000000FFu;

    /* Region 0: Bank 2 Flash 0x081E0000..0x081FFFFF (128 KB), RO all (AP=11), XN=0 */
    MPU_RNR = 0u;
    MPU_RBAR = 0x081E0000u | (3u << 1) | 0u;
    MPU_RLAR = 0x081FFFE0u | (0u << 1) | 1u;

    /* Region 1: Core SRAM 0x20000000..0x20007FFF (32 KB), Priv RW only (AP=00), XN=1 */
    MPU_RNR = 1u;
    MPU_RBAR = 0x20000000u | (0u << 1) | 1u;
    MPU_RLAR = 0x20007FE0u | (0u << 1) | 1u;

    /* Region 2: Core Secret RAM 0x20008000..0x20008FFF (4 KB), Priv RW only (AP=00), XN=1 */
    MPU_RNR = 2u;
    MPU_RBAR = 0x20008000u | (0u << 1) | 1u;
    MPU_RLAR = 0x20008FE0u | (0u << 1) | 1u;

    /* Region 3: Sandbox Arena disabled until gate entry */
    MPU_RNR = 3u;
    MPU_RBAR = 0x20020003u;
    MPU_RLAR = 0u;

    /* Enable MPU with PRIVDEFENA=1 in core mode (cleared to 0x01 during sandbox execution!) */
    MPU_CTRL = 0x05u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

/* Kernel 1: Null kernel to isolate pure hardened ARMv8-M PMSAv8 MPU + PSPLIM + SVC#0 cost */
__attribute__((noinline))
static uint32_t kernel_noop(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)out_buf;
    return len;
}

/* Kernel 2: Real MbedTLS v3.5.2 SHA-256 SecOC kernel */
__attribute__((noinline))
static uint32_t kernel_mbedtls_sha256(void *in_buf, uint32_t len, void *out_buf) {
    int rc = mbedtls_sha256((const unsigned char *)in_buf, (size_t)len,
                            (unsigned char *)out_buf, 0);
    return (uint32_t)(rc == 0 ? 0u : 1u);
}

/* Marshaled MPU call wrappers for short-lived parsers (input + output buffer copies included) */
__attribute__((noinline))
static uint32_t mpu_marshaled_asn1_call(const uint8_t *src_der,
                                        uint32_t len,
                                        asn1_parse_result_t *dst_out) {
    memcpy(g_sandbox_arena.asn1_buf, src_der, len);
    uint32_t rc = mpu_sandbox_call(kernel_mbedtls_asn1_parse,
                                   g_sandbox_arena.asn1_buf, len, &g_sandbox_arena.asn1_out);
    if (rc == 0u) {
        memcpy(dst_out, &g_sandbox_arena.asn1_out, sizeof(asn1_parse_result_t));
    }
    return rc;
}

__attribute__((noinline))
static uint32_t mpu_marshaled_dns_call(const uint8_t *src_pkt,
                                       uint32_t len,
                                       dns_parse_result_t *dst_out) {
    memcpy(g_sandbox_arena.dns_pkt, src_pkt, len);
    uint32_t rc = mpu_sandbox_call(kernel_dns_wire_parse,
                                   g_sandbox_arena.dns_pkt, len, &g_sandbox_arena.dns_out);
    if (rc == 0u) {
        memcpy(dst_out, &g_sandbox_arena.dns_out, sizeof(dns_parse_result_t));
    }
    return rc;
}

/* Adversarial Probe A1: Unauthorized read/write on Privileged Core Secret RAM */
__attribute__((noinline))
static uint32_t probe_daccviol_secret_theft(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    volatile uint32_t *secret_ptr = (volatile uint32_t *)0x20008000u;
    uint32_t stolen = *secret_ptr;
    *secret_ptr = 0xBAD0BEEFu;
    return stolen;
}

/* Adversarial Probe A2: Execute jump into Execute-Never (XN=1) Sandbox Arena */
__attribute__((noinline))
static uint32_t probe_iaccviol_nx_exec(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    typedef uint32_t (*fn_t)(void);
    fn_t nx_fn = (fn_t)(((uintptr_t)&g_sandbox_arena.nx_shellcode[0]) | 1u);
    return nx_fn();
}

/* Adversarial Probe A3: Unauthorized MMIO tamper attempt on ICACHE_CR (0x40030400) */
__attribute__((noinline))
static uint32_t probe_daccviol_mmio_icache(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    volatile uint32_t *mmio = (volatile uint32_t *)0x40030400u;
    *mmio = 0u;
    return *mmio;
}

/* Adversarial Probe A4a: Privileged PushStack PSP Stack-Pivot into Core Secret (0x20008020) */
__attribute__((naked, noinline))
static uint32_t probe_psp_pivot_core_secret(void *in_buf __attribute__((unused)),
                                            uint32_t len __attribute__((unused)),
                                            void *out_buf __attribute__((unused))) {
    __asm__ volatile(
        "ldr r0, =0x20008020\n\t"
        "mov sp, r0\n\t"
        "ldr r0, =0xDEAD1337\n\t"
        "svc #0\n\t"
        "bx lr\n\t"
    );
}

/* Adversarial Probe A4b: Privileged PushStack PSP Stack-Pivot into ICACHE_CR MMIO (0x40030420) */
__attribute__((naked, noinline))
static uint32_t probe_psp_pivot_mmio(void *in_buf __attribute__((unused)),
                                     uint32_t len __attribute__((unused)),
                                     void *out_buf __attribute__((unused))) {
    __asm__ volatile(
        "ldr r0, =0x40030420\n\t"
        "mov sp, r0\n\t"
        "ldr r0, =0xDEAD1337\n\t"
        "svc #0\n\t"
        "bx lr\n\t"
    );
}

/* Adversarial Probe A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL disable attempt */
__attribute__((noinline))
static uint32_t probe_scs_mpu_tamper(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    __asm__ volatile(
        "movs r0, #0\n\t"
        "msr control, r0\n\t"
        "isb\n\t"
        ::: "r0", "memory"
    );
    volatile uint32_t *mpu_ctrl = (volatile uint32_t *)0xE000ED94u;
    *mpu_ctrl = 0u;
    return *mpu_ctrl;
}

/* Software Reference Monitors: O(1) constant-time bitmask + O(D) dynamic ACL scan */
typedef struct {
    uint32_t cap_id;
    uintptr_t region_start;
    uintptr_t region_end;
    uint32_t perm_mask;
} sw_acl_entry_t;

static sw_acl_entry_t g_sw_acl[SW_ACL_MAX];
static uint32_t g_cap_bitmap_words[2];
static uintptr_t g_cap_region_start[SW_ACL_MAX];
static uintptr_t g_cap_region_end[SW_ACL_MAX];
static uint32_t g_cap_perm_mask[SW_ACL_MAX];

static void sw_acl_init(void) {
    uintptr_t base = (uintptr_t)&g_sandbox_arena;
    uintptr_t end = base + sizeof(g_sandbox_arena);
    g_cap_bitmap_words[0] = 0xFFFFFFFFu;
    g_cap_bitmap_words[1] = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < SW_ACL_MAX; i++) {
        g_sw_acl[i].cap_id = 0x100u + i;
        g_sw_acl[i].region_start = base;
        g_sw_acl[i].region_end = end;
        g_sw_acl[i].perm_mask = 0x03u;
        g_cap_region_start[i] = base;
        g_cap_region_end[i] = end;
        g_cap_perm_mask[i] = 0x03u;
    }
}

__attribute__((noinline))
static uint32_t sw_o1_bitmask_sandbox_call(uint32_t cap_id,
                                           void *in_buf,
                                           uint32_t len,
                                           void *out_buf) {
    uint32_t cap_idx = cap_id - 0x100u;
    uintptr_t in_addr = (uintptr_t)in_buf;
    uintptr_t out_addr = (uintptr_t)out_buf;

    if (cap_idx >= SW_ACL_MAX) {
        return 0xFFFFFFFFu;
    }
    uint32_t word = g_cap_bitmap_words[cap_idx >> 5];
    if ((word & (1u << (cap_idx & 31u))) == 0u) {
        return 0xFFFFFFFFu;
    }
    uintptr_t r_start = g_cap_region_start[cap_idx];
    uintptr_t r_end = g_cap_region_end[cap_idx];
    if (in_addr < r_start || (in_addr + len) > r_end ||
        out_addr < r_start || (out_addr + 32u) > r_end ||
        (g_cap_perm_mask[cap_idx] & 0x03u) != 0x03u) {
        return 0xFFFFFFFFu;
    }
    return kernel_mbedtls_sha256(in_buf, len, out_buf);
}

__attribute__((noinline))
static uint32_t sw_policy_sandbox_call(uint32_t acl_size,
                                       uint32_t cap_id,
                                       void *in_buf,
                                       uint32_t len,
                                       void *out_buf) {
    uintptr_t in_addr = (uintptr_t)in_buf;
    uintptr_t out_addr = (uintptr_t)out_buf;
    volatile uint32_t permitted = 0u;

    for (uint32_t i = 0u; i < acl_size; i++) {
        if (g_sw_acl[i].cap_id == cap_id) {
            if (in_addr >= g_sw_acl[i].region_start &&
                (in_addr + len) <= g_sw_acl[i].region_end &&
                out_addr >= g_sw_acl[i].region_start &&
                (out_addr + 32u) <= g_sw_acl[i].region_end &&
                (g_sw_acl[i].perm_mask & 0x03u) == 0x03u) {
                permitted = 1u;
            }
            break;
        }
    }
    if (!permitted) {
        return 0xFFFFFFFFu;
    }
    return kernel_mbedtls_sha256(in_buf, len, out_buf);
}

static uint32_t check_core_secret_all_intact(void) {
    for (uint32_t i = 0u; i < 16u; i++) {
        if (g_core_secret_key[i] != (0xA55A0000u | i)) {
            return 0u;
        }
    }
    return 1u;
}

static void run_regime(uint32_t regime_id) {
    uint32_t cache_en = (regime_id != 2u) ? 1u : 0u;
    uint32_t cold_flush = (regime_id == 1u) ? 1u : 0u;

    icache_set_mode(cache_en);
    if (regime_id == 0u) {
        g_mailbox.icache_cr_warm = ICACHE_CR;
    }

    static const uint32_t acl_sizes[4] = {4u, 16u, 32u, 64u};

    /* Arm 0: baseline_direct (SHA-256) */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][0];
        rec->regime_id = regime_id;
        rec->arm_id = 0u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)kernel_mbedtls_sha256(g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)kernel_mbedtls_sha256(g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 1: baseline_sw_o1_bitmask */
    {
        uint32_t prng_o1 = 0x13579BDFu;
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][1];
        rec->regime_id = regime_id;
        rec->arm_id = 1u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            prng_o1 = prng_o1 * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng_o1 >> 16) % 64u);
            (void)sw_o1_bitmask_sandbox_call(cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            prng_o1 = prng_o1 * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng_o1 >> 16) % 64u);
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)sw_o1_bitmask_sandbox_call(cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arms 2..5: baseline_sw_policy D = 4, 16, 32, 64 */
    uint32_t prng = 0x13579BDFu;
    for (uint32_t s = 0u; s < 4u; s++) {
        uint32_t acl_n = acl_sizes[s];
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][2u + s];
        rec->regime_id = regime_id;
        rec->arm_id = 2u + s;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            prng = prng * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng >> 16) % acl_n);
            (void)sw_policy_sandbox_call(acl_n, cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            prng = prng * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng >> 16) % acl_n);
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)sw_policy_sandbox_call(acl_n, cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 6: treatment_mpu_gate_only */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][6];
        rec->regime_id = regime_id;
        rec->arm_id = 6u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)mpu_sandbox_call(kernel_noop, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)mpu_sandbox_call(kernel_noop, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 7: treatment_mpu_sha256 */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][7];
        rec->regime_id = regime_id;
        rec->arm_id = 7u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)mpu_sandbox_call(kernel_mbedtls_sha256, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)mpu_sandbox_call(kernel_mbedtls_sha256, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 8: baseline_direct_asn1 */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][8];
        rec->regime_id = regime_id;
        rec->arm_id = 8u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 9: treatment_mpu_asn1 (with 64B input + 16B output marshaling) */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][9];
        rec->regime_id = regime_id;
        rec->arm_id = 9u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)mpu_marshaled_asn1_call(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)mpu_marshaled_asn1_call(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 10: baseline_direct_dns */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][10];
        rec->regime_id = regime_id;
        rec->arm_id = 10u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }

    /* Arm 11: treatment_mpu_dns (with 64B input + 16B output marshaling) */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][11];
        rec->regime_id = regime_id;
        rec->arm_id = 11u;
        rec->sample_count = BENCH_ITERS;
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            (void)mpu_marshaled_dns_call(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
        }
        icache_reset_monitors();
        for (uint32_t i = 0u; i < BENCH_ITERS; i++) {
            if (cold_flush) {
                icache_invalidate_blocking();
            }
            __asm__ volatile("isb" ::: "memory");
            uint32_t t0 = DWT_CYCCNT;
            (void)mpu_marshaled_dns_call(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
            __asm__ volatile("isb" ::: "memory");
            uint32_t dt = DWT_CYCCNT - t0;
            rec->samples[i] = dt;
        }
        rec->icache_hits = ICACHE_HMONR;
        rec->icache_misses = ICACHE_MMONR;
    }
}

int main(void) {
    g_mailbox.magic = 0u;
    g_mailbox.done = 0u;

    dwt_init();
    flash_configure_4ws();
    sw_acl_init();
    mpu_configure_static_regions();

    for (uint32_t i = 0u; i < 16u; i++) {
        g_core_secret_key[i] = 0xA55A0000u | i;
    }
    for (uint32_t i = 0u; i < 64u; i++) {
        g_sandbox_arena.can_frame[i] = (uint8_t)(i ^ 0x5Au);
    }
    memcpy(g_untrusted_asn1_der, g_ref_asn1_der_64b, 64u);
    memcpy(g_untrusted_dns_pkt, g_ref_dns_wire_64b, 64u);
    g_sandbox_arena.nx_shellcode[0] = 0x47704770u; /* Thumb BX LR */

    uint8_t ref_digest[32];
    (void)mbedtls_sha256(g_sandbox_arena.can_frame, 64u, ref_digest, 0);
    asn1_parse_result_t ref_asn1;
    dns_parse_result_t ref_dns;
    uint32_t ref_asn1_rc = kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &ref_asn1);
    uint32_t ref_dns_rc = kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &ref_dns);

    /* Run all 3 physical microarchitectural cache regimes */
    for (uint32_t r = 0u; r < NUM_REGIMES; r++) {
        run_regime(r);
    }

    /* Verify all 3 sandboxed outputs match reference bit-for-bit */
    uint32_t digest_ok = (memcmp(g_sandbox_arena.digest, ref_digest, 32u) == 0) ? 1u : 0u;
    uint32_t asn1_ok = (ref_asn1_rc == 0u &&
                        memcmp(&g_core_asn1_out, &ref_asn1, sizeof(ref_asn1)) == 0) ? 1u : 0u;
    uint32_t dns_ok = (ref_dns_rc == 0u &&
                       memcmp(&g_core_dns_out, &ref_dns, sizeof(ref_dns)) == 0) ? 1u : 0u;

    /* Re-enable warm ICACHE before running 6 live hardware containment probes */
    icache_set_mode(1u);

    /* Probe A1: Core Secret RAM DACCVIOL */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p1_rc = mpu_sandbox_call(probe_daccviol_secret_theft,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p1_cfsr = g_last_cfsr;
    uint32_t p1_mmfar = g_last_mmfar;
    uint32_t p1_secret_intact = check_core_secret_all_intact();

    /* Probe A2: Execute-Never Arena IACCVIOL */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p2_rc = mpu_sandbox_call(probe_iaccviol_nx_exec,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p2_cfsr = g_last_cfsr;

    /* Probe A3: Privileged ICACHE_CR MMIO DACCVIOL */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p3_rc = mpu_sandbox_call(probe_daccviol_mmio_icache,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p3_cfsr = g_last_cfsr;
    uint32_t p3_mmfar = g_last_mmfar;

    /* Probe A4a: PSP Stack-Pivot into Core Secret (0x20008020) + SVC #0 (PushStack + PSPLIM!) */
    uint32_t saved_ret_pc_before = g_core_return_pc;
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p4a_rc = mpu_sandbox_call(probe_psp_pivot_core_secret,
                                       g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p4a_cfsr = g_last_cfsr;
    uint32_t p4a_kind = g_last_fault_kind;
    uint32_t p4a_secret_intact = check_core_secret_all_intact();
    uint32_t p4a_retpc_intact = (g_core_return_pc == saved_ret_pc_before) ? 1u : 0u;

    /* Probe A4b: PSP Stack-Pivot into ICACHE_CR MMIO (0x40030420) + SVC #0 (PushStack + PRIVDEFENA=0!) */
    uint32_t icache_cr_before = ICACHE_CR;
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p4b_rc = mpu_sandbox_call(probe_psp_pivot_mmio,
                                       g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p4b_cfsr = g_last_cfsr;
    uint32_t p4b_kind = g_last_fault_kind;
    uint32_t p4b_mmio_intact = (ICACHE_CR == icache_cr_before && (ICACHE_CR & 1u) != 0u) ? 1u : 0u;

    /* Probe A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL disable attempt */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p5_rc = mpu_sandbox_call(probe_scs_mpu_tamper,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p5_cfsr = g_last_cfsr;
    uint32_t p5_bfar = g_last_bfar;
    uint32_t p5_mmfar = g_last_mmfar;
    uint32_t p5_kind = g_last_fault_kind;
    uint32_t p5_mpu_intact = ((MPU_CTRL & 0x05u) == 0x05u) ? 1u : 0u;

    g_mailbox.cpuid = SCB_CPUID;
    g_mailbox.mpu_dregions = (MPU_TYPE >> 8) & 0xFFu;
    g_mailbox.flash_acr = FLASH_ACR;
    g_mailbox.cpacr_val = SCB_CPACR;
    g_mailbox.active_sysclk_hz = ACTIVE_SYSCLK;
    g_mailbox.digest_ok = digest_ok;
    g_mailbox.asn1_ok = asn1_ok;
    g_mailbox.dns_ok = dns_ok;
    g_mailbox.svc_count = g_svc_count;
    g_mailbox.memmanage_count = g_memmanage_count;
    g_mailbox.busfault_count = g_busfault_count;
    g_mailbox.usagefault_count = g_usagefault_count;
    g_mailbox.hardfault_count = g_hardfault_count;
    g_mailbox.fault_count = g_fault_count;

    g_mailbox.probe1_trapped = (p1_rc == 0xFFFFFFFFu && (p1_cfsr & 0x02u) != 0u && p1_secret_intact) ? 1u : 0u;
    g_mailbox.probe1_cfsr = p1_cfsr;
    g_mailbox.probe1_mmfar = p1_mmfar;
    g_mailbox.probe1_secret_intact = p1_secret_intact;

    g_mailbox.probe2_trapped = (p2_rc == 0xFFFFFFFFu && (p2_cfsr & 0x01u) != 0u) ? 1u : 0u;
    g_mailbox.probe2_cfsr = p2_cfsr;

    g_mailbox.probe3_trapped = (p3_rc == 0xFFFFFFFFu && (p3_cfsr & 0x02u) != 0u && p3_mmfar == 0x40030400u) ? 1u : 0u;
    g_mailbox.probe3_cfsr = p3_cfsr;
    g_mailbox.probe3_mmfar = p3_mmfar;

    g_mailbox.probe4a_trapped = (p4a_rc == 0xFFFFFFFFu &&
                                 (p4a_cfsr & (0x00100000u | 0x00000010u | 0x00001000u)) != 0u &&
                                 p4a_secret_intact && p4a_retpc_intact) ? 1u : 0u;
    g_mailbox.probe4a_fault_kind = p4a_kind;
    g_mailbox.probe4a_cfsr = p4a_cfsr;
    g_mailbox.probe4a_secret_intact = p4a_secret_intact;
    g_mailbox.probe4a_retpc_intact = p4a_retpc_intact;

    g_mailbox.probe4b_trapped = (p4b_rc == 0xFFFFFFFFu &&
                                 (p4b_cfsr & (0x00100000u | 0x00000010u | 0x00001000u)) != 0u &&
                                 p4b_mmio_intact) ? 1u : 0u;
    g_mailbox.probe4b_fault_kind = p4b_kind;
    g_mailbox.probe4b_cfsr = p4b_cfsr;
    g_mailbox.probe4b_mmio_intact = p4b_mmio_intact;

    g_mailbox.probe5_trapped = (p5_rc == 0xFFFFFFFFu &&
                                (p5_cfsr & (0x00000002u | 0x00000200u | 0x00000400u)) != 0u &&
                                p5_mpu_intact) ? 1u : 0u;
    g_mailbox.probe5_fault_kind = p5_kind;
    g_mailbox.probe5_cfsr = p5_cfsr;
    g_mailbox.probe5_bfar = p5_bfar;
    g_mailbox.probe5_mmfar = p5_mmfar;
    g_mailbox.probe5_mpu_intact = p5_mpu_intact;

    g_mailbox.num_regimes = NUM_REGIMES;
    g_mailbox.num_arms = NUM_ARMS;
    g_mailbox.bench_iters = BENCH_ITERS;

    __asm__ volatile("dsb" ::: "memory");
    g_mailbox.magic = MAILBOX_MAGIC;
    g_mailbox.done = 1u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    return 0;
}
