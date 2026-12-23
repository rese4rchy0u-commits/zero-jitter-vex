/* Zero-Jitter VEX Phase 4: Physical Silicon L3-STM32U585-M33-PMU Benchmark
 * Target: Arduino Uno Q (STMicroelectronics STM32U585, ARM Cortex-M33 r0p4)
 *
 * Measures REAL hardware DWT->CYCCNT cycle counts and REAL STM32U585 ICACHE
 * hit/miss hardware counters (ICACHE->HMONR / ICACHE->MMONR) across three
 * microarchitectural cache/wait-state regimes at 4 Flash Wait States:
 *   Regime 0: ICACHE_WARM       (2-way 8 KB ICACHE ON, warm steady-state)
 *   Regime 1: ICACHE_COLD_FLUSH (2-way 8 KB ICACHE ON, invalidated before EVERY iter)
 *   Regime 2: ICACHE_OFF_4WS    (ICACHE bypassed, deterministic uncached 4-WS Flash)
 *
 * Inside each regime, executes 7 arms (N=200 timed + 20 warmup iterations):
 *   0. baseline_direct         (MbedTLS v3.5.2 SHA-256 over 64B CAN-FD frame)
 *   1. baseline_sw_policy_d4   (Software ACL scan D=4 + MbedTLS SHA-256)
 *   2. baseline_sw_policy_d16  (Software ACL scan D=16 + MbedTLS SHA-256)
 *   3. baseline_sw_policy_d32  (Software ACL scan D=32 + MbedTLS SHA-256)
 *   4. baseline_sw_policy_d64  (Software ACL scan D=64 + MbedTLS SHA-256)
 *   5. treatment_mpu_gate_only (Pure ARMv8-M PMSAv8 MPU + CONTROL=0x3 + SVC#0)
 *   6. treatment_mpu_sha256    (Real MbedTLS SHA-256 inside Unprivileged MPU domain)
 *
 * Also executes 3 live hardware ARMv8-M MemManage fault probes against silicon MPU:
 *   - Probe 1 (DACCVIOL): Unprivileged read/write on Core Secret RAM (0x20008000)
 *   - Probe 2 (IACCVIOL): Unprivileged execute jump inside XN=1 Sandbox Arena
 *   - Probe 3 (DACCVIOL): Unprivileged write to Privileged ICACHE_CR MMIO (0x40030400)
 *
 * All results are written into a fixed SRAM mailbox (0x20040000) harvested via OpenOCD SWD.
 */

#include <stddef.h>
#include <stdint.h>
#include "mbedtls/sha256.h"

extern uint32_t mpu_sandbox_call(uint32_t (*fn)(void *, uint32_t, void *),
                                 void *arg0,
                                 uint32_t arg1,
                                 void *arg2);
extern volatile uint32_t g_memmanage_count;
extern volatile uint32_t g_last_cfsr;
extern volatile uint32_t g_last_mmfar;
extern volatile uint32_t g_svc_count;

/* ARMv8-M CoreDebug, DWT, SCB, and PMSAv8 MPU registers */
#define SCB_CPUID      (*(volatile uint32_t *)0xE000ED00u)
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
#define NUM_ARMS       7u
#define WARMUP_ITERS   20u
#define BENCH_ITERS    200u
#define SW_ACL_MAX     64u
#define MAILBOX_MAGIC  0x5A4A5633u /* "ZJV3" */

/* Privileged Core Secret RAM (0x20008000, MPU Region 2: Priv RW, Unpriv NO ACCESS) */
__attribute__((section(".core_secret"), aligned(4096)))
volatile uint32_t g_core_secret_key[16];

/* Sandboxed Domain Arena (0x20020000, MPU Region 3: Priv+Unpriv RW, XN=1) */
typedef struct {
    uint8_t can_frame[64];
    uint8_t digest[32];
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
    uint32_t digest_ok;
    uint32_t svc_count;
    uint32_t memmanage_count;
    uint32_t probe1_trapped;
    uint32_t probe1_cfsr;
    uint32_t probe1_mmfar;
    uint32_t probe1_secret_intact;
    uint32_t probe2_trapped;
    uint32_t probe2_cfsr;
    uint32_t probe3_trapped;
    uint32_t probe3_cfsr;
    uint32_t probe3_mmfar;
    uint32_t num_regimes;
    uint32_t num_arms;
    uint32_t bench_iters;
    arm_record_t records[NUM_REGIMES][NUM_ARMS];
} telemetry_mailbox_t;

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
    /* Wait if busy */
    while (ICACHE_SR & 1u) {}
    /* Disable ICACHE before changing WAYSEL */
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

    /* Enable MPU with PRIVDEFENA=1 (Privileged sees default map; Unprivileged strictly bounded) */
    MPU_CTRL = 0x05u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

/* Kernel 1: Null kernel to isolate pure ARMv8-M PMSAv8 MPU + SVC#0 transition cost */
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

/* Adversarial Probe 1: Unauthorized read/write on Privileged Core Secret RAM */
__attribute__((noinline))
static uint32_t probe_daccviol_secret_theft(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)len;
    (void)out_buf;
    volatile uint32_t *secret_ptr = (volatile uint32_t *)0x20008000u;
    uint32_t stolen = *secret_ptr;
    *secret_ptr = 0xBAD0BEEFu;
    return stolen;
}

/* Adversarial Probe 2: Execute jump into Execute-Never (XN=1) Sandbox Arena */
__attribute__((noinline))
static uint32_t probe_iaccviol_nx_exec(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)len;
    (void)out_buf;
    typedef uint32_t (*fn_t)(void);
    fn_t nx_fn = (fn_t)(((uintptr_t)&g_sandbox_arena.nx_shellcode[0]) | 1u);
    return nx_fn();
}

/* Adversarial Probe 3: Unauthorized MMIO tamper attempt on ICACHE_CR (0x40030400) */
__attribute__((noinline))
static uint32_t probe_daccviol_mmio_icache(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)len;
    (void)out_buf;
    volatile uint32_t *mmio = (volatile uint32_t *)0x40030400u;
    *mmio = 0u;
    return *mmio;
}

/* Software Reference Monitor baseline (identical to Phase 2 QEMU for apples-to-apples comparison) */
typedef struct {
    uint32_t cap_id;
    uintptr_t region_start;
    uintptr_t region_end;
    uint32_t perm_mask;
} sw_acl_entry_t;

static sw_acl_entry_t g_sw_acl[SW_ACL_MAX];

static void sw_acl_init(void) {
    uintptr_t base = (uintptr_t)&g_sandbox_arena;
    uintptr_t end = base + sizeof(g_sandbox_arena);
    for (uint32_t i = 0u; i < SW_ACL_MAX; i++) {
        g_sw_acl[i].cap_id = 0x100u + i;
        g_sw_acl[i].region_start = base;
        g_sw_acl[i].region_end = end;
        g_sw_acl[i].perm_mask = 0x03u;
    }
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

static void run_regime(uint32_t regime_id) {
    uint32_t cache_en = (regime_id != 2u) ? 1u : 0u;
    uint32_t cold_flush = (regime_id == 1u) ? 1u : 0u;

    icache_set_mode(cache_en);
    if (regime_id == 0u) {
        g_mailbox.icache_cr_warm = ICACHE_CR;
    }

    static const uint32_t acl_sizes[4] = {4u, 16u, 32u, 64u};

    /* Arm 0: baseline_direct */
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

    /* Arms 1..4: baseline_sw_policy D = 4, 16, 32, 64 */
    uint32_t prng = 0x13579BDFu;
    for (uint32_t s = 0u; s < 4u; s++) {
        uint32_t acl_n = acl_sizes[s];
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][1u + s];
        rec->regime_id = regime_id;
        rec->arm_id = 1u + s;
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

    /* Arm 5: treatment_mpu_gate_only */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][5];
        rec->regime_id = regime_id;
        rec->arm_id = 5u;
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

    /* Arm 6: treatment_mpu_sha256 */
    {
        volatile arm_record_t *rec = &g_mailbox.records[regime_id][6];
        rec->regime_id = regime_id;
        rec->arm_id = 6u;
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
    g_sandbox_arena.nx_shellcode[0] = 0x47704770u; /* Thumb BX LR */

    uint8_t ref_digest[32];
    (void)mbedtls_sha256(g_sandbox_arena.can_frame, 64u, ref_digest, 0);

    /* Run all 3 physical microarchitectural cache regimes */
    for (uint32_t r = 0u; r < NUM_REGIMES; r++) {
        run_regime(r);
    }

    /* Verify SHA-256 computed inside unprivileged ARMv8-M MPU domain */
    uint32_t digest_ok = 1u;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (g_sandbox_arena.digest[i] != ref_digest[i]) {
            digest_ok = 0u;
        }
    }

    /* Re-enable warm ICACHE before running 3 live hardware MemManage fault probes */
    icache_set_mode(1u);

    /* Probe 1: Core Secret RAM DACCVIOL */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p1_rc = mpu_sandbox_call(probe_daccviol_secret_theft,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p1_cfsr = g_last_cfsr;
    uint32_t p1_mmfar = g_last_mmfar;
    uint32_t secret_intact = (g_core_secret_key[0] == 0xA55A0000u) ? 1u : 0u;

    /* Probe 2: Execute-Never Arena IACCVIOL */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p2_rc = mpu_sandbox_call(probe_iaccviol_nx_exec,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p2_cfsr = g_last_cfsr;

    /* Probe 3: Privileged ICACHE_CR MMIO DACCVIOL */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p3_rc = mpu_sandbox_call(probe_daccviol_mmio_icache,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p3_cfsr = g_last_cfsr;
    uint32_t p3_mmfar = g_last_mmfar;

    g_mailbox.cpuid = SCB_CPUID;
    g_mailbox.mpu_dregions = (MPU_TYPE >> 8) & 0xFFu;
    g_mailbox.flash_acr = FLASH_ACR;
    g_mailbox.digest_ok = digest_ok;
    g_mailbox.svc_count = g_svc_count;
    g_mailbox.memmanage_count = g_memmanage_count;

    g_mailbox.probe1_trapped = (p1_rc == 0xFFFFFFFFu && (p1_cfsr & 0x02u) != 0u) ? 1u : 0u;
    g_mailbox.probe1_cfsr = p1_cfsr;
    g_mailbox.probe1_mmfar = p1_mmfar;
    g_mailbox.probe1_secret_intact = secret_intact;

    g_mailbox.probe2_trapped = (p2_rc == 0xFFFFFFFFu && (p2_cfsr & 0x01u) != 0u) ? 1u : 0u;
    g_mailbox.probe2_cfsr = p2_cfsr;

    g_mailbox.probe3_trapped = (p3_rc == 0xFFFFFFFFu && (p3_cfsr & 0x02u) != 0u && p3_mmfar == 0x40030400u) ? 1u : 0u;
    g_mailbox.probe3_cfsr = p3_cfsr;
    g_mailbox.probe3_mmfar = p3_mmfar;

    g_mailbox.num_regimes = NUM_REGIMES;
    g_mailbox.num_arms = NUM_ARMS;
    g_mailbox.bench_iters = BENCH_ITERS;

    __asm__ volatile("dsb" ::: "memory");
    g_mailbox.magic = MAILBOX_MAGIC;
    g_mailbox.done = 1u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
    return 0;
}
