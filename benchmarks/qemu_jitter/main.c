/* Zero-Jitter VEX Phase 2: Bare-Metal ARM Cortex-M3 QEMU (-icount shift=0) Benchmark.
 *
 * Measures deterministic instruction-count virtual cycles (SysTick under -icount shift=0)
 * across four arms on real ARMv7-M Thumb-2 machine code + real MbedTLS v3.5.2 SHA-256:
 *   1. baseline_direct         : Direct unsandboxed MbedTLS SHA-256 over 64B CAN-FD frame
 *   2. baseline_sw_policy      : Variable-latency software capability/ACL sandbox + SHA-256
 *   3. treatment_mpu_gate_only : Pure ARMv7-M MPU + CONTROL=0x3 + SVC#0 round-trip overhead
 *   4. treatment_mpu_sha256    : Real MbedTLS SHA-256 inside live Unprivileged MPU domain
 *
 * Also executes two live adversarial containment probes against the ARMv7-M MPU:
 *   - Probe 1 (DACCVIOL): Unprivileged read/write attempt on privileged Core Secret RAM
 *   - Probe 2 (IACCVIOL): Unprivileged execution attempt inside Execute-Never (XN=1) Arena
 */

#include <stdint.h>
#include <stddef.h>
#include "mbedtls/sha256.h"

/* External runtime helpers from startup.c */
extern void uart0_puts(const char *s);
extern void uart0_put_u32(uint32_t val);
extern void uart0_put_hex32(uint32_t val);
extern uint32_t mpu_sandbox_call(uint32_t (*fn)(void *, uint32_t, void *),
                                 void *arg0,
                                 uint32_t arg1,
                                 void *arg2);
extern volatile uint32_t g_memmanage_count;
extern volatile uint32_t g_last_cfsr;
extern volatile uint32_t g_last_mmfar;
extern volatile uint32_t g_svc_count;

/* ARMv7-M SysTick & MPU MMIO registers */
#define SYST_CSR   (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR   (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR   (*(volatile uint32_t *)0xE000E018u)

#define MPU_TYPE   (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL   (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR    (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR   (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RASR   (*(volatile uint32_t *)0xE000EDA0u)

#define WARMUP_ITERS  20u
#define BENCH_ITERS   200u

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

static inline void systick_reset_and_start(void) {
    SYST_CSR = 0u;
    SYST_RVR = 0x00FFFFFFu; /* 24-bit max reload (16,777,215 virtual cycles) */
    SYST_CVR = 0u;
    SYST_CSR = 0x05u;       /* CLKSOURCE=1 (CPU clock), ENABLE=1, TICKINT=0 */
}

static inline uint32_t systick_read_elapsed(uint32_t start_val) {
    uint32_t end_val = SYST_CVR;
    return (start_val - end_val) & 0x00FFFFFFu;
}

static void mpu_configure_static_regions(void) {
    /* Disable MPU before reconfiguring */
    MPU_CTRL = 0u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    /* Region 0: Flash 0x00000000, 256KB (SIZE=17 -> 2^(17+1)=256KB), AP=110 (RO all), XN=0 */
    MPU_RNR = 0u;
    MPU_RBAR = 0x00000000u;
    MPU_RASR = (0u << 28) | (6u << 24) | (17u << 1) | 1u;

    /* Region 1: Core SRAM 0x20000000, 32KB (SIZE=14 -> 32KB), AP=001 (Priv RW, Unpriv None), XN=1 */
    MPU_RNR = 1u;
    MPU_RBAR = 0x20000000u;
    MPU_RASR = (1u << 28) | (1u << 24) | (14u << 1) | 1u;

    /* Region 2: Core Secret 0x20008000, 4KB (SIZE=11 -> 4KB), AP=001 (Priv RW, Unpriv None), XN=1 */
    MPU_RNR = 2u;
    MPU_RBAR = 0x20008000u;
    MPU_RASR = (1u << 28) | (1u << 24) | (11u << 1) | 1u;

    /* Region 3: Sandbox Arena initially disabled until gate entry */
    MPU_RNR = 3u;
    MPU_RBAR = 0x20020000u;
    MPU_RASR = 0u;

    /* Enable MPU with PRIVDEFENA=1 (Privileged accesses use default map; Unprivileged strictly bounded) */
    MPU_CTRL = 0x05u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

/* Kernel 1: Null kernel to isolate pure ARMv7-M MPU + CONTROL + SVC#0 transition cost */
__attribute__((noinline))
static uint32_t kernel_noop(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)out_buf;
    return len;
}

/* Kernel 2: Real MbedTLS v3.5.2 SHA-256 SecOC frame authentication running in sandbox */
__attribute__((noinline))
static uint32_t kernel_mbedtls_sha256(void *in_buf, uint32_t len, void *out_buf) {
    int rc = mbedtls_sha256((const unsigned char *)in_buf, (size_t)len,
                            (unsigned char *)out_buf, 0);
    return (uint32_t)(rc == 0 ? 0u : 1u);
}

/* Adversarial Probe 1: Attempt unauthorized read & write to Privileged Core Secret RAM */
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

/* Adversarial Probe 2: Attempt code execution from Execute-Never (XN=1) Sandbox Arena */
__attribute__((noinline))
static uint32_t probe_iaccviol_nx_exec(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)len;
    (void)out_buf;
    typedef uint32_t (*fn_t)(void);
    /* Thumb bit (| 1u) pointing at BX LR (0x4770) placed in NX Sandbox Arena */
    fn_t nx_fn = (fn_t)(((uintptr_t)&g_sandbox_arena.nx_shellcode[0]) | 1u);
    return nx_fn();
}

/* Adversarial Probe 3: Attempt unauthorized MMIO access to Privileged UART0 peripheral */
__attribute__((noinline))
static uint32_t probe_daccviol_mmio_uart(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)len;
    (void)out_buf;
    volatile uint32_t *uart0 = (volatile uint32_t *)0x40004000u;
    *uart0 = 0x58u; /* 'X' exfiltration attempt */
    return *uart0;
}

/* Software Reference Monitor baseline: dynamic ACL table scan + range checks before call.
 * Models conventional software/eBPF/seccomp policy enforcement whose scan depth depends
 * on deterministic seeded CAN-FD arbitration IDs, creating real latency jitter.
 */
typedef struct {
    uint32_t cap_id;
    uintptr_t region_start;
    uintptr_t region_end;
    uint32_t perm_mask;
} sw_acl_entry_t;

#define SW_ACL_MAX_SIZE 64u
static sw_acl_entry_t g_sw_acl[SW_ACL_MAX_SIZE];

static void sw_acl_init(void) {
    uintptr_t base = (uintptr_t)&g_sandbox_arena;
    uintptr_t end = base + sizeof(g_sandbox_arena);
    for (uint32_t i = 0u; i < SW_ACL_MAX_SIZE; i++) {
        g_sw_acl[i].cap_id = 0x100u + i;
        g_sw_acl[i].region_start = base;
        g_sw_acl[i].region_end = end;
        g_sw_acl[i].perm_mask = 0x03u; /* RW */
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

    /* Linear ACL lookup + multi-range bounds check (variable iteration count -> jitter) */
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

static void emit_sample(const char *arm, uint32_t idx, uint32_t vcycles) {
    uart0_puts("SAMPLE,");
    uart0_puts(arm);
    uart0_puts(",");
    uart0_put_u32(idx);
    uart0_puts(",");
    uart0_put_u32(vcycles);
    uart0_puts("\n");
}

int main(void) {
    uint32_t mpu_dregions = (MPU_TYPE >> 8) & 0xFFu;
    uart0_puts("META,arch=armv7m-cortex-m3,board=mps2-an385,mpu_dregions=");
    uart0_put_u32(mpu_dregions);
    uart0_puts(",warmup=");
    uart0_put_u32(WARMUP_ITERS);
    uart0_puts(",iterations=");
    uart0_put_u32(BENCH_ITERS);
    uart0_puts("\n");

    /* Seed Core Secret RAM and Sandbox Arena */
    for (uint32_t i = 0u; i < 16u; i++) {
        g_core_secret_key[i] = 0xA55A0000u | i;
    }
    for (uint32_t i = 0u; i < 64u; i++) {
        g_sandbox_arena.can_frame[i] = (uint8_t)(i ^ 0x5Au);
    }
    /* Thumb BX LR (0x4770) repeated in NX data region for IACCVIOL probe */
    g_sandbox_arena.nx_shellcode[0] = 0x47704770u;

    sw_acl_init();
    mpu_configure_static_regions();

    /* Capture reference SHA-256 digest */
    uint8_t ref_digest[32];
    (void)mbedtls_sha256(g_sandbox_arena.can_frame, 64u, ref_digest, 0);

    /* Arm 1: Direct unsandboxed MbedTLS SHA-256 baseline */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)kernel_mbedtls_sha256(g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = kernel_mbedtls_sha256(g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,baseline_direct\n");
            return 1;
        }
        emit_sample("baseline_direct", i, dt);
    }

    /* Arm 2: Variable-latency Software Reference Monitor + MbedTLS SHA-256 (ACL sizes 4, 16, 32, 64) */
    static const uint32_t acl_sizes[4] = {4u, 16u, 32u, 64u};
    static const char * const acl_names[4] = {
        "baseline_sw_policy_d4",
        "baseline_sw_policy_d16",
        "baseline_sw_policy",
        "baseline_sw_policy_d64",
    };
    uint32_t prng = 0x13579BDFu;
    for (uint32_t s = 0u; s < 4u; s++) {
        uint32_t acl_n = acl_sizes[s];
        for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
            prng = prng * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng >> 16) % acl_n);
            (void)sw_policy_sandbox_call(acl_n, cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        }
        for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
            prng = prng * 1664525u + 1013904223u;
            uint32_t cap = 0x100u + ((prng >> 16) % acl_n);
            systick_reset_and_start();
            uint32_t t0 = SYST_CVR;
            uint32_t rc = sw_policy_sandbox_call(acl_n, cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
            uint32_t dt = systick_read_elapsed(t0);
            if (rc != 0u) {
                uart0_puts("ERROR,baseline_sw_policy\n");
                return 1;
            }
            emit_sample(acl_names[s], i, dt);
        }
    }

    /* Arm 3: Pure ARMv7-M MPU + CONTROL=0x3 + SVC#0 transition gate round-trip */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)mpu_sandbox_call(kernel_noop, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = mpu_sandbox_call(kernel_noop, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 64u) {
            uart0_puts("ERROR,treatment_mpu_gate_only\n");
            return 1;
        }
        emit_sample("treatment_mpu_gate_only", i, dt);
    }

    /* Arm 4: Real MbedTLS v3.5.2 SHA-256 inside live Unprivileged ARMv7-M MPU sandbox */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)mpu_sandbox_call(kernel_mbedtls_sha256, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = mpu_sandbox_call(kernel_mbedtls_sha256, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,treatment_mpu_sha256\n");
            return 1;
        }
        emit_sample("treatment_mpu_sha256", i, dt);
    }

    /* Verify SHA-256 output produced inside MPU sandbox matches reference bit-for-bit */
    uint32_t digest_ok = 1u;
    for (uint32_t i = 0u; i < 32u; i++) {
        if (g_sandbox_arena.digest[i] != ref_digest[i]) {
            digest_ok = 0u;
        }
    }

    /* Adversarial Probe 1: Unauthorized Core Secret read/write (must trigger DACCVIOL) */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p1_rc = mpu_sandbox_call(probe_daccviol_secret_theft,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p1_cfsr = g_last_cfsr;
    uint32_t p1_mmfar = g_last_mmfar;
    uint32_t secret_intact = (g_core_secret_key[0] == 0xA55A0000u) ? 1u : 0u;

    /* Adversarial Probe 2: Execute-Never Arena instruction fetch (must trigger IACCVIOL) */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p2_rc = mpu_sandbox_call(probe_iaccviol_nx_exec,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p2_cfsr = g_last_cfsr;

    /* Adversarial Probe 3: Unauthorized MMIO access to Privileged UART0 (must trigger DACCVIOL) */
    g_last_cfsr = 0u;
    g_last_mmfar = 0u;
    uint32_t p3_rc = mpu_sandbox_call(probe_daccviol_mmio_uart,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p3_cfsr = g_last_cfsr;
    uint32_t p3_mmfar = g_last_mmfar;

    uart0_puts("CHECK,digest_ok=");
    uart0_put_u32(digest_ok);
    uart0_puts(",svc_count=");
    uart0_put_u32(g_svc_count);
    uart0_puts(",memmanage_count=");
    uart0_put_u32(g_memmanage_count);
    uart0_puts("\n");

    uart0_puts("PROBE,name=daccviol_core_secret,trapped=");
    uart0_put_u32((p1_rc == 0xFFFFFFFFu && (p1_cfsr & 0x02u) != 0u) ? 1u : 0u);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p1_cfsr);
    uart0_puts(",mmfar=");
    uart0_put_hex32(p1_mmfar);
    uart0_puts(",secret_intact=");
    uart0_put_u32(secret_intact);
    uart0_puts("\n");

    uart0_puts("PROBE,name=iaccviol_nx_arena,trapped=");
    uart0_put_u32((p2_rc == 0xFFFFFFFFu && (p2_cfsr & 0x01u) != 0u) ? 1u : 0u);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p2_cfsr);
    uart0_puts("\n");

    uart0_puts("PROBE,name=daccviol_mmio_uart,trapped=");
    uart0_put_u32((p3_rc == 0xFFFFFFFFu && (p3_cfsr & 0x02u) != 0u && p3_mmfar == 0x40004000u) ? 1u : 0u);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p3_cfsr);
    uart0_puts(",mmfar=");
    uart0_put_hex32(p3_mmfar);
    uart0_puts("\n");

    uart0_puts("DONE\n");
    return (digest_ok && secret_intact && g_memmanage_count == 3u) ? 0 : 1;
}
