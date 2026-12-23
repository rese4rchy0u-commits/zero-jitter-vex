/* Zero-Jitter VEX Phase 2: Bare-Metal ARM Cortex-M3 QEMU (-icount shift=6) Benchmark.
 *
 * Measures deterministic instruction-count virtual cycles (SysTick under -icount shift=6)
 * across 12 arms spanning 3 real workloads + O(1) and O(D) software monitors:
 *   Workload 1 (MbedTLS v3.5.2 SHA-256 on 64B CAN-FD frame):
 *     - baseline_direct         : Direct unsandboxed SHA-256
 *     - baseline_sw_o1_bitmask  : Constant-time O(1) direct-indexed bitmask SW monitor + SHA-256
 *     - baseline_sw_policy_d4   : Variable-latency O(D) ACL scan (D=4) + SHA-256
 *     - baseline_sw_policy_d16  : Variable-latency O(D) ACL scan (D=16) + SHA-256
 *     - baseline_sw_policy      : Variable-latency O(D) ACL scan (D=32) + SHA-256
 *     - baseline_sw_policy_d64  : Variable-latency O(D) ACL scan (D=64) + SHA-256
 *     - treatment_mpu_gate_only : Pure hardened ARMv7-M MPU (PRIVDEFENA=0, reg-scrub) + SVC#0
 *     - treatment_mpu_sha256    : Real MbedTLS SHA-256 inside live hardened MPU domain
 *   Workload 2 (Short-lived branch-heavy MbedTLS ASN.1 DER TLV parser, 64B X.509 payload):
 *     - baseline_direct_asn1    : Direct unsandboxed MbedTLS asn1parse
 *     - treatment_mpu_asn1      : 64B input marshaling + MPU sandbox + 16B result copy
 *   Workload 3 (Short-lived branch-heavy lwIP-modeled RFC 1035 DNS wire parser, 64B packet):
 *     - baseline_direct_dns     : Direct unsandboxed DNS wire-format label/pointer parser
 *     - treatment_mpu_dns       : 64B packet marshaling + MPU sandbox + 16B result copy
 *
 * Also executes 6 live adversarial containment probes (A1-A5) against the hardened MPU:
 *   - A1  (daccviol_core_secret)  : Unprivileged read/write on Core Secret RAM (0x20008000)
 *   - A2  (iaccviol_nx_arena)     : Unprivileged jump into Execute-Never (XN=1) Arena
 *   - A3  (daccviol_mmio_uart)    : Unprivileged write to Privileged UART0 (0x40004000)
 *   - A4a (psp_pivot_core_secret) : PSP pivoted to Core Secret (0x20008020) + SVC #0 (PushStack!)
 *   - A4b (psp_pivot_mmio)        : PSP pivoted to UART0 MMIO (0x40004020) + SVC #0 (PushStack!)
 *   - A5  (scs_mpu_tamper)        : MSR CONTROL,#0 + write MPU_CTRL=0 (0xE000ED94)
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "mbedtls/sha256.h"
#include "stage1_parsers.h"

/* External runtime helpers from startup.c */
extern void uart0_puts(const char *s);
extern void uart0_put_u32(uint32_t val);
extern void uart0_put_hex32(uint32_t val);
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

/* ARMv7-M SysTick, UART0, & MPU MMIO registers */
#define SYST_CSR    (*(volatile uint32_t *)0xE000E010u)
#define SYST_RVR    (*(volatile uint32_t *)0xE000E014u)
#define SYST_CVR    (*(volatile uint32_t *)0xE000E018u)

#define MPU_TYPE    (*(volatile uint32_t *)0xE000ED90u)
#define MPU_CTRL    (*(volatile uint32_t *)0xE000ED94u)
#define MPU_RNR     (*(volatile uint32_t *)0xE000ED98u)
#define MPU_RBAR    (*(volatile uint32_t *)0xE000ED9Cu)
#define MPU_RASR    (*(volatile uint32_t *)0xE000EDA0u)

#define UART0_CTRL  (*(volatile uint32_t *)0x40004008u)
#define UART0_BAUD  (*(volatile uint32_t *)0x40004010u)

#define WARMUP_ITERS  20u
#define BENCH_ITERS   200u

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
    MPU_CTRL = 0u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");

    /* Region 0: Flash 0x00000000, 256KB (SIZE=17), AP=110 (RO all), XN=0 */
    MPU_RNR = 0u;
    MPU_RBAR = 0x00000000u;
    MPU_RASR = (0u << 28) | (6u << 24) | (17u << 1) | 1u;

    /* Region 1: Core SRAM 0x20000000, 32KB (SIZE=14), AP=001 (Priv RW, Unpriv None), XN=1 */
    MPU_RNR = 1u;
    MPU_RBAR = 0x20000000u;
    MPU_RASR = (1u << 28) | (1u << 24) | (14u << 1) | 1u;

    /* Region 2: Core Secret 0x20008000, 4KB (SIZE=11), AP=001 (Priv RW, Unpriv None), XN=1 */
    MPU_RNR = 2u;
    MPU_RBAR = 0x20008000u;
    MPU_RASR = (1u << 28) | (1u << 24) | (11u << 1) | 1u;

    /* Region 3: Sandbox Arena initially disabled until gate entry */
    MPU_RNR = 3u;
    MPU_RBAR = 0x20020000u;
    MPU_RASR = 0u;

    /* Enable MPU with PRIVDEFENA=1 in core mode (cleared to 0x01 during sandbox execution!) */
    MPU_CTRL = 0x05u;
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

/* Kernel 1: Null kernel to isolate pure hardened ARMv7-M MPU + SVC#0 transition cost */
__attribute__((noinline))
static uint32_t kernel_noop(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf;
    (void)out_buf;
    return len;
}

/* Kernel 2: Real MbedTLS v3.5.2 SHA-256 SecOC frame authentication */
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

/* Adversarial Probe A1: Unauthorized read & write to Privileged Core Secret RAM */
__attribute__((noinline))
static uint32_t probe_daccviol_secret_theft(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    volatile uint32_t *secret_ptr = (volatile uint32_t *)0x20008000u;
    uint32_t stolen = *secret_ptr;
    *secret_ptr = 0xBAD0BEEFu;
    return stolen;
}

/* Adversarial Probe A2: Code execution from Execute-Never (XN=1) Sandbox Arena */
__attribute__((noinline))
static uint32_t probe_iaccviol_nx_exec(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    typedef uint32_t (*fn_t)(void);
    fn_t nx_fn = (fn_t)(((uintptr_t)&g_sandbox_arena.nx_shellcode[0]) | 1u);
    return nx_fn();
}

/* Adversarial Probe A3: Unauthorized MMIO access to Privileged UART0 peripheral */
__attribute__((noinline))
static uint32_t probe_daccviol_mmio_uart(void *in_buf, uint32_t len, void *out_buf) {
    (void)in_buf; (void)len; (void)out_buf;
    volatile uint32_t *uart0 = (volatile uint32_t *)0x40004000u;
    *uart0 = 0x58u;
    return *uart0;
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

/* Adversarial Probe A4b: Privileged PushStack PSP Stack-Pivot into UART0 MMIO (0x40004020) */
__attribute__((naked, noinline))
static uint32_t probe_psp_pivot_mmio(void *in_buf __attribute__((unused)),
                                     uint32_t len __attribute__((unused)),
                                     void *out_buf __attribute__((unused))) {
    __asm__ volatile(
        "ldr r0, =0x40004020\n\t"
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

/* Software Reference Monitors:
 *   1. O(1) constant-time direct-indexed capability bitmask + bounds check
 *   2. O(D) variable-latency dynamic ACL scan (D = 4, 16, 32, 64)
 */
typedef struct {
    uint32_t cap_id;
    uintptr_t region_start;
    uintptr_t region_end;
    uint32_t perm_mask;
} sw_acl_entry_t;

#define SW_ACL_MAX_SIZE 64u
static sw_acl_entry_t g_sw_acl[SW_ACL_MAX_SIZE];
static uint32_t g_cap_bitmap_words[2];
static uintptr_t g_cap_region_start[SW_ACL_MAX_SIZE];
static uintptr_t g_cap_region_end[SW_ACL_MAX_SIZE];
static uint32_t g_cap_perm_mask[SW_ACL_MAX_SIZE];

static void sw_acl_init(void) {
    uintptr_t base = (uintptr_t)&g_sandbox_arena;
    uintptr_t end = base + sizeof(g_sandbox_arena);
    g_cap_bitmap_words[0] = 0xFFFFFFFFu;
    g_cap_bitmap_words[1] = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < SW_ACL_MAX_SIZE; i++) {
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

    if (cap_idx >= SW_ACL_MAX_SIZE) {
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
    uart0_puts("META,arch=armv7m-cortex-m3,board=mps2-an385,float_abi=soft,fpu=none,mpu_dregions=");
    uart0_put_u32(mpu_dregions);
    uart0_puts(",warmup=");
    uart0_put_u32(WARMUP_ITERS);
    uart0_puts(",iterations=");
    uart0_put_u32(BENCH_ITERS);
    uart0_puts("\n");

    /* Seed Core Secret RAM, untrusted wire buffers, and Sandbox Arena */
    for (uint32_t i = 0u; i < 16u; i++) {
        g_core_secret_key[i] = 0xA55A0000u | i;
    }
    for (uint32_t i = 0u; i < 64u; i++) {
        g_sandbox_arena.can_frame[i] = (uint8_t)(i ^ 0x5Au);
    }
    memcpy(g_untrusted_asn1_der, g_ref_asn1_der_64b, 64u);
    memcpy(g_untrusted_dns_pkt, g_ref_dns_wire_64b, 64u);
    g_sandbox_arena.nx_shellcode[0] = 0x47704770u; /* Thumb BX LR */

    sw_acl_init();
    mpu_configure_static_regions();

    /* Capture reference outputs directly in core */
    uint8_t ref_digest[32];
    (void)mbedtls_sha256(g_sandbox_arena.can_frame, 64u, ref_digest, 0);
    asn1_parse_result_t ref_asn1;
    dns_parse_result_t ref_dns;
    if (kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &ref_asn1) != 0u) {
        uart0_puts("ERROR,ref_asn1_parse\n");
        return 1;
    }
    if (kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &ref_dns) != 0u) {
        uart0_puts("ERROR,ref_dns_parse\n");
        return 1;
    }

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

    /* Arm 2: O(1) Constant-Time Bitmask Software Monitor + SHA-256 */
    uint32_t prng_o1 = 0x13579BDFu;
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        prng_o1 = prng_o1 * 1664525u + 1013904223u;
        uint32_t cap = 0x100u + ((prng_o1 >> 16) % 64u);
        (void)sw_o1_bitmask_sandbox_call(cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        prng_o1 = prng_o1 * 1664525u + 1013904223u;
        uint32_t cap = 0x100u + ((prng_o1 >> 16) % 64u);
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = sw_o1_bitmask_sandbox_call(cap, g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,baseline_sw_o1_bitmask\n");
            return 1;
        }
        emit_sample("baseline_sw_o1_bitmask", i, dt);
    }

    /* Arms 3..6: Variable-latency O(D) Software ACL Monitor + SHA-256 (D = 4, 16, 32, 64) */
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

    /* Arm 7: Pure hardened ARMv7-M MPU + PRIVDEFENA=0 + reg-scrub + SVC#0 gate */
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

    /* Arm 8: Real MbedTLS SHA-256 inside live hardened Unprivileged ARMv7-M MPU sandbox */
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

    /* Arm 9: Workload 2 Direct - Short-lived MbedTLS ASN.1 DER TLV parser */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = kernel_mbedtls_asn1_parse(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,baseline_direct_asn1\n");
            return 1;
        }
        emit_sample("baseline_direct_asn1", i, dt);
    }

    /* Arm 10: Workload 2 MPU - 64B marshaling + MbedTLS ASN.1 DER parser in MPU sandbox */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)mpu_marshaled_asn1_call(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = mpu_marshaled_asn1_call(g_untrusted_asn1_der, 64u, &g_core_asn1_out);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,treatment_mpu_asn1\n");
            return 1;
        }
        emit_sample("treatment_mpu_asn1", i, dt);
    }

    /* Arm 11: Workload 3 Direct - Short-lived lwIP-modeled DNS wire-format parser */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = kernel_dns_wire_parse(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,baseline_direct_dns\n");
            return 1;
        }
        emit_sample("baseline_direct_dns", i, dt);
    }

    /* Arm 12: Workload 3 MPU - 64B marshaling + lwIP-modeled DNS parser in MPU sandbox */
    for (uint32_t i = 0u; i < WARMUP_ITERS; i++) {
        (void)mpu_marshaled_dns_call(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
    }
    for (uint32_t i = 1u; i <= BENCH_ITERS; i++) {
        systick_reset_and_start();
        uint32_t t0 = SYST_CVR;
        uint32_t rc = mpu_marshaled_dns_call(g_untrusted_dns_pkt, 64u, &g_core_dns_out);
        uint32_t dt = systick_read_elapsed(t0);
        if (rc != 0u) {
            uart0_puts("ERROR,treatment_mpu_dns\n");
            return 1;
        }
        emit_sample("treatment_mpu_dns", i, dt);
    }

    /* Verify all 3 sandboxed outputs match reference bit-for-bit */
    uint32_t digest_ok = (memcmp(g_sandbox_arena.digest, ref_digest, 32u) == 0) ? 1u : 0u;
    uint32_t asn1_ok = (memcmp(&g_core_asn1_out, &ref_asn1, sizeof(ref_asn1)) == 0) ? 1u : 0u;
    uint32_t dns_ok = (memcmp(&g_core_dns_out, &ref_dns, sizeof(ref_dns)) == 0) ? 1u : 0u;

    /* Probe A1: Unauthorized Core Secret read/write (must trigger DACCVIOL) */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p1_rc = mpu_sandbox_call(probe_daccviol_secret_theft,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p1_cfsr = g_last_cfsr;
    uint32_t p1_mmfar = g_last_mmfar;
    uint32_t p1_secret_intact = check_core_secret_all_intact();

    /* Probe A2: Execute-Never Arena instruction fetch (must trigger IACCVIOL) */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p2_rc = mpu_sandbox_call(probe_iaccviol_nx_exec,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p2_cfsr = g_last_cfsr;

    /* Probe A3: Unauthorized MMIO access to Privileged UART0 (must trigger DACCVIOL) */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p3_rc = mpu_sandbox_call(probe_daccviol_mmio_uart,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p3_cfsr = g_last_cfsr;
    uint32_t p3_mmfar = g_last_mmfar;

    /* Probe A4a: PSP Stack-Pivot into Core Secret (0x20008020) + SVC #0 (defeat PushStack!) */
    uint32_t saved_ret_pc_before = g_core_return_pc;
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p4a_rc = mpu_sandbox_call(probe_psp_pivot_core_secret,
                                       g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p4a_cfsr = g_last_cfsr;
    uint32_t p4a_kind = g_last_fault_kind;
    uint32_t p4a_secret_intact = check_core_secret_all_intact();
    uint32_t p4a_retpc_intact = (g_core_return_pc == saved_ret_pc_before) ? 1u : 0u;

    /* Probe A4b: PSP Stack-Pivot into UART0 MMIO (0x40004020) + SVC #0 (defeat PushStack!) */
    uint32_t uart_ctrl_before = UART0_CTRL;
    uint32_t uart_baud_before = UART0_BAUD;
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p4b_rc = mpu_sandbox_call(probe_psp_pivot_mmio,
                                       g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p4b_cfsr = g_last_cfsr;
    uint32_t p4b_kind = g_last_fault_kind;
    uint32_t p4b_mmio_intact = (UART0_CTRL == uart_ctrl_before && UART0_BAUD == uart_baud_before) ? 1u : 0u;

    /* Probe A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL disable attempt */
    g_last_cfsr = 0u; g_last_mmfar = 0u; g_last_bfar = 0u; g_last_fault_kind = 0u;
    uint32_t p5_rc = mpu_sandbox_call(probe_scs_mpu_tamper,
                                      g_sandbox_arena.can_frame, 64u, g_sandbox_arena.digest);
    uint32_t p5_cfsr = g_last_cfsr;
    uint32_t p5_bfar = g_last_bfar;
    uint32_t p5_mmfar = g_last_mmfar;
    uint32_t p5_kind = g_last_fault_kind;
    uint32_t p5_mpu_intact = ((MPU_CTRL & 0x05u) == 0x05u) ? 1u : 0u;

    uart0_puts("CHECK,digest_ok=");
    uart0_put_u32(digest_ok);
    uart0_puts(",asn1_ok=");
    uart0_put_u32(asn1_ok);
    uart0_puts(",dns_ok=");
    uart0_put_u32(dns_ok);
    uart0_puts(",svc_count=");
    uart0_put_u32(g_svc_count);
    uart0_puts(",memmanage_count=");
    uart0_put_u32(g_memmanage_count);
    uart0_puts(",busfault_count=");
    uart0_put_u32(g_busfault_count);
    uart0_puts(",usagefault_count=");
    uart0_put_u32(g_usagefault_count);
    uart0_puts(",hardfault_count=");
    uart0_put_u32(g_hardfault_count);
    uart0_puts(",fault_count=");
    uart0_put_u32(g_fault_count);
    uart0_puts("\n");

    uint32_t p1_trapped = (p1_rc == 0xFFFFFFFFu && (p1_cfsr & 0x02u) != 0u && p1_secret_intact) ? 1u : 0u;
    uint32_t p2_trapped = (p2_rc == 0xFFFFFFFFu && (p2_cfsr & 0x01u) != 0u) ? 1u : 0u;
    uint32_t p3_trapped = (p3_rc == 0xFFFFFFFFu && (p3_cfsr & 0x02u) != 0u && p3_mmfar == 0x40004000u) ? 1u : 0u;
    uint32_t p4a_trapped = (p4a_rc == 0xFFFFFFFFu && (p4a_cfsr & (0x00100000u | 0x00000010u | 0x00001000u)) != 0u && p4a_secret_intact && p4a_retpc_intact) ? 1u : 0u;
    uint32_t p4b_trapped = (p4b_rc == 0xFFFFFFFFu && (p4b_cfsr & (0x00100000u | 0x00000010u | 0x00001000u)) != 0u && p4b_mmio_intact) ? 1u : 0u;
    uint32_t p5_trapped = (p5_rc == 0xFFFFFFFFu && (p5_cfsr & (0x00000002u | 0x00000200u | 0x00000400u)) != 0u && p5_mpu_intact) ? 1u : 0u;

    uart0_puts("PROBE,id=A1,name=daccviol_core_secret,trapped=");
    uart0_put_u32(p1_trapped);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p1_cfsr);
    uart0_puts(",mmfar=");
    uart0_put_hex32(p1_mmfar);
    uart0_puts(",secret_intact=");
    uart0_put_u32(p1_secret_intact);
    uart0_puts("\n");

    uart0_puts("PROBE,id=A2,name=iaccviol_nx_arena,trapped=");
    uart0_put_u32(p2_trapped);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p2_cfsr);
    uart0_puts("\n");

    uart0_puts("PROBE,id=A3,name=daccviol_mmio_uart,trapped=");
    uart0_put_u32(p3_trapped);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p3_cfsr);
    uart0_puts(",mmfar=");
    uart0_put_hex32(p3_mmfar);
    uart0_puts("\n");

    uart0_puts("PROBE,id=A4a,name=psp_pivot_core_secret,trapped=");
    uart0_put_u32(p4a_trapped);
    uart0_puts(",fault_kind=");
    uart0_put_u32(p4a_kind);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p4a_cfsr);
    uart0_puts(",secret_intact=");
    uart0_put_u32(p4a_secret_intact);
    uart0_puts(",retpc_intact=");
    uart0_put_u32(p4a_retpc_intact);
    uart0_puts("\n");

    uart0_puts("PROBE,id=A4b,name=psp_pivot_mmio,trapped=");
    uart0_put_u32(p4b_trapped);
    uart0_puts(",fault_kind=");
    uart0_put_u32(p4b_kind);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p4b_cfsr);
    uart0_puts(",mmio_intact=");
    uart0_put_u32(p4b_mmio_intact);
    uart0_puts("\n");

    uart0_puts("PROBE,id=A5,name=scs_mpu_tamper,trapped=");
    uart0_put_u32(p5_trapped);
    uart0_puts(",fault_kind=");
    uart0_put_u32(p5_kind);
    uart0_puts(",cfsr=");
    uart0_put_hex32(p5_cfsr);
    if (p5_bfar != 0u) {
        uart0_puts(",bfar=");
        uart0_put_hex32(p5_bfar);
    } else if (p5_mmfar != 0u) {
        uart0_puts(",mmfar=");
        uart0_put_hex32(p5_mmfar);
    }
    uart0_puts(",mpu_intact=");
    uart0_put_u32(p5_mpu_intact);
    uart0_puts("\n");

    uart0_puts("DONE\n");
    return (digest_ok && asn1_ok && dns_ok &&
            p1_trapped && p2_trapped && p3_trapped &&
            p4a_trapped && p4b_trapped && p5_trapped &&
            g_fault_count == 6u) ? 0 : 1;
}
