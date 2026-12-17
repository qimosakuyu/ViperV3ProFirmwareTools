/*
 * Razer Viper V3 Pro (00C0/00C1, nRF52840, Focus Pro 35K)
 * v1.17.00-r3 Unified 1K / 2K / 4K + Opt-In 8K Green Frame Sync Engine
 *
 * Key architecture & L3 hardening:
 *  - Cold-boot SAFE DEFAULT OFF for both <=4K and 8K (zero non-volatile Flash writes)
 *  - Mode-aware D=2 (<=4000 DPI: T01/T04/T07/T10) vs D=1 (>4000 DPI) scaling via 0x2000020A
 *  - Opt-in 8K (FS_FLAG_ALLOW_8K, bit 6): 16k FPS (ft=62.5us, nf=2 per 125us sub-slot)
 *    evaluated & written strictly in RADIO-free Sub-slots 0 & 2 (t_read<65 or 255..295us)
 *  - Live hardware GPIOTE_CONFIG0 & PPI_CHEN auto-recovery after sleep/wake uninit
 *  - Bypass-return & mode_interp/16B6C/replay cur_p invalidation (PRIMASK-protected)
 *  - Mode-aware 0B:86 op=0x10 disable restore (gated on active/modified state)
 *  - O(1) SDIV modulo phase folding + guarded cross-slot TIMER4 unfold
 *  - Wrap-immune CPU spin counters in fs_spi_wr2_locked + EVENTS_STOP/END readback barriers
 *  - PRIMASK critical section in fs_cmd_handler + tri-state fs_write_p_atomic (OK/BUSY/FAULT)
 */

#include <stdint.h>

/* ---- Hardware MMIO ---- */
#define GPIOTE_EVENTS_IN0    (*(volatile uint32_t *)0x40006100U)
#define GPIOTE_CONFIG0       (*(volatile uint32_t *)0x40006510U)
#define GPIOTE_CFG_P100_FALL 0x00022001U /* MODE=1(Event), PSEL=0, PORT=1(P1.00), POL=2(HiToLo) */

#define PPI_CHEN             (*(volatile uint32_t *)0x4001F500U)
#define PPI_CHENSET          (*(volatile uint32_t *)0x4001F504U)
#define PPI_CHENCLR          (*(volatile uint32_t *)0x4001F508U)
#define PPI_CH8_EEP          (*(volatile uint32_t *)0x4001F550U)
#define PPI_CH8_TEP          (*(volatile uint32_t *)0x4001F554U)
#define PPI_CH8_MASK         (1U << 8)

#define TIMER4_CAPTURE1      (*(volatile uint32_t *)0x4001B044U)
#define TIMER4_CAPTURE2      (*(volatile uint32_t *)0x4001B048U)
#define TIMER4_CC1           (*(volatile uint32_t *)0x4001B544U)
#define TIMER4_CC2           (*(volatile uint32_t *)0x4001B548U)

#define SPIM3_TASKS_START    (*(volatile uint32_t *)0x4002F010U)
#define SPIM3_TASKS_STOP     (*(volatile uint32_t *)0x4002F014U)
#define SPIM3_EVENTS_STOP    (*(volatile uint32_t *)0x4002F104U)
#define SPIM3_EVENTS_END     (*(volatile uint32_t *)0x4002F118U)
#define SPIM3_INTENSET       (*(volatile uint32_t *)0x4002F304U)
#define SPIM3_INTENCLR       (*(volatile uint32_t *)0x4002F308U)
#define SPIM3_RXD_PTR        (*(volatile uint32_t *)0x4002F534U)
#define SPIM3_RXD_MAXCNT     (*(volatile uint32_t *)0x4002F538U)
#define SPIM3_TXD_PTR        (*(volatile uint32_t *)0x4002F544U)
#define SPIM3_TXD_MAXCNT     (*(volatile uint32_t *)0x4002F548U)

#define NVIC_ICPR1           (*(volatile uint32_t *)0xE000E284U) /* IRQ 47 = bit 15 */

/* ---- Stock SRAM & Functions ---- */
#define STK_TRANSPORT_MODE   (*(volatile uint8_t  *)0x20000044U)
#define STK_SENSOR_MODE      (*(volatile uint8_t  *)0x2000020AU) /* Active table ID 0x00..0x0D */
#define STK_SPI_BUSY_ADDR    ((volatile uint8_t   *)0x2000021BU)
#define STK_POLL_INTERVAL    (*(volatile uint16_t *)0x2000188EU) /* 1=8K, 2=4K, 4=2K, 8=1K */
#define STK_TBASE_US         (*(volatile uint16_t *)0x200018C4U)
#define STK_HALF_SLOT        (*(volatile uint8_t  *)0x200018D6U)
#define STK_RF_STATE         (*(volatile uint32_t *)0x20002330U)
#define STK_SPI_TX_BUF       ((volatile uint8_t   *)0x2000C000U)
#define STK_SPI_RX_BUF       ((volatile uint8_t   *)0x2000E000U)

typedef void (*fn_void_t)(void);
typedef void (*fn_u32_t)(uint32_t);

#define CALL_MOTION_BURST_POLL() ((fn_void_t)0x2002C3C9U)()
#define CALL_GPIO_OUTCLR(pin)    ((fn_u32_t)0x2002BFC7U)(pin)
#define CALL_GPIO_OUTSET(pin)    ((fn_u32_t)0x2002C2E9U)(pin)
#define CALL_DELAY_US(us)        ((fn_u32_t)0x2002C325U)(us)

#define PIN_SPIM3_CSN        0x11U /* P0.17 */
#define STOCK_P_REG          0x28U /* Stock >4000 DPI 1K/2K/4K 07:42 value */

/* ---- Frame Sync State Struct at 0x2003FF40 (exact 64 bytes) ---- */
#define FS_STATE_VA          0x2003FF40U
#define FS_MAGIC1            0x4653594EU /* "FSYN" */
#define FS_MAGIC2            0xB9ACA6B1U /* ~FS_MAGIC1 */

#define FS_FLAG_ENABLE       (1U << 0)
#define FS_FLAG_LOCKED       (1U << 1)
#define FS_FLAG_HW_ARMED     (1U << 2)
#define FS_FLAG_FAULT_LATCH  (1U << 3)
#define FS_FLAG_IDLE_HOLD    (1U << 4)
#define FS_FLAG_MANUAL_P     (1U << 5) /* Host explicitly pinned p_nom/ft_us via 0x10 */
#define FS_FLAG_ALLOW_8K     (1U << 6) /* Opt-in 8K (125us) wireless Frame Sync */

#define FS_WR_FAULT          0U
#define FS_WR_OK             1U
#define FS_WR_BUSY           2U

typedef struct {
    uint32_t magic1;         /* +0x00 */
    uint32_t magic2;         /* +0x04 */
    uint8_t  flags;          /* +0x08: FS_FLAG_* */
    uint8_t  target_margin;  /* +0x09: desired us before Motion_Burst (default 18) */
    uint8_t  p_nom;          /* +0x0A: nominal 07:42 value */
    uint8_t  ft_us;          /* +0x0B: nominal frame period us */
    uint8_t  cur_p;          /* +0x0C: last written 07:42 (0xFF = unknown) */
    uint8_t  want_p;         /* +0x0D: next desired 07:42 */
    uint8_t  p_min;          /* +0x0E: lower clamp for 07:42 */
    uint8_t  p_max;          /* +0x0F: upper clamp for 07:42 */
    uint8_t  lock_streak;    /* +0x10: consecutive in-lock reads */
    uint8_t  no_edge_cnt;    /* +0x11: consecutive reads without MOTION falling edge */
    uint8_t  fault_cnt;      /* +0x12: consecutive HW SPI fault counter (>=3 latches) */
    uint8_t  ojump;          /* +0x13: outlier 1-edge holdback flag */
    uint8_t  busy;           /* +0x14: Bug A re-entrancy guard */
    uint8_t  burst_us;       /* +0x15: estimated burst duration us (default 8) */
    uint16_t slot_us;        /* +0x16: last observed TIMER0 slot length us */
    int32_t  r_q16;          /* +0x18: PI integrator (Q16 steps/read) */
    int32_t  acc_q16;        /* +0x1C: 1st-order sigma-delta accumulator */
    int16_t  last_err_us;    /* +0x20: last folded phase error (us) */
    int16_t  min_err_us;     /* +0x22: telemetry min phase error (us) */
    int16_t  max_err_us;     /* +0x24: telemetry max phase error (us) */
    uint16_t adjust_cnt;     /* +0x26: total 07:42 writes applied */
    uint16_t fault_total;    /* +0x28: cumulative HW SPI faults */
    uint16_t last_edge_us;   /* +0x2A: last captured TIMER4.CC1 */
    uint16_t last_read_us;   /* +0x2C: last captured TIMER4.CC2 */
    uint16_t active_rate;    /* +0x2E: last active polling interval code */
    int32_t  ravg_q16;       /* +0x30: slow-averaged integrator */
    uint8_t  p_span;         /* +0x34: symmetric clamp span around p_nom */
    uint8_t  active_mode;    /* +0x35: last observed STK_SENSOR_MODE (0xFF = unset) */
    uint8_t  pad[10];        /* +0x36..0x3F: pad to exact 64 bytes */
} fs_state_t;

_Static_assert(sizeof(fs_state_t) == 64, "fs_state_t must be 64 bytes");

#define FS ((fs_state_t *)FS_STATE_VA)

/* ---- Inline Primitives ---- */
static inline uint32_t fs_irq_save(void) {
    uint32_t primask;
    __asm__ volatile ("mrs %0, primask\ncpsid i\n" : "=r"(primask) :: "memory");
    return primask;
}

static inline void fs_irq_restore(uint32_t primask) {
    __asm__ volatile ("msr primask, %0\n" :: "r"(primask) : "memory");
}

static inline __attribute__((always_inline)) uint32_t fs_is_d2_mode(uint8_t mode) {
    /* v1.15.09/v1.16.00 sets D=2 (06:62=02, 06:53=02 -> 2.50us/step) on <=4000 DPI tables */
    return (mode == 0x02U || mode == 0x05U || mode == 0x08U || mode == 0x0BU) ? 1U : 0U;
}

static inline __attribute__((always_inline)) uint8_t fs_stock_p_for_mode(uint8_t mode) {
    if (fs_is_d2_mode(mode)) {
        return 0x14U; /* 20 (D=2 -> 50.00 us) */
    }
    if (mode == 0x0CU || mode == 0x0DU) {
        return 0x25U; /* 37 (D=1 -> 46.25 us, 8K/Wired >4000 DPI) */
    }
    return STOCK_P_REG; /* 0x28 = 40 (D=1 -> 50.00 us) */
}

static inline int fs_try_lock_spi(void) {
    uint32_t v, res;
    __asm__ volatile (
        "ldrexb %0, [%2]\n"
        "cmp    %0, #0\n"
        "bne    1f\n"
        "movs   %0, #1\n"
        "strexb %1, %0, [%2]\n"
        "b      2f\n"
        "1:\n"
        "clrex\n"
        "movs   %1, #1\n"
        "2:\n"
        : "=&r"(v), "=&r"(res)
        : "r"(STK_SPI_BUSY_ADDR)
        : "cc", "memory"
    );
    return (res == 0);
}

static inline void fs_unlock_spi(void) {
    __asm__ volatile ("dmb" ::: "memory");
    *STK_SPI_BUSY_ADDR = 0;
}

static inline uint32_t fs_t4_now(void) {
    TIMER4_CAPTURE2 = 1U;
    return TIMER4_CC2;
}

/* ---- .text.spi (SLOT_T03: 0x200228B8, max 812 B) ---- */

__attribute__((section(".text.spi"), noinline))
static void fs_update_p_bounds(fs_state_t *s) {
    uint8_t span = (s->p_span >= 1U && s->p_span <= 20U) ? s->p_span : 6U;
    s->p_min = (s->p_nom > span + 8U) ? (uint8_t)(s->p_nom - span) : 8U;
    s->p_max = (s->p_nom + span < 250U) ? (uint8_t)(s->p_nom + span) : 250U;
}

/* Wrap-immune bounded-spin polled 2-byte SPIM3 write while caller holds 0x2000021B == 1 */
__attribute__((section(".text.spi"), noinline))
static uint32_t fs_spi_wr2_locked(uint8_t reg, uint8_t val) {
    uint32_t ok = 0U;
    uint32_t saved_inten = SPIM3_INTENSET & 0x40U;

    SPIM3_INTENCLR = 0x40U;
    SPIM3_EVENTS_END = 0U;
    SPIM3_EVENTS_STOP = 0U;

    STK_SPI_TX_BUF[0] = (uint8_t)(reg | 0x80U);
    STK_SPI_TX_BUF[1] = val;
    SPIM3_TXD_PTR = (uint32_t)STK_SPI_TX_BUF;
    SPIM3_TXD_MAXCNT = 2U;
    SPIM3_RXD_PTR = (uint32_t)STK_SPI_RX_BUF;
    SPIM3_RXD_MAXCNT = 0U;

    CALL_GPIO_OUTCLR(PIN_SPIM3_CSN);
    SPIM3_TASKS_START = 1U;

    /* Wrap-immune bounded spin (~40-50 us @ 64 MHz; immune to TIMER4 slot resets) */
    for (uint32_t spins = 0U; spins < 600U; spins++) {
        if (SPIM3_EVENTS_END) {
            ok = 1U;
            break;
        }
    }
    if (!ok) {
        SPIM3_TASKS_STOP = 1U;
        for (uint32_t s2 = 0U; s2 < 200U; s2++) {
            if (SPIM3_EVENTS_STOP) {
                break;
            }
        }
        SPIM3_EVENTS_STOP = 0U;
        (void)SPIM3_EVENTS_STOP;
    }

    /* Unconditionally clear EVENTS_END + readback barrier before restoring IRQ 47 */
    SPIM3_EVENTS_END = 0U;
    (void)SPIM3_EVENTS_END;

    CALL_DELAY_US(1U);
    CALL_GPIO_OUTSET(PIN_SPIM3_CSN);
    CALL_DELAY_US(3U);

    NVIC_ICPR1 = (1U << 15);
    if (saved_inten) {
        SPIM3_INTENSET = 0x40U;
    }
    return ok;
}

/* Tri-state atomic 3-write transaction: 1=OK, 2=BUSY (benign contention), 0=HW_FAULT */
__attribute__((section(".text.spi"), noinline))
uint32_t fs_write_p_atomic(uint8_t p_val) {
    uint32_t rc;
    if (!fs_try_lock_spi()) {
        return FS_WR_BUSY;
    }

    if (fs_spi_wr2_locked(0x7FU, 0x07U)) {
        uint32_t ok_p = fs_spi_wr2_locked(0x42U, p_val);
        /* Bug D: unconditional Bank 0 restore with 1 immediate retry on failure */
        uint32_t ok_b0 = fs_spi_wr2_locked(0x7FU, 0x00U);
        if (!ok_b0) {
            ok_b0 = fs_spi_wr2_locked(0x7FU, 0x00U);
        }
        rc = (ok_p && ok_b0) ? FS_WR_OK : FS_WR_FAULT;
    } else {
        rc = FS_WR_FAULT;
    }

    fs_unlock_spi();
    return rc;
}

__attribute__((section(".text.spi"), noinline))
void fs_hw_arm(fs_state_t *s, uint32_t arm) {
    if (arm) {
        if (!(s->flags & FS_FLAG_HW_ARMED) ||
            GPIOTE_CONFIG0 != GPIOTE_CFG_P100_FALL ||
            !(PPI_CHEN & PPI_CH8_MASK)) {
            PPI_CHENCLR = PPI_CH8_MASK;
            GPIOTE_CONFIG0 = GPIOTE_CFG_P100_FALL;
            GPIOTE_EVENTS_IN0 = 0U;
            PPI_CH8_EEP = (uint32_t)&GPIOTE_EVENTS_IN0;
            PPI_CH8_TEP = (uint32_t)&TIMER4_CAPTURE1;
            PPI_CHENSET = PPI_CH8_MASK;
            s->flags |= FS_FLAG_HW_ARMED;
        }
    } else {
        if ((s->flags & FS_FLAG_HW_ARMED) ||
            GPIOTE_CONFIG0 == GPIOTE_CFG_P100_FALL ||
            (PPI_CHEN & PPI_CH8_MASK)) {
            PPI_CHENCLR = PPI_CH8_MASK;
            GPIOTE_CONFIG0 = 0U;
            GPIOTE_EVENTS_IN0 = 0U;
            s->flags &= (uint8_t)~FS_FLAG_HW_ARMED;
        }
    }
}

__attribute__((section(".text.spi"), noinline))
void fs_init_defaults(fs_state_t *s) {
    uint32_t *p = (uint32_t *)s;
    for (uint32_t i = 0U; i < 16U; i++) {
        p[i] = 0U;
    }
    s->magic1 = FS_MAGIC1;
    s->magic2 = FS_MAGIC2;
    s->flags = 0U;            /* SAFE DEFAULT: OFF on cold boot (both <=4K and 8K) */
    s->target_margin = 18U;
    s->p_nom = STOCK_P_REG;   /* 40 (0x28) */
    s->ft_us = 50U;
    s->cur_p = 0xFFU;
    s->want_p = STOCK_P_REG;
    s->p_span = 6U;
    s->active_mode = 0xFFU;
    fs_update_p_bounds(s);
    s->burst_us = 8U;
    s->min_err_us = 32767;
    s->max_err_us = -32768;
}

/* Called from Thread Mode after mode_interp/16B6C/replay; PRIMASK-protected */
__attribute__((section(".text.spi"), noinline))
void fs_invalidate_cur_p(void) {
    uint32_t pm = fs_irq_save();
    fs_state_t *s = FS;
    if (s->magic1 == FS_MAGIC1 && s->magic2 == FS_MAGIC2) {
        s->cur_p = 0xFFU;
        s->lock_streak = 0U;
        s->flags &= (uint8_t)~FS_FLAG_LOCKED;
    }
    fs_irq_restore(pm);
}

/* ---- .text.pll (SLOT_T04: 0x20022D04, max 810 B) ---- */
__attribute__((section(".text.pll"), noinline))
static uint32_t fs_step_pll(fs_state_t *s, uint32_t t_read, uint16_t slot, uint8_t shift_pack, uint8_t ft) {
    uint8_t shift = shift_pack & 0x0FU;
    uint8_t d2 = shift_pack >> 4;
    uint8_t gshift = shift + d2;
    uint8_t phold_thr = (uint8_t)(80U >> shift);
    int32_t up_q16 = 0;

    if (!GPIOTE_EVENTS_IN0) {
        if (s->no_edge_cnt < 255U) {
            s->no_edge_cnt++;
        }
        if (s->no_edge_cnt >= 4U) {
            s->lock_streak = 0U;
            s->flags &= (uint8_t)~FS_FLAG_LOCKED;
        }
        if (s->no_edge_cnt >= phold_thr) {
            s->flags |= FS_FLAG_IDLE_HOLD;
            s->acc_q16 = 0;
            return 0U;
        }
    } else {
        uint32_t t_edge = TIMER4_CC1;
        GPIOTE_EVENTS_IN0 = 0U;
        s->no_edge_cnt = 0U;
        s->flags &= (uint8_t)~FS_FLAG_IDLE_HOLD;
        s->last_edge_us = (uint16_t)t_edge;

        /* Guarded cross-slot TIMER4 unfold (+16us guard prevents false unfold on same-slot edge) */
        int32_t edge = (int32_t)t_edge;
        if (edge > (int32_t)t_read + 16 && edge <= (int32_t)slot + 8) {
            edge -= (int32_t)slot;
        }

        /* Clamp effective target_margin safely inside ft - burst_us - 4 */
        int32_t max_m = (int32_t)ft - (int32_t)s->burst_us - 4;
        if (max_m < 4) { max_m = 4; }
        int32_t eff_margin = ((int32_t)s->target_margin > max_m) ? max_m : (int32_t)s->target_margin;

        /* O(1) SDIV modulo fold into [-ft/2, +ft/2] (immune to stale/glitch timestamps) */
        int32_t target_t = (int32_t)t_read - (int32_t)s->burst_us - eff_margin;
        int32_t half_ft = (int32_t)(ft >> 1);
        int32_t diff = (target_t - edge) % (int32_t)ft;
        if (diff > half_ft)       { diff -= (int32_t)ft; }
        else if (diff < -half_ft) { diff += (int32_t)ft; }

        int32_t err = -diff;

        int32_t de = (err - (int32_t)s->last_err_us) % (int32_t)ft;
        if (de > half_ft)       { de -= (int32_t)ft; }
        else if (de < -half_ft) { de += (int32_t)ft; }
        if (de < 0) { de = -de; }

        /* Link outlier & lock windows to D=2 (2.50us/step) so 1-step quantization never self-excites */
        int32_t ojump_thr = d2 ? 20 : ((ft > 40U) ? 15 : (int32_t)(ft / 3U));
        if (s->lock_streak >= 8U && de > ojump_thr && !s->ojump) {
            s->ojump = 1U;
        } else {
            s->ojump = 0U;
            s->last_err_us = (int16_t)err;
            if (err < s->min_err_us) { s->min_err_us = (int16_t)err; }
            if (err > s->max_err_us) { s->max_err_us = (int16_t)err; }

            int32_t aerr = (err < 0) ? -err : err;
            int32_t lock_win = (int32_t)(ft >> 3);
            int32_t min_lw = d2 ? 9 : 4;
            if (lock_win < min_lw) { lock_win = min_lw; }
            if (aerr <= lock_win) {
                if (s->lock_streak < 255U) { s->lock_streak++; }
            } else {
                s->lock_streak = 0U;
            }

            int32_t trk_win = d2 ? 12 : 8;
            uint32_t trk = (aerr <= trk_win && s->lock_streak >= 8U) ? 1U : 0U;
            if (trk) { s->flags |= FS_FLAG_LOCKED; }
            else     { s->flags &= (uint8_t)~FS_FLAG_LOCKED; }

            int32_t ec = err;
            int32_t clim = (int32_t)(ft / 3U);
            if (ec > clim)  { ec = clim; }
            if (ec < -clim) { ec = -clim; }

            int32_t kp = (trk ? 1280 : 4096) >> gshift;
            int32_t ki = (trk ? 32   : (aerr < (int32_t)(ft >> 2) ? 96 : 0)) >> gshift;

            int32_t r = s->r_q16 + ki * ec;
            if (r > 62259)  { r = 62259; }
            if (r < -62259) { r = -62259; }
            s->r_q16 = r;
            if (trk) {
                s->ravg_q16 += (r - s->ravg_q16) >> 9;
            }
            up_q16 = kp * ec;
        }
    }

    int32_t rnow = (s->no_edge_cnt >= (uint8_t)(8U >> shift) && s->ravg_q16 != 0)
                   ? s->ravg_q16 : s->r_q16;
    int32_t a = s->acc_q16 + up_q16 + rnow;
    int32_t dp = (a >= 32768) ? 1 : ((a < -32768) ? -1 : 0);
    int32_t rem = a - (dp << 16);
    if (rem > 32768)  { rem = 32768; }
    if (rem < -32768) { rem = -32768; }
    s->acc_q16 = rem;

    int32_t want = (int32_t)s->p_nom - dp;
    if (want < (int32_t)s->p_min) { want = (int32_t)s->p_min; }
    if (want > (int32_t)s->p_max) { want = (int32_t)s->p_max; }
    s->want_p = (uint8_t)want;
    return 1U;
}

/* ---- .text.hot (SLOT_T01: 0x20022018, max 832 B) ---- */
__attribute__((section(".text.hot"), noinline))
void fs_post_burst_hook(void) {
    /* 1. Always run unmodified stock motion_burst_poll() first */
    CALL_MOTION_BURST_POLL();

    fs_state_t *s = FS;
    if (s->magic1 != FS_MAGIC1 || s->magic2 != FS_MAGIC2) {
        return;
    }
    if (!(s->flags & FS_FLAG_ENABLE) || (s->flags & FS_FLAG_FAULT_LATCH)) {
        fs_hw_arm(s, 0U);
        return;
    }

    /* Bug A: hard non-reentrant guard with compiler barriers */
    if (s->busy) {
        return;
    }
    s->busy = 1U;
    __asm__ volatile ("" ::: "memory");

    /* Rate gate: 1K/2K/4K by default; 8K (rate==1) only when FS_FLAG_ALLOW_8K is set */
    uint16_t rate = STK_POLL_INTERVAL;
    uint16_t min_rate = (s->flags & FS_FLAG_ALLOW_8K) ? 1U : 2U;
    if (STK_TRANSPORT_MODE != 1U || STK_RF_STATE < 3U || rate < min_rate || rate > 8U) {
        fs_hw_arm(s, 0U);
        s->flags &= (uint8_t)~FS_FLAG_LOCKED;
        s->active_rate = 0U;
        s->active_mode = 0xFFU;
        s->cur_p = 0xFFU;
        __asm__ volatile ("" ::: "memory");
        s->busy = 0U;
        return;
    }

    uint32_t t_read = fs_t4_now();

    /*
     * 8K Wireless (rate==1): TIMER2 fires SWI5 at 10, 135, 260, 385 us inside 500 us TIMER0 slot.
     * Sub-slot 0 (t_read<65: ~86us before RADIO) & Sub-slot 2 (255..295: ~46us before RADIO)
     * form an exact 250 us (4 kHz) cadence locking 16 kHz (62.5 us = 125 us / 2) across all 4 sub-slots!
     * Sub-slots 1 & 3 return immediately with zero CPU/SPI impact near RADIO RX/TX.
     */
    if (rate == 1U) {
        if (!((t_read < 65U) || (t_read >= 255U && t_read < 295U))) {
            __asm__ volatile ("" ::: "memory");
            s->busy = 0U;
            return;
        }
    }

    /* Rate or DPI-band (D=1 vs D=2) change: reset loop & auto-select optimal (p_nom, ft_us) */
    uint8_t mode = STK_SENSOR_MODE;
    if (s->active_rate != rate || s->active_mode != mode) {
        s->active_rate = rate;
        s->active_mode = mode;
        s->r_q16 = 0;
        s->ravg_q16 = 0;
        s->acc_q16 = 0;
        s->lock_streak = 0U;
        s->no_edge_cnt = 0U;
        s->cur_p = 0xFFU;
        s->flags &= (uint8_t)~(FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
        if (!(s->flags & FS_FLAG_MANUAL_P)) {
            uint8_t p_d1;
            if (rate >= 8U) {
                p_d1 = 200U; s->ft_us = 250U; /* 1K: 4k-lock (nf=4) */
            } else if (rate >= 4U) {
                p_d1 = 100U; s->ft_us = 125U; /* 2K: 8k-lock (nf=4) */
            } else if (rate >= 2U) {
                p_d1 = 40U;  s->ft_us = 50U;  /* 4K: 20k-lock (nf=5) */
            } else {
                p_d1 = 50U;  s->ft_us = 63U;  /* 8K: 16k-lock (ft=62.5us, nf=2/125us, 4/250us) */
            }
            /* Account for v1.15.09/v1.16.00 D=2 (2.50us/step) on <=4000 DPI tables */
            s->p_nom = fs_is_d2_mode(mode) ? (uint8_t)(p_d1 >> 1) : p_d1;
            fs_update_p_bounds(s);
        }
    }

    /* Verify live hardware GPIOTE_CONFIG0 & PPI_CHEN (auto-recovers after sleep/wake uninit) */
    fs_hw_arm(s, 1U);

    uint16_t tbase = STK_TBASE_US;
    if (tbase < 450U || tbase > 550U) {
        tbase = 500U;
    }
    uint16_t slot = STK_HALF_SLOT ? (uint16_t)(tbase - 250U) : tbase;
    s->slot_us = slot;
    s->last_read_us = (uint16_t)t_read;

    uint8_t shift = ((rate >= 8U) ? 2U : (rate >= 4U ? 1U : 0U)) | (uint8_t)(fs_is_d2_mode(mode) << 4);
    uint8_t ft = s->ft_us;
    if (ft < 25U || ft > 250U) {
        ft = 50U;
    }

    if (!fs_step_pll(s, t_read, slot, shift, ft)) {
        __asm__ volatile ("" ::: "memory");
        s->busy = 0U;
        return;
    }

    /* Bug B & C: Only write 07:42 if changed AND safe headroom remains before RADIO/TIMER0 */
    if (s->want_p != s->cur_p) {
        uint32_t now_us = fs_t4_now();
        uint32_t safe_win = (rate == 1U)
            ? ((now_us < 65U) || (now_us >= 255U && now_us < 285U))
            : (now_us + 60U <= (uint32_t)slot);
        if (safe_win) {
            uint32_t rc = fs_write_p_atomic(s->want_p);
            if (rc == FS_WR_OK) {
                s->cur_p = s->want_p;
                s->fault_cnt = 0U;
                s->adjust_cnt++;
            } else if (rc == FS_WR_FAULT) {
                s->cur_p = 0xFFU;
                s->fault_total++;
                if (++s->fault_cnt >= 3U) {
                    s->flags |= FS_FLAG_FAULT_LATCH;
                    s->flags &= (uint8_t)~(FS_FLAG_ENABLE | FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
                    s->active_rate = 0U;
                    s->active_mode = 0xFFU;
                    fs_hw_arm(s, 0U);
                }
            }
            /* rc == FS_WR_BUSY: benign contention -> skip this slot without faulting */
        }
    }

    __asm__ volatile ("" ::: "memory");
    s->busy = 0U;
}

/* ---- .text.cmd (SLOT_T02: 0x20022478, max 800 B) ---- */
__attribute__((section(".text.cmd"), noinline))
uint32_t fs_cmd_handler(uint8_t *args) {
    fs_state_t *s = FS;
    uint8_t op = args[0];
    uint32_t need_restore_p = 0U;
    uint8_t restore_p = STOCK_P_REG;

    /* PRIMASK critical section prevents SWI5_EGU5 preemption & torn telemetry reads */
    uint32_t pm = fs_irq_save();
    if (s->magic1 != FS_MAGIC1 || s->magic2 != FS_MAGIC2) {
        fs_init_defaults(s);
    }

    if (op == 0x10U) {
        uint8_t req_flags = args[1];
        uint8_t cur_mode = STK_SENSOR_MODE;
        if (req_flags & (1U << 2)) {
            s->flags &= (uint8_t)~(FS_FLAG_FAULT_LATCH | FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
            s->fault_cnt = 0U;
            s->no_edge_cnt = 0U;
            s->ojump = 0U;
            s->last_err_us = 0;
            s->r_q16 = 0;
            s->ravg_q16 = 0;
            s->acc_q16 = 0;
            s->lock_streak = 0U;
            s->min_err_us = 32767;
            s->max_err_us = -32768;
            s->adjust_cnt = 0U;
            s->fault_total = 0U;
        }
        if (args[2] >= 6U && args[2] <= 60U) {
            s->target_margin = args[2];
        }
        if (args[5] >= 1U && args[5] <= 20U) {
            s->p_span = args[5];
            fs_update_p_bounds(s);
        }
        if (args[3] >= 16U && args[3] <= 240U) {
            s->p_nom = args[3];
            s->flags |= FS_FLAG_MANUAL_P;
            fs_update_p_bounds(s);
            s->cur_p = 0xFFU;
            if (args[4] == 0U) {
                /* Auto-derive ft_us = 1.25 * P * D (clamped 25..250) */
                uint32_t ft_calc = fs_is_d2_mode(cur_mode)
                    ? (((uint32_t)args[3] * 5U + 1U) >> 1)
                    : (((uint32_t)args[3] * 5U + 2U) >> 2);
                if (ft_calc < 25U)  { ft_calc = 25U; }
                if (ft_calc > 250U) { ft_calc = 250U; }
                s->ft_us = (uint8_t)ft_calc;
            }
        } else if (req_flags & (1U << 3)) {
            /* Bit 3 = clear MANUAL_P and return to auto rate-matched table */
            s->flags &= (uint8_t)~FS_FLAG_MANUAL_P;
            s->active_rate = 0U;
        }
        if (args[4] >= 25U && args[4] <= 250U) {
            s->ft_us = args[4];
        }
        /* Opt-in 8K flag (bit 6) */
        if (req_flags & FS_FLAG_ALLOW_8K) {
            s->flags |= FS_FLAG_ALLOW_8K;
        } else {
            s->flags &= (uint8_t)~FS_FLAG_ALLOW_8K;
        }
        if (req_flags & FS_FLAG_ENABLE) {
            /* Do not re-enable while FAULT_LATCH is active (must pass bit 2 to clear first) */
            if (!(s->flags & FS_FLAG_FAULT_LATCH)) {
                s->flags |= FS_FLAG_ENABLE;
            }
        } else {
            /* Gate SPI restore on active or modified state; compute mode-appropriate stock P */
            if ((s->flags & FS_FLAG_ENABLE) || s->cur_p != 0xFFU) {
                need_restore_p = 1U;
                restore_p = fs_stock_p_for_mode(cur_mode);
            }
            s->flags &= (uint8_t)~(FS_FLAG_ENABLE | FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
            fs_hw_arm(s, 0U);
            s->cur_p = 0xFFU;
            s->active_rate = 0U;
            s->active_mode = 0xFFU;
        }
        args[0] = 0xAAU;
        args[1] = s->flags;
        args[2] = s->target_margin;
        args[3] = s->p_nom;
        args[4] = s->ft_us;
        fs_irq_restore(pm);

        /* Restore mode-appropriate stock 07:42 outside PRIMASK with bounded retry on BUSY */
        if (need_restore_p) {
            for (uint32_t tries = 0U; tries < 4U; tries++) {
                if (fs_write_p_atomic(restore_p) != FS_WR_BUSY) {
                    break;
                }
                CALL_DELAY_US(20U);
            }
        }
        return 2U;
    }

    if (op == 0x11U) {
        int16_t err = s->last_err_us;
        uint16_t p2p = (s->max_err_us >= s->min_err_us)
                       ? (uint16_t)(s->max_err_us - s->min_err_us) : 0U;
        uint16_t adj = s->adjust_cnt;
        uint16_t flt = s->fault_total;
        uint16_t slt = s->slot_us;
        uint16_t edg = s->last_edge_us;
        uint16_t rdu = s->last_read_us;
        uint8_t flg = s->flags;
        uint8_t mrg = s->target_margin;
        uint8_t lks = s->lock_streak;
        uint8_t cp  = s->cur_p;
        uint8_t wp  = s->want_p;
        uint8_t pn  = s->p_nom;
        uint8_t ftu = s->ft_us;
        uint8_t ar  = (uint8_t)s->active_rate;
        uint8_t psp = s->p_span;
        uint8_t am  = s->active_mode;
        fs_irq_restore(pm);

        args[0]  = 0xAAU;
        args[1]  = flg;
        args[2]  = mrg;
        args[3]  = lks;
        args[4]  = cp;
        args[5]  = wp;
        args[6]  = (uint8_t)(err & 0xFF);
        args[7]  = (uint8_t)((err >> 8) & 0xFF);
        args[8]  = (uint8_t)(p2p & 0xFFU);
        args[9]  = (uint8_t)((p2p >> 8) & 0xFFU);
        args[10] = (uint8_t)(adj & 0xFFU);
        args[11] = (uint8_t)((adj >> 8) & 0xFFU);
        args[12] = (uint8_t)(flt & 0xFFU);
        args[13] = (uint8_t)((flt >> 8) & 0xFFU);
        args[14] = (uint8_t)(slt & 0xFFU);
        args[15] = (uint8_t)((slt >> 8) & 0xFFU);
        args[16] = (uint8_t)(edg & 0xFFU);
        args[17] = (uint8_t)((edg >> 8) & 0xFFU);
        args[18] = (uint8_t)(rdu & 0xFFU);
        args[19] = (uint8_t)((rdu >> 8) & 0xFFU);
        args[20] = pn;
        args[21] = ftu;
        args[22] = ar;
        args[23] = psp;
        args[24] = am;
        return 2U;
    }

    if (op == 0x12U) {
        s->min_err_us = 32767;
        s->max_err_us = -32768;
        s->adjust_cnt = 0U;
        s->fault_total = 0U;
        fs_irq_restore(pm);
        args[0] = 0xAAU;
        return 2U;
    }

    fs_irq_restore(pm);
    return 5U; /* NOT_SUPPORTED */
}
