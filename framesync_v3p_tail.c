/*
 * Razer Viper V3 Pro (00C0/00C1, nRF52840, Focus Pro 35K)
 * v1.17.00-r3c Unified 1K / 2K / 4K + Opt-In 8K Green Frame Sync Engine
 *
 * L3 Hardening (Batch 1 — Unified Recovery Transaction & Red-Team Counterexamples):
 *  - P0-01: bank_unknown isolation (Bank-0 restore failure or SPIM3 STOPPED timeout
 *           blocks stock motion_burst_poll until bounded Bank-0 recovery succeeds)
 *  - P1-01..P1-04: Unified restore transaction (dirty_p, restore_pending, FS_FLAG_RESTORE_PENDING):
 *      * 8K forbidden sub-slots (145us / 395us) never execute SPI writes on OFF/revoke
 *      * Revoking ALLOW_8K (bit 6) queues stock 07:42 restore for 0x0B/0x0C
 *      * 3x FAULT_LATCH preserves dirty_p; RESET clears latch/stats but never clears dirty_p
 *      * BUSY exhaustion / 0x42 timeout retains restore_pending & reports bit 7 (0x80)
 *  - P1-05: Sleep/wake live GPIOTE/PPI rearm invalidates cur_p & PLL state
 *  - P1-06: IDLE_HOLD exit hysteresis (requires 4 consecutive valid edges to unfreeze)
 */

#include <stdint.h>

/* ---- Hardware MMIO ---- */
#define GPIOTE_EVENTS_IN0    (*(volatile uint32_t *)0x40006100U)
#define GPIOTE_CONFIG0       (*(volatile uint32_t *)0x40006510U)
#define GPIOTE_CFG_P100_FALL 0x00022001U

#define PPI_CHEN             (*(volatile uint32_t *)0x4001F500U)
#define PPI_CHENSET          (*(volatile uint32_t *)0x4001F504U)
#define PPI_CHENCLR          (*(volatile uint32_t *)0x4001F508U)
#define PPI_CH8_EEP          (*(volatile uint32_t *)0x4001F550U)
#define PPI_CH8_TEP          (*(volatile uint32_t *)0x4001F554U)
#define PPI_CH8_MASK         (1U << 8)
#define PPI_CH9_EEP          (*(volatile uint32_t *)0x4001F558U)
#define PPI_CH9_TEP          (*(volatile uint32_t *)0x4001F55CU)
#define PPI_CH10_EEP         (*(volatile uint32_t *)0x4001F560U)
#define PPI_CH10_TEP         (*(volatile uint32_t *)0x4001F564U)
#define PPI_CH11_EEP         (*(volatile uint32_t *)0x4001F568U)
#define PPI_CH11_TEP         (*(volatile uint32_t *)0x4001F56CU)
#define PPI_WL_MASK          ((1U << 9) | (1U << 10) | (1U << 11))

#define TIMER0_TASKS_START   (*(volatile uint32_t *)0x40008000U)
#define TIMER0_TASKS_STOP    (*(volatile uint32_t *)0x40008004U)
#define TIMER0_TASKS_CLEAR   (*(volatile uint32_t *)0x4000800CU)
#define TIMER0_CAPTURE0      (*(volatile uint32_t *)0x40008040U)
#define TIMER0_CAPTURE1      (*(volatile uint32_t *)0x40008044U)
#define TIMER0_CAPTURE2      (*(volatile uint32_t *)0x40008048U)
#define TIMER0_SHORTS        (*(volatile uint32_t *)0x40008200U)
#define TIMER0_INTENCLR      (*(volatile uint32_t *)0x40008308U)
#define TIMER0_MODE          (*(volatile uint32_t *)0x40008504U)
#define TIMER0_BITMODE       (*(volatile uint32_t *)0x40008508U)
#define TIMER0_PRESCALER     (*(volatile uint32_t *)0x40008510U)
#define TIMER0_CC0           (*(volatile uint32_t *)0x40008540U)
#define TIMER0_CC1           (*(volatile uint32_t *)0x40008544U)
#define TIMER0_CC2           (*(volatile uint32_t *)0x40008548U)

#define TIMER3_CC1           (*(volatile uint32_t *)0x4001A544U)

#define USBD_EVENTS_ENDEPIN1 (*(volatile uint32_t *)0x4002710CU)
#define USBD_EVENTS_SOF      (*(volatile uint32_t *)0x40027154U)
#define USBD_EVENTS_EPDATA   (*(volatile uint32_t *)0x40027160U)
#define USBD_ENABLE          (*(volatile uint32_t *)0x40027500U)
#define USBD_LOWPOWER        (*(volatile uint32_t *)0x4002752CU)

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

#define NVIC_ICPR1           (*(volatile uint32_t *)0xE000E284U)

/* ---- Stock SRAM & Functions ---- */
#define STK_TRANSPORT_MODE   (*(volatile uint8_t  *)0x20000044U)
#define STK_SENSOR_MODE      (*(volatile uint8_t  *)0x2000020AU)
#define STK_SPI_BUSY_ADDR    ((volatile uint8_t   *)0x2000021BU)
#define STK_POLL_INTERVAL    (*(volatile uint16_t *)0x2000188EU)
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

#define PIN_SPIM3_CSN        0x11U
#define STOCK_P_REG          0x28U

/* ---- Frame Sync State Struct at 0x2003FF40 (exact 64 bytes) ---- */
#define FS_STATE_VA          0x2003FF40U
#define FS_MAGIC1            0x4653594EU
#define FS_MAGIC2            0xA6D2U

#define FS_FLAG_ENABLE          (1U << 0)
#define FS_FLAG_LOCKED          (1U << 1)
#define FS_FLAG_HW_ARMED        (1U << 2)
#define FS_FLAG_FAULT_LATCH     (1U << 3)
#define FS_FLAG_IDLE_HOLD       (1U << 4)
#define FS_FLAG_MANUAL_P        (1U << 5)
#define FS_FLAG_ALLOW_8K        (1U << 6)
#define FS_FLAG_RESTORE_PENDING (1U << 7)

#define FS_WR_FAULT          0U
#define FS_WR_OK             1U
#define FS_WR_BUSY           2U

typedef struct {
    uint32_t magic1;          /* +0x00 */
    uint16_t magic2;          /* +0x04: layout revision */
    uint8_t  lost;            /* +0x06: popcount in the trailing 20 ms */
    volatile uint8_t dma_wait;/* +0x07: owns SPI until STOPPED; bit 6 saves END IRQ */
    uint8_t  flags;           /* +0x08 */
    uint8_t  target_margin;   /* +0x09 */
    uint8_t  p_nom;           /* +0x0A */
    uint8_t  ft_us;           /* +0x0B */
    uint8_t  cur_p;           /* +0x0C */
    uint8_t  want_p;          /* +0x0D */
    uint8_t  p_min;           /* +0x0E */
    uint8_t  p_max;           /* +0x0F */
    uint8_t  lock_streak;     /* +0x10 */
    uint8_t  no_edge_cnt;     /* +0x11 */
    uint8_t  fault_cnt;       /* +0x12 */
    uint8_t  ojump;           /* +0x13 */
    volatile uint8_t busy;            /* +0x14 */
    uint8_t  active_rate;     /* +0x15 */
    uint8_t  p_span;          /* +0x16 */
    uint8_t  active_mode;     /* +0x17 */
    int32_t  r_q16;           /* +0x18 */
    int32_t  acc_q16;         /* +0x1C */
    int16_t  last_err_us;     /* +0x20 */
    int16_t  min_err_us;      /* +0x22 */
    int16_t  max_err_us;      /* +0x24 */
    uint16_t adjust_cnt;      /* +0x26 */
    uint16_t fault_total;     /* +0x28 */
    uint16_t last_edge_us;    /* +0x2A */
    uint16_t last_read_us;    /* +0x2C */
    uint8_t  misses[10];      /* +0x2E..37, 20/40/80/80 evaluation slots */
    uint8_t  bank_unknown;    /* +0x38 */
    uint8_t  cursor;          /* +0x39 */
    uint8_t  dirty_p;         /* +0x3A: 1 restore, 2 restore then clear fault */
    uint8_t  restore_pending; /* +0x3B */
    int32_t  ravg_q16;        /* +0x3C */
} fs_state_t;

_Static_assert(sizeof(fs_state_t) == 64, "fs_state_t must be 64 bytes");

#define FS ((fs_state_t *)FS_STATE_VA)

/* Independent 4-byte 07:42 pre-takeover snapshot slot right after fs_state_t */
#define FS_SNAP_VA    (FS_STATE_VA + 64U)
#define FS_SNAP_MAGIC 0x5AU
typedef struct {
    uint8_t magic;
    uint8_t valid;
    uint8_t mode;
    uint8_t orig_p;
} fs_snap_t;
#define FS_SNAP ((volatile fs_snap_t *)FS_SNAP_VA)

/* ---- Inline Primitives ---- */
static inline uint32_t fs_irq_save(void) {
    uint32_t primask;
    __asm__ volatile ("mrs %0, primask\ncpsid i\n" : "=r"(primask) :: "memory");
    return primask;
}

static inline void fs_irq_restore(uint32_t primask) {
    __asm__ volatile ("msr primask, %0\n" :: "r"(primask) : "memory");
}

static inline uint32_t fs_try_acquire_busy(fs_state_t *s) {
    uint32_t pm = fs_irq_save();
    uint32_t acquired = 0U;
    if (!s->busy) {
        s->busy = 1U;
        acquired = 1U;
    }
    __asm__ volatile ("" ::: "memory");
    fs_irq_restore(pm);
    return acquired;
}

__attribute__((section(".text.spi"), noinline))
static uint32_t fs_is_d2_mode(uint8_t mode) {
    return (mode < 16U) ? ((0x0924U >> mode) & 1U) : 0U;
}

__attribute__((section(".text.pll"), noinline))
static int fs_try_lock_spi(void) {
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

static inline __attribute__((always_inline)) void fs_unlock_spi(void) {
    if (FS->dma_wait) return;
    __asm__ volatile ("dmb" ::: "memory");
    *STK_SPI_BUSY_ADDR = 0;
}

static inline uint32_t fs_t4_now(void) {
    TIMER4_CAPTURE2 = 1U;
    return TIMER4_CC2;
}

__attribute__((section(".text.hot"), noinline))
static uint16_t fs_cur_slot(void) {
    uint16_t tbase = STK_TBASE_US;
    if (tbase < 450U || tbase > 550U) { tbase = 500U; }
    return STK_HALF_SLOT ? (uint16_t)(tbase - 250U) : tbase;
}

/* ---- .text.spi (SLOT_T03: 0x200228B8, max 812 B) ---- */

__attribute__((section(".text.cmd"), noinline))
static void fs_update_p_bounds(fs_state_t *s) {
    uint8_t span = ((uint8_t)(s->p_span - 1U) <= 19U) ? s->p_span : 6U;
    s->p_min = (s->p_nom > span + 8U) ? (uint8_t)(s->p_nom - span) : 8U;
    s->p_max = (s->p_nom + span < 250U) ? (uint8_t)(s->p_nom + span) : 250U;
}

static uint32_t fs_is_safe_window(void);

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

    for (uint32_t spins = 600U; spins; spins--) {
        if (SPIM3_EVENTS_END) {
            ok = 1U;
            break;
        }
    }
    if (!ok) {
        uint32_t stopped = 0U;
        SPIM3_TASKS_STOP = 1U;
        for (uint32_t s2 = 200U; s2; s2--) {
            if (SPIM3_EVENTS_STOP) {
                stopped = 1U;
                break;
            }
        }
        if (!stopped) {
            /* Do not clear a late STOPPED, re-enable END, or release the lock. */
            FS->dma_wait = (uint8_t)(saved_inten | 1U);
            saved_inten = 0U;
            ok = 2U;
        }
    }

    SPIM3_EVENTS_END = 0U;
    (void)SPIM3_EVENTS_END;

    CALL_DELAY_US(1U);
    CALL_GPIO_OUTSET(PIN_SPIM3_CSN);
    CALL_DELAY_US(3U);

    NVIC_ICPR1 = (1U << 15);
    if (saved_inten) {
        SPIM3_INTENSET = saved_inten;
    }
    return ok;
}

__attribute__((section(".text.spi"), noinline))
static uint32_t fs_restore_bank0_locked(fs_state_t *s) {
    uint32_t r_b0 = fs_spi_wr2_locked(0x7FU, 0x00U);
    if (r_b0 == 0U && fs_is_safe_window()) {
        r_b0 = fs_spi_wr2_locked(0x7FU, 0x00U);
    }
    s->bank_unknown = (r_b0 == 1U) ? 0U : 1U;
    return r_b0;
}

__attribute__((section(".text.aux"), noinline))
static uint32_t fs_recover_bank0_atomic(void) {
    fs_state_t *s = FS;
    if (!fs_is_safe_window()) {
        return FS_WR_BUSY;
    }
    if (s->dma_wait) {
        if (!SPIM3_EVENTS_STOP) return FS_WR_BUSY;
        /* The failed transaction still owns the stock lock. */
        SPIM3_EVENTS_STOP = 0U;
        SPIM3_EVENTS_END = 0U;
        NVIC_ICPR1 = 1U << 15;
        SPIM3_INTENSET = s->dma_wait & 0x40U;
        s->dma_wait = 0U;
    } else if (!fs_try_lock_spi()) {
        return FS_WR_BUSY;
    }
    uint32_t r_b0 = fs_restore_bank0_locked(s);
    fs_unlock_spi();
    return (r_b0 == 1U) ? FS_WR_OK : FS_WR_FAULT;
}

__attribute__((section(".text.aux"), noinline))
static uint32_t fs_spi_rd1_locked(uint8_t reg, uint8_t *out) {
    uint32_t ok = 0U;
    uint32_t saved_inten = SPIM3_INTENSET & 0x40U;

    SPIM3_INTENCLR = 0x40U;
    SPIM3_EVENTS_END = 0U;
    SPIM3_EVENTS_STOP = 0U;

    STK_SPI_TX_BUF[0] = (uint8_t)(reg & 0x7FU);
    SPIM3_TXD_PTR = (uint32_t)STK_SPI_TX_BUF;
    SPIM3_TXD_MAXCNT = 1U;
    SPIM3_RXD_PTR = (uint32_t)STK_SPI_RX_BUF;
    SPIM3_RXD_MAXCNT = 0U;

    CALL_GPIO_OUTCLR(PIN_SPIM3_CSN);
    __asm__ volatile ("dmb" ::: "memory");
    SPIM3_TASKS_START = 1U;
    for (uint32_t spins = 600U; spins; spins--) {
        if (SPIM3_EVENTS_END) { ok = 1U; break; }
    }
    if (ok) {
        ok = 0U;
        CALL_DELAY_US(2U); /* t_SRAD */
        SPIM3_EVENTS_END = 0U;
        STK_SPI_TX_BUF[0] = 0xFFU;
        SPIM3_TXD_MAXCNT = 1U;
        SPIM3_RXD_MAXCNT = 1U;
        __asm__ volatile ("dmb" ::: "memory");
        SPIM3_TASKS_START = 1U;
        for (uint32_t spins = 600U; spins; spins--) {
            if (SPIM3_EVENTS_END) { ok = 1U; break; }
        }
    }
    if (!ok) {
        uint32_t stopped = 0U;
        SPIM3_TASKS_STOP = 1U;
        for (uint32_t s2 = 200U; s2; s2--) {
            if (SPIM3_EVENTS_STOP) { stopped = 1U; break; }
        }
        if (!stopped) {
            FS->dma_wait = (uint8_t)(saved_inten | 1U);
            saved_inten = 0U;
            ok = 2U;
        }
    } else {
        __asm__ volatile ("dmb" ::: "memory");
        *out = STK_SPI_RX_BUF[0];
    }

    SPIM3_EVENTS_END = 0U;
    (void)SPIM3_EVENTS_END;
    CALL_DELAY_US(1U);
    CALL_GPIO_OUTSET(PIN_SPIM3_CSN);
    CALL_DELAY_US(3U);

    NVIC_ICPR1 = (1U << 15);
    if (saved_inten) { SPIM3_INTENSET = saved_inten; }
    return ok;
}

__attribute__((section(".text.spi"), noinline))
uint32_t fs_write_p_atomic(uint8_t p_val, uint32_t is_restore) {
    fs_state_t *s = FS;
    uint32_t rc = FS_WR_FAULT;
    if (!fs_try_lock_spi()) {
        return FS_WR_BUSY;
    }
    s->bank_unknown = 1U;
    if (fs_spi_wr2_locked(0x7FU, 0x07U) == 1U) {
        if (!is_restore) {
            if (!s->dirty_p) {
                uint8_t orig = 0U;
                uint32_t r_rd = fs_spi_rd1_locked(0x42U, &orig);
                if (r_rd != 1U || s->dma_wait || orig < 8U || orig > 250U) {
                    if (fs_is_safe_window()) {
                        (void)fs_restore_bank0_locked(s);
                    }
                    fs_unlock_spi();
                    return FS_WR_FAULT;
                }
                FS_SNAP->magic = FS_SNAP_MAGIC;
                FS_SNAP->mode = STK_SENSOR_MODE;
                FS_SNAP->orig_p = orig;
                FS_SNAP->valid = 1U;
            }
            s->dirty_p = 1U;
        }
        uint32_t r_p = fs_spi_wr2_locked(0x42U, p_val);
        if ((r_p == 1U || (r_p == 0U && fs_is_safe_window())) && fs_restore_bank0_locked(s) == 1U && r_p == 1U) {
            rc = FS_WR_OK;
        }
    }
    fs_unlock_spi();
    return rc;
}

__attribute__((section(".text.spi"), noinline))
uint32_t fs_hw_arm(fs_state_t *s, uint32_t arm) {
    uint32_t cfg = GPIOTE_CFG_P100_FALL;
    uint32_t mask = PPI_CH8_MASK;
    uint32_t armed = (s->flags & FS_FLAG_HW_ARMED) ? 1U : 0U;
    if (arm) {
        if (!armed || GPIOTE_CONFIG0 != cfg || !(PPI_CHEN & mask)) {
            PPI_CHENCLR = mask;
            GPIOTE_CONFIG0 = cfg;
            GPIOTE_EVENTS_IN0 = 0U;
            PPI_CH8_EEP = (uint32_t)&GPIOTE_EVENTS_IN0;
            PPI_CH8_TEP = (uint32_t)&TIMER4_CAPTURE1;
            PPI_CHENSET = mask;
            s->flags |= FS_FLAG_HW_ARMED;
            return armed;
        }
    } else if (armed || GPIOTE_CONFIG0 == cfg || (PPI_CHEN & mask)) {
        PPI_CHENCLR = mask;
        GPIOTE_CONFIG0 = 0U;
        GPIOTE_EVENTS_IN0 = 0U;
        s->flags &= (uint8_t)~FS_FLAG_HW_ARMED;
    }
    return 0U;
}

__attribute__((section(".text.aux"), noinline))
void fs_init_defaults(fs_state_t *s) {
    uint32_t *p = (uint32_t *)s;
    for (uint32_t i = 16U; i; ) {
        p[--i] = 0U;
    }
    s->magic1 = FS_MAGIC1;
    s->magic2 = FS_MAGIC2;
    typedef uint16_t __attribute__((aligned(1), may_alias)) u16_ua;
    typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
    *(u32_ua *)&s->flags = 0x32281200U;
    *(u16_ua *)&s->cur_p = 0x28FFU;
    *(u16_ua *)&s->p_span = 0xFF06U;
    fs_update_p_bounds(s);
    *(u32_ua *)&s->min_err_us = 0x80007FFFU;
}

__attribute__((section(".text.pll"), noinline))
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

__attribute__((section(".text.spi"), noinline))
static uint32_t fs_is_safe_window(void) {
    if (STK_TRANSPORT_MODE != 1U || STK_RF_STATE < 3U) {
        return 1U;
    }
    uint32_t now_us = fs_t4_now();
    if (STK_POLL_INTERVAL == 1U) {
        return (now_us < 65U || (uint32_t)(now_us - 255U) < 30U);
    }
    return (now_us + 60U <= (uint32_t)fs_cur_slot()) ? 1U : 0U;
}

__attribute__((section(".text.spi"), noinline))
static void fs_stop_loop(fs_state_t *s) {
    s->flags &= (uint8_t)~(FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
    fs_hw_arm(s, 0U);
    s->cur_p = 0xFFU;
    s->active_rate = 0U;
    s->active_mode = 0xFFU;
    if (s->dirty_p || s->restore_pending || s->bank_unknown) {
        s->restore_pending = 1U;
        s->flags |= FS_FLAG_RESTORE_PENDING;
    }
}

__attribute__((section(".text.hot"), noinline))
static uint32_t fs_sync_pending_flag(void) {
    fs_state_t *s = FS;
    uint32_t p = (uint32_t)(s->restore_pending | s->bank_unknown);
    s->flags = (uint8_t)((s->flags & ~FS_FLAG_RESTORE_PENDING) | (p ? FS_FLAG_RESTORE_PENDING : 0U));
    return p;
}

/* Same code and state layout; GCC 14 emits a larger hot entry, GCC 12 a
   larger command entry. Move only this 24-byte helper, not the slot limits. */
#if __GNUC__ >= 14
__attribute__((section(".text.cmd"), noinline))
#else
__attribute__((section(".text.hot"), noinline))
#endif
static void fs_clear_window(fs_state_t *s) {
    s->lost = s->cursor = 0U;
    for (unsigned i = 0; i < sizeof(s->misses); ++i) s->misses[i] = 0U;
}

__attribute__((section(".text.wlcmd"), noinline))
static void fs_reset_stats(fs_state_t *s, uint32_t full) {
    s->flags &= (uint8_t)~(FS_FLAG_LOCKED | FS_FLAG_IDLE_HOLD);
    typedef uint16_t __attribute__((aligned(1), may_alias)) u16_ua;
    typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
    *(u16_ua *)&s->lock_streak = 0U;
    fs_clear_window(s);
    s->r_q16 = 0;
    s->ravg_q16 = 0;
    s->acc_q16 = 0;
    if (full) {
        *(u16_ua *)&s->fault_cnt = 0U;
        s->last_err_us = 0;
        *(u32_ua *)&s->min_err_us = 0x80007FFFU;
        *(u32_ua *)&s->adjust_cnt = 0U;
    }
}

__attribute__((section(".text.hot"), noinline))
static void fs_note_fault(fs_state_t *s) {
    s->cur_p = 0xFFU;
    s->fault_total++;
    if (++s->fault_cnt >= 3U || s->dma_wait) {
        s->flags |= FS_FLAG_FAULT_LATCH;
        s->flags &= (uint8_t)~FS_FLAG_ENABLE;
        fs_stop_loop(s);
    }
}

__attribute__((section(".text.aux"), noinline))
static void fs_run_restore_step(fs_state_t *s) {
    if (!fs_is_safe_window()) {
        return;
    }
    if (s->bank_unknown) {
        fs_recover_bank0_atomic();
        if (s->bank_unknown) {
            s->flags |= FS_FLAG_RESTORE_PENDING;
            return;
        }
    }
    if (!s->restore_pending) {
        s->flags &= (uint8_t)~FS_FLAG_RESTORE_PENDING;
        return;
    }
    uint8_t mode = STK_SENSOR_MODE;
    uint8_t stock_p = (FS_SNAP->magic == FS_SNAP_MAGIC && FS_SNAP->valid && FS_SNAP->mode == mode)
        ? FS_SNAP->orig_p
        : (fs_is_d2_mode(mode) ? 0x14U : ((mode == 0x0CU || mode == 0x0DU) ? 0x25U : STOCK_P_REG));
    uint32_t rc = fs_write_p_atomic(stock_p, 1U);
    if (rc == FS_WR_OK) {
        FS_SNAP->valid = 0U;
        s->cur_p = 0xFFU;
        /* OFF+RESET may have arrived in a forbidden 8K slot. Only a
           completed stock write may honour its deferred clear request. */
        if (s->dirty_p == 2U) s->flags &= (uint8_t)~FS_FLAG_FAULT_LATCH;
        s->dirty_p = 0U;
        s->restore_pending = 0U;
        s->fault_cnt = 0U;
        s->flags &= (uint8_t)~FS_FLAG_RESTORE_PENDING;
    } else if (rc == FS_WR_FAULT) {
        fs_note_fault(s);
        s->flags |= FS_FLAG_RESTORE_PENDING;
    }
}

__attribute__((section(".text.pll"), noinline))
static int32_t fs_clamp64k(int32_t v) {
    return (v > 65536) ? 65536 : ((v < -65536) ? -65536 : v);
}

__attribute__((section(".text.pll"), noinline))
static uint32_t fs_step_pll(fs_state_t *s, uint32_t t_read, uint16_t slot, uint8_t shift_pack, uint8_t ft, uint32_t t_edge) {
    if ((uint8_t)(ft - 25U) > 225U) ft = 50U;
    uint8_t shift = shift_pack & 0x0FU;
    uint8_t d2 = shift_pack >> 4;
    uint8_t phold_thr = (uint8_t)(80U >> shift);
    int32_t up_q16 = 0;

    uint32_t missing = (t_edge == UINT32_MAX);
    /* Reuse lock_streak for exit hysteresis while LOCKED is clear. */
    if (s->flags & FS_FLAG_IDLE_HOLD) {
        if (missing) s->lock_streak = 0U;
        else if (++s->lock_streak == 4U) {
            s->flags &= (uint8_t)~FS_FLAG_IDLE_HOLD;
            s->lock_streak = 0U;
            fs_clear_window(s);
        }
        return 0U;
    }
    unsigned pos = s->cursor;
    if (pos >= phold_thr) pos = 0U;
    uint8_t *byte = &s->misses[pos >> 3];
    uint8_t bit = 1U << (pos & 7U);
    if (++pos >= phold_thr) pos = 0U;
    s->cursor = (uint8_t)pos;
    if (!!(*byte & bit) != missing) {
        *byte ^= bit;
        s->lost += missing ? 1 : -1;
    }
    if (s->lost >= phold_thr / 2U) {
        s->flags = (s->flags & ~FS_FLAG_LOCKED) | FS_FLAG_IDLE_HOLD;
        s->lock_streak = 0U;
        return 0U;
    }
    if (missing) {
        if (++s->no_edge_cnt >= 4U) {
            s->lock_streak = 0U;
            s->flags &= (uint8_t)~FS_FLAG_LOCKED;
        }
    } else {
        s->last_edge_us = (uint16_t)t_edge;
        s->no_edge_cnt = 0U;

        int32_t edge = (int32_t)t_edge;
        if (edge > (int32_t)t_read + 16 && edge <= (int32_t)slot + 8) {
            edge -= (int32_t)slot;
        }

        int32_t max_tgt = (int32_t)ft - 12;
        int32_t tgt = (int32_t)s->target_margin;
        if (tgt > max_tgt) { tgt = max_tgt; }

        int32_t err = (int32_t)t_read - edge - tgt;
        int32_t ft_i = (int32_t)ft;
        int32_t half_ft = ft_i >> 1;
        if (err > half_ft || err < -half_ft) {
            err %= ft_i;
            if (err > half_ft) { err -= ft_i; }
            else if (err < -half_ft) { err += ft_i; }
        }

        int32_t abs_err = (err < 0) ? -err : err;
        int32_t lock_thr = d2 ? 8 : 5;
        int32_t jump_thr = (ft_i * 3) >> 3;
        if (jump_thr < 16) { jump_thr = 16; }

        if ((s->flags & FS_FLAG_LOCKED) && abs_err > jump_thr && !s->ojump) {
            s->ojump = 1U;
            return 0U;
        }
        s->ojump = 0U;
        s->last_err_us = (int16_t)err;

        if (err < s->min_err_us) { s->min_err_us = (int16_t)err; }
        if (err > s->max_err_us) { s->max_err_us = (int16_t)err; }

        if (abs_err <= lock_thr) {
            uint8_t ls = s->lock_streak;
            if (ls < 255U) { s->lock_streak = ++ls; }
            if (ls >= 8U) { s->flags |= FS_FLAG_LOCKED; }
        } else {
            s->lock_streak = 0U;
            s->flags &= (uint8_t)~FS_FLAG_LOCKED;
        }

        uint32_t locked = s->flags & FS_FLAG_LOCKED;
        if (abs_err > (int32_t)(d2 + 1U)) {
            s->r_q16 = fs_clamp64k(s->r_q16 + ((err * ((locked ? 12 : 48) << shift)) >> d2));
            up_q16 = (err * ((locked ? (d2 ? 320 : 1280) : 3200) << shift)) >> d2;
        }
        s->ravg_q16 += (s->r_q16 - s->ravg_q16) >> (4U + d2); /* longer smoothing at double the quantization step */
    }

    int32_t u_q16 = ((s->flags & FS_FLAG_LOCKED) ? s->ravg_q16 : s->r_q16) + up_q16;
    int32_t dp = 0;
    int32_t acc = s->acc_q16 + u_q16;
    if (acc >= 32768) { dp = 1; acc -= 65536; }
    else if (acc <= -32768) { dp = -1; acc += 65536; }
    s->acc_q16 = fs_clamp64k(acc);

    int32_t p_new = (int32_t)s->p_nom + dp;
    if (p_new < (int32_t)s->p_min) { p_new = (int32_t)s->p_min; }
    if (p_new > (int32_t)s->p_max) { p_new = (int32_t)s->p_max; }
    s->want_p = (uint8_t)p_new;
    return 1U;
}

__attribute__((section(".text.aux"), noinline))
static void fs_auth_fingerprint(uint8_t *args) {
    typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
    typedef uint16_t __attribute__((aligned(1), may_alias)) u16_ua;
    uint8_t raw[14];
    *(u32_ua *)&raw[0]  = 0x695B0309U;
    *(u32_ua *)&raw[4]  = 0x3537332BU;
    *(u32_ua *)&raw[8]  = 0x2F313B29U;
    *(u16_ua *)&raw[12] = 0x2F23U;
    uint8_t x = 0xA5U;
    uint8_t sum = 0U;
    for (uint32_t i = 0U; i < 14U; i++) {
        uint8_t b = (uint8_t)(raw[i] ^ 0x5AU);
        args[1U + i] = b;
        x = (uint8_t)(x ^ b);
        sum = (uint8_t)(sum + b);
    }
    args[15] = x;
    args[16] = sum;
}

__attribute__((section(".text.aux"), noinline))
static uint8_t fs_calc_ft_us(uint8_t p_nom, uint32_t d2) {
    uint32_t sh = 2U - d2;
    uint32_t ft = ((uint32_t)p_nom * 5U + sh) >> sh;
    return (uint8_t)(ft < 25U ? 25U : (ft > 250U ? 250U : ft));
}

/* ---- .text.hot (SLOT_T01: 0x20022018, max 832 B) ---- */
__attribute__((section(".text.hot.entry"), noinline))
void fs_post_burst_hook(void) {
    fs_state_t *s = FS;
    /* Keep a single zero-offset state base for the short Thumb load/store forms. */
    __asm__ volatile ("" : "+r"(s));
    uint32_t valid = (s->magic1 == FS_MAGIC1 && s->magic2 == FS_MAGIC2) ? 1U : 0U;

    /* P0-01: Isolate stock Bank-0 motion_burst_poll whenever Bank-0 is unconfirmed */
    if (valid && s->bank_unknown) {
        if (!fs_try_acquire_busy(s)) return;
        if (fs_recover_bank0_atomic() == FS_WR_FAULT) {
            fs_note_fault(s);
        }
        __asm__ volatile ("" ::: "memory");
        s->busy = 0U;
        if (s->bank_unknown) {
            s->flags |= FS_FLAG_RESTORE_PENDING;
            return;
        }
    }

    /* Margin is measured at the start, never at the return of the burst. */
    uint32_t t_read = 0U, captured = UINT32_MAX;
    if (valid && (s->flags & FS_FLAG_ENABLE)) {
        t_read = fs_t4_now();
        if (STK_POLL_INTERVAL == 1U && t_read >= 65U && (uint32_t)(t_read - 255U) >= 40U && !fs_is_safe_window()) {
            valid = 0U;
        } else if (GPIOTE_EVENTS_IN0) {
            captured = TIMER4_CC1;
            GPIOTE_EVENTS_IN0 = 0U;
        }
    }
    CALL_MOTION_BURST_POLL();

    if (!valid || !fs_try_acquire_busy(s)) {
        return;
    }

    /* P1-01..04: Unified restore branch runs BEFORE OFF / FAULT / bypass early returns */
    if (s->restore_pending) {
        fs_stop_loop(s);
        fs_run_restore_step(s);
        goto out;
    }

    if (!(s->flags & FS_FLAG_ENABLE) || (s->flags & FS_FLAG_FAULT_LATCH)) {
        fs_hw_arm(s, 0U);
        goto out;
    }

    uint16_t rate = STK_POLL_INTERVAL;
    uint16_t min_rate = (s->flags & FS_FLAG_ALLOW_8K) ? 1U : 2U;
    if (STK_TRANSPORT_MODE != 1U || STK_RF_STATE < 3U || rate < min_rate || rate > 8U) {
        fs_stop_loop(s);
        fs_run_restore_step(s);
        goto out;
    }


    uint8_t mode = STK_SENSOR_MODE;
    uint32_t d2 = fs_is_d2_mode(mode);
    uint32_t rearmed = fs_hw_arm(s, 1U);
    if (s->active_rate != rate || s->active_mode != mode || rearmed) {
        uint8_t prev_mode = s->active_mode;
        s->active_rate = rate;
        captured = UINT32_MAX; /* discard a sample from the previous capture epoch */
        s->active_mode = mode;
        s->cur_p = 0xFFU;
        fs_reset_stats(s, 0U);
        if (!(s->flags & FS_FLAG_MANUAL_P)) {
            uint8_t p_d1 = (rate >= 8U) ? 200U : (rate >= 4U ? 100U : (rate >= 2U ? 40U : 50U));
            s->ft_us = fs_calc_ft_us(p_d1, 0U);
            s->p_nom = d2 ? (uint8_t)(p_d1 >> 1) : p_d1;
            fs_update_p_bounds(s);
        } else if (prev_mode != 0xFFU && fs_is_d2_mode(prev_mode) != d2) {
            s->ft_us = fs_calc_ft_us(s->p_nom, d2);
        }
    }

    uint16_t slot = fs_cur_slot();
    s->last_read_us = (uint16_t)t_read;

    uint8_t shift = ((rate >= 8U) ? 2U : (rate >= 4U ? 1U : 0U)) | (uint8_t)(d2 << 4);
    uint8_t ft = s->ft_us;

    if (fs_step_pll(s, t_read, slot, shift, ft, captured) && s->want_p != s->cur_p) {
        if (fs_is_safe_window()) {
            uint32_t rc = fs_write_p_atomic(s->want_p, 0U);
            if (rc == FS_WR_OK) {
                s->cur_p = s->want_p;
                s->fault_cnt = 0U;
                s->adjust_cnt++;
            } else if (rc == FS_WR_FAULT) {
                fs_note_fault(s);
            }
        }
    }

out:
    __asm__ volatile ("" ::: "memory");
    s->busy = 0U;
}

/* Forward declaration for Wired USB SOF Late-Read command handler (SLOT_T07) */
uint32_t wl_cmd_handler(uint8_t *args);

/* ---- .text.cmd (SLOT_T02: 0x20022478, max 800 B) ---- */
__attribute__((section(".text.cmd.entry"), noinline))
uint32_t fs_cmd_handler(uint8_t *args) {
    fs_state_t *s = FS;
    uint8_t op = args[0];
    uint32_t try_sync_restore = 0U;

    uint32_t pm = fs_irq_save();
    if (s->magic1 != FS_MAGIC1 || s->magic2 != FS_MAGIC2) {
        fs_init_defaults(s);
    }

    if (op == 0x10U) {
        uint8_t req_flags = args[1];
        uint8_t old_flags = s->flags;
        uint16_t cur_rate = STK_POLL_INTERVAL;
        uint8_t cur_mode = STK_SENSOR_MODE;

        uint8_t need_rst = s->dirty_p | s->restore_pending | s->bank_unknown;
        if (req_flags & (1U << 2)) {
            fs_reset_stats(s, 1U);
            if (need_rst) {
                s->dirty_p = 2U;
                s->restore_pending = 1U;
                try_sync_restore = 1U;
            } else {
                s->flags &= (uint8_t)~FS_FLAG_FAULT_LATCH;
            }
        }
        if ((uint8_t)(args[2] - 6U) <= 54U) { s->target_margin = args[2]; }
        if ((uint8_t)(args[5] - 1U) <= 19U) { s->p_span = args[5]; }
        if ((uint8_t)(args[3] - 16U) <= 224U) {
            s->p_nom = args[3];
            s->flags |= FS_FLAG_MANUAL_P;
            s->cur_p = 0xFFU;
            if (args[4] == 0U) {
                s->ft_us = fs_calc_ft_us(args[3], fs_is_d2_mode(cur_mode));
            }
        } else if (req_flags & (1U << 3)) {
            s->flags &= (uint8_t)~FS_FLAG_MANUAL_P;
            s->active_rate = 0U;
        }
        fs_update_p_bounds(s);
        if ((uint8_t)(args[4] - 25U) <= 225U) { s->ft_us = args[4]; }

        s->flags = (uint8_t)((s->flags & ~FS_FLAG_ALLOW_8K) | (req_flags & FS_FLAG_ALLOW_8K));
        if (!(req_flags & FS_FLAG_ALLOW_8K) && (old_flags & FS_FLAG_ALLOW_8K) && (s->active_rate == 1U || cur_rate == 1U)) {
            fs_stop_loop(s);
            try_sync_restore = 1U;
        }

        if (!(req_flags & FS_FLAG_ENABLE)) {
            if ((old_flags & FS_FLAG_ENABLE) || need_rst) s->dirty_p = (req_flags & 4U) ? 2U : 1U;
            s->flags &= (uint8_t)~FS_FLAG_ENABLE;
            fs_stop_loop(s);
            try_sync_restore = 1U;
        }
        uint32_t do_restore = 0U;
        if (try_sync_restore && !s->busy) {
            s->busy = 1U;
            do_restore = 1U;
        }
        fs_irq_restore(pm);

        if (do_restore) {
            fs_run_restore_step(s);
        }

        pm = fs_irq_save();
        if (do_restore) {
            s->busy = 0U;
        }
        if (!fs_sync_pending_flag()) {
            if (req_flags & (1U << 2)) {
                s->flags &= (uint8_t)~FS_FLAG_FAULT_LATCH;
            }
            if ((req_flags & FS_FLAG_ENABLE) && !(s->flags & FS_FLAG_FAULT_LATCH)) {
                s->flags |= FS_FLAG_ENABLE;
            }
        }
        typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
        *(u32_ua *)&args[1] = *(const u32_ua *)&s->flags;
        goto ok_ret;
    }

    if (op == 0x11U) {
        typedef uint16_t __attribute__((aligned(1), may_alias)) u16_ua;
        typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
        fs_sync_pending_flag();
        uint16_t p2p = (s->max_err_us >= s->min_err_us) ? (uint16_t)(s->max_err_us - s->min_err_us) : 0U;
        *(u16_ua *)&args[1]  = *(const u16_ua *)&s->flags;
        args[3]              = s->lock_streak;
        *(u16_ua *)&args[4]  = *(const u16_ua *)&s->cur_p;
        *(u16_ua *)&args[6]  = (uint16_t)s->last_err_us;
        *(u16_ua *)&args[8]  = p2p;
        *(u32_ua *)&args[10] = *(const u32_ua *)&s->adjust_cnt;
        *(u16_ua *)&args[14] = fs_cur_slot();
        *(u32_ua *)&args[16] = *(const u32_ua *)&s->last_edge_us;
        *(u16_ua *)&args[20] = *(const u16_ua *)&s->p_nom;
        *(u16_ua *)&args[22] = *(const u16_ua *)&s->active_rate;
        args[24]             = s->active_mode;
        goto ok_ret;
    }

    if (op == 0x12U) {
        typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
        *(u32_ua *)&s->min_err_us = 0x80007FFFU;
        *(u32_ua *)&s->adjust_cnt = 0U;
        goto ok_ret;
    }

    if (op == 0x1FU) {
        fs_auth_fingerprint(args);
        goto ok_ret;
    }

    if (op >= 0x13U && op <= 0x15U) {
        fs_irq_restore(pm);
        return wl_cmd_handler(args);
    }

    fs_irq_restore(pm);
    return 5U;

ok_ret:
    args[0] = 0xAAU;
    fs_irq_restore(pm);
    return 2U;
}

/* ============================================================================
 * Wired USB 1 kHz SOF Adaptive Late-Read Engine (SLOT_T06 / SLOT_T07)
 * ============================================================================
 * Stock wired path (STK_TRANSPORT_MODE == 4):
 *   USB SOF -> 0x20020BB4 -> TIMER3_START (1 MHz, 32-bit)
 *   TIMER3.CC[1] (stock 680 us) -> TIMER3_IRQ -> motion_burst_poll (0x20025B60)
 *   +40 us (TIMER3.CC[0]) -> wired HID EPIN[1] send -> TIMER3_STOP
 *
 * Wired Late Read replaces fixed 680 us CC[1] with hardware-PPI-timed adaptive
 * delay D (clamped [100, 920] us, default cap 900 us, stock safe OFF on boot):
 *   PPI_CH9 : USBD.EVENTS_SOF       -> TIMER0.TASKS_CAPTURE[0] (t_sof)
 *   PPI_CH10: USBD.EVENTS_ENDEPIN1  -> TIMER0.TASKS_CAPTURE[1] (t_load)
 *   PPI_CH11: USBD.EVENTS_EPDATA    -> TIMER0.TASKS_CAPTURE[2] (t_ack)
 */

#define WL_STATE_VA         0x2003FF90U
#define WL_MAGIC1           0x574C5231U  /* "WLR1" */
#define WL_MAGIC2           0xA8B3ACCEU  /* ~WL_MAGIC1 */

#define WL_FLAG_ENABLE      (1U << 0)
#define WL_FLAG_HW_ARMED    (1U << 1)
#define WL_FLAG_LOCKED      (1U << 2)
#define WL_FLAG_MANUAL      (1U << 3)

#define WL_STOCK_CC1_US     680U
#define WL_MIN_DELAY_HARD   100U
#define WL_MAX_DELAY_HARD   920U

typedef struct {
    uint32_t magic1;            /* +0x00 */
    uint32_t magic2;            /* +0x04 */
    uint8_t  flags;             /* +0x08 */
    uint8_t  step_down_us;      /* +0x09 */
    uint8_t  step_up_us;        /* +0x0A */
    uint8_t  margin_us;         /* +0x0B */
    uint16_t delay_us;          /* +0x0C */
    uint16_t min_delay_us;      /* +0x0E */
    uint16_t max_delay_us;      /* +0x10 */
    uint16_t streak_target;     /* +0x12 */
    uint16_t on_time_streak;    /* +0x14 */
    uint16_t last_load_rel_us;  /* +0x16 */
    uint16_t last_wait_us;      /* +0x18 */
    uint16_t min_wait_us;       /* +0x1A */
    uint16_t max_wait_us;       /* +0x1C */
    uint16_t miss_cnt;          /* +0x1E */
    uint32_t hit_cnt;           /* +0x20 */
    uint32_t prev_t_sof;        /* +0x24 */
    uint32_t prev_t_load;       /* +0x28 */
    uint32_t prev_t_ack;        /* +0x2C */
} wl_state_t;

typedef char wl_state_size_check[(sizeof(wl_state_t) == 48U) ? 1 : -1];
#define WL ((wl_state_t *)WL_STATE_VA)

__attribute__((section(".text.wl"), noinline))
static uint32_t wl_hw_arm(wl_state_t *w, uint32_t arm) {
    uint32_t armed = (w->flags & WL_FLAG_HW_ARMED) ? 1U : 0U;
    if (arm) {
        if (!armed || ((PPI_CHEN & PPI_WL_MASK) != PPI_WL_MASK)) {
            PPI_CHENCLR = PPI_WL_MASK;
            TIMER0_TASKS_STOP = 1U;
            TIMER0_INTENCLR = 0x003F0000U;
            TIMER0_SHORTS = 0U;
            TIMER0_MODE = 0U;
            TIMER0_BITMODE = 3U;
            TIMER0_PRESCALER = 4U;
            TIMER0_TASKS_CLEAR = 1U;
            TIMER0_TASKS_START = 1U;
            PPI_CH9_EEP  = (uint32_t)&USBD_EVENTS_SOF;
            PPI_CH9_TEP  = (uint32_t)&TIMER0_CAPTURE0;
            PPI_CH10_EEP = (uint32_t)&USBD_EVENTS_ENDEPIN1;
            PPI_CH10_TEP = (uint32_t)&TIMER0_CAPTURE1;
            PPI_CH11_EEP = (uint32_t)&USBD_EVENTS_EPDATA;
            PPI_CH11_TEP = (uint32_t)&TIMER0_CAPTURE2;
            PPI_CHENSET = PPI_WL_MASK;
            w->flags |= WL_FLAG_HW_ARMED;
            return 1U;
        }
        return 0U;
    }
    if (armed || (PPI_CHEN & PPI_WL_MASK)) {
        PPI_CHENCLR = PPI_WL_MASK;
        TIMER0_TASKS_STOP = 1U;
        TIMER0_TASKS_CLEAR = 1U;
        TIMER3_CC1 = WL_STOCK_CC1_US;
        w->flags &= (uint8_t)~(WL_FLAG_HW_ARMED | WL_FLAG_LOCKED);
    }
    return 0U;
}

__attribute__((section(".text.wl.entry"), noinline))
void wl_wired_burst_hook(void) {
    wl_state_t *w = WL;
    __asm__ volatile ("" : "+r"(w));
    uint32_t valid = (w->magic1 == WL_MAGIC1 && w->magic2 == WL_MAGIC2) ? 1U : 0U;

    /* Always execute stock motion_burst_poll immediately at TIMER3.CC[1] for zero extra jitter */
    CALL_MOTION_BURST_POLL();

    if (!valid) {
        return;
    }
    if (!(w->flags & WL_FLAG_ENABLE) || STK_TRANSPORT_MODE != 4U || STK_RF_STATE >= 3U) {
        wl_hw_arm(w, 0U);
        return;
    }
    if (!(USBD_ENABLE & 1U) || (USBD_LOWPOWER & 1U)) {
        return;
    }

    if (wl_hw_arm(w, 1U)) {
        w->prev_t_sof = TIMER0_CC0;
        w->prev_t_load = TIMER0_CC1;
        w->prev_t_ack = TIMER0_CC2;
        uint32_t d0 = w->delay_us;
        if (d0 < WL_MIN_DELAY_HARD) d0 = WL_MIN_DELAY_HARD;
        if (d0 > WL_MAX_DELAY_HARD) d0 = WL_MAX_DELAY_HARD;
        TIMER3_CC1 = d0;
        return;
    }

    uint32_t t_sof = TIMER0_CC0;
    uint32_t t_load = TIMER0_CC1;
    uint32_t t_ack = TIMER0_CC2;
    uint32_t sof_dt = t_sof - w->prev_t_sof;

    if (t_sof != w->prev_t_sof) {
        if (sof_dt >= 850U && sof_dt <= 1150U) {
            /* Pitfall #3 immunity: idle frames (no EPIN1 load) never adjust D */
            if (t_load != w->prev_t_load) {
                uint32_t load_rel = t_load - w->prev_t_sof;
                uint32_t late_after_sof = ((int32_t)(t_load - t_sof) >= 0) ? 1U : 0U;
                uint32_t too_close = (load_rel + (uint32_t)w->margin_us > sof_dt) ? 1U : 0U;
                w->last_load_rel_us = (load_rel > 0xFFFFU) ? 0xFFFFU : (uint16_t)load_rel;

                if (t_ack != w->prev_t_ack) {
                    int32_t wt = (int32_t)(t_ack - t_load);
                    if (wt >= 0 && wt <= 2000) {
                        uint16_t wu = (uint16_t)wt;
                        w->last_wait_us = wu;
                        if (wu < w->min_wait_us) w->min_wait_us = wu;
                        if (wu > w->max_wait_us) w->max_wait_us = wu;
                    }
                    w->prev_t_ack = t_ack;
                }

                if (!(w->flags & WL_FLAG_MANUAL)) {
                    if (late_after_sof || too_close) {
                        w->miss_cnt++;
                        w->on_time_streak = 0U;
                        w->flags &= (uint8_t)~WL_FLAG_LOCKED;
                        uint32_t d = w->delay_us;
                        uint32_t floor_d = w->min_delay_us;
                        d = (d > floor_d + w->step_down_us) ? (d - w->step_down_us) : floor_d;
                        w->delay_us = (uint16_t)d;
                    } else {
                        w->hit_cnt++;
                        uint16_t st = (uint16_t)(w->on_time_streak + 1U);
                        if (st >= w->streak_target) {
                            w->flags |= WL_FLAG_LOCKED;
                            uint32_t d = (uint32_t)w->delay_us + w->step_up_us;
                            if (d > w->max_delay_us) d = w->max_delay_us;
                            w->delay_us = (uint16_t)d;
                            st = 0U;
                        }
                        w->on_time_streak = st;
                    }
                }
                w->prev_t_load = t_load;
            }
            w->prev_t_sof = t_sof;
        } else {
            /* Out-of-range SOF gap (resume/glitch): resync without penalizing D */
            w->prev_t_sof = t_sof;
            w->prev_t_load = t_load;
            w->prev_t_ack = t_ack;
        }
    }

    uint32_t d_apply = w->delay_us;
    if (d_apply < WL_MIN_DELAY_HARD) d_apply = WL_MIN_DELAY_HARD;
    if (d_apply > WL_MAX_DELAY_HARD) d_apply = WL_MAX_DELAY_HARD;
    TIMER3_CC1 = d_apply;
}

__attribute__((section(".text.wlcmd"), noinline))
static void wl_init_defaults(wl_state_t *w) {
    uint32_t *p = (uint32_t *)w;
    for (uint32_t i = sizeof(wl_state_t) / 4U; i; ) {
        p[--i] = 0U;
    }
    w->magic1 = WL_MAGIC1;
    w->magic2 = WL_MAGIC2;
    w->step_down_us = 10U;
    w->step_up_us = 5U;
    w->margin_us = 40U;
    w->delay_us = WL_STOCK_CC1_US;
    w->min_delay_us = 500U;
    w->max_delay_us = 900U;
    w->streak_target = 100U;
    w->last_wait_us = 0xFFFFU;
    w->min_wait_us = 0xFFFFU;
}

__attribute__((section(".text.wlcmd.entry"), noinline))
uint32_t wl_cmd_handler(uint8_t *args) {
    typedef uint16_t __attribute__((aligned(1), may_alias)) u16_ua;
    typedef uint32_t __attribute__((aligned(1), may_alias)) u32_ua;
    uint32_t pm = fs_irq_save();
    wl_state_t *w = WL;
    uint8_t op = args[0];

    if (w->magic1 != WL_MAGIC1 || w->magic2 != WL_MAGIC2) {
        wl_init_defaults(w);
    }

    if (op == 0x13U) {
        uint8_t req_flags = args[1];
        if (req_flags & (1U << 2)) {
            w->on_time_streak = 0U;
            w->miss_cnt = 0U;
            w->hit_cnt = 0U;
            w->last_wait_us = 0xFFFFU;
            w->min_wait_us = 0xFFFFU;
            w->max_wait_us = 0U;
            w->flags &= (uint8_t)~WL_FLAG_LOCKED;
        }
        uint16_t req_max = *(const u16_ua *)&args[4];
        if (req_max >= WL_MIN_DELAY_HARD && req_max <= WL_MAX_DELAY_HARD) {
            w->max_delay_us = req_max;
        }
        uint16_t req_min = *(const u16_ua *)&args[6];
        if (req_min >= WL_MIN_DELAY_HARD && req_min <= w->max_delay_us) {
            w->min_delay_us = req_min;
        }
        uint16_t req_d = *(const u16_ua *)&args[2];
        if (req_d >= WL_MIN_DELAY_HARD && req_d <= WL_MAX_DELAY_HARD) {
            w->delay_us = req_d;
        }
        if (w->delay_us < w->min_delay_us) w->delay_us = w->min_delay_us;
        if (w->delay_us > w->max_delay_us) w->delay_us = w->max_delay_us;

        if (args[8] >= 10U && args[8] <= 200U) w->margin_us = args[8];
        if (args[9] >= 1U && args[9] <= 50U) w->step_down_us = args[9];
        if (args[10] >= 1U && args[10] <= 20U) w->step_up_us = args[10];
        if (args[11] >= 10U && args[11] <= 250U) w->streak_target = args[11];

        w->flags = (uint8_t)((w->flags & ~(WL_FLAG_ENABLE | WL_FLAG_MANUAL)) |
                             (req_flags & (WL_FLAG_ENABLE | WL_FLAG_MANUAL)));
        if (!(w->flags & WL_FLAG_ENABLE)) {
            wl_hw_arm(w, 0U);
        }
        args[1] = w->flags;
        *(u16_ua *)&args[2] = w->delay_us;
        *(u16_ua *)&args[4] = w->max_delay_us;
        *(u16_ua *)&args[6] = w->min_delay_us;
        args[0] = 0xAAU;
        fs_irq_restore(pm);
        return 2U;
    }

    if (op == 0x14U) {
        args[1] = w->flags;
        *(u16_ua *)&args[2]  = w->delay_us;
        *(u16_ua *)&args[4]  = w->last_load_rel_us;
        *(u16_ua *)&args[6]  = w->last_wait_us;
        *(u16_ua *)&args[8]  = w->min_wait_us;
        *(u16_ua *)&args[10] = w->max_wait_us;
        *(u16_ua *)&args[12] = w->miss_cnt;
        *(u32_ua *)&args[14] = w->hit_cnt;
        *(u16_ua *)&args[18] = w->on_time_streak;
        *(u16_ua *)&args[20] = w->min_delay_us;
        *(u16_ua *)&args[22] = w->max_delay_us;
        args[0] = 0xAAU;
        fs_irq_restore(pm);
        return 2U;
    }

    if (op == 0x15U) {
        w->on_time_streak = 0U;
        w->miss_cnt = 0U;
        w->hit_cnt = 0U;
        w->last_wait_us = 0xFFFFU;
        w->min_wait_us = 0xFFFFU;
        w->max_wait_us = 0U;
        args[0] = 0xAAU;
        fs_irq_restore(pm);
        return 2U;
    }

    fs_irq_restore(pm);
    return 5U;
}
