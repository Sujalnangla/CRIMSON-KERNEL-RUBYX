/* SPDX-License-Identifier: GPL-2.0 */
/*
 * BORE (Burst-Oriented Response Enhancer) for Linux 4.19 CFS (ABI-safe).
 * Uses struct sched_entity's ANDROID_KABI_RESERVE(1..3) so sizeof and all
 * existing field offsets stay 100% bit-identical for vendor modules.
 */
#ifndef _KERNEL_SCHED_BORE_H
#define _KERNEL_SCHED_BORE_H

#ifdef CONFIG_SCHED_BORE

#include <linux/bitops.h>

#define BORE_MAX_PENALTY	156U	/* 39 * 4, matching NICE_0..+19 range */

extern unsigned int sched_bore;
extern unsigned int sched_burst_exclude_kthreads;
extern unsigned int sched_burst_smoothness_long;
extern unsigned int sched_burst_smoothness_short;
extern unsigned int sched_burst_penalty_offset;
extern unsigned int sched_burst_penalty_scale;

/* Fixed-point log2(v + 1) with `fp` fractional bits (pure integer, O(1)). */
static inline u32 bore_log2p1_u64_u32fp(u64 v, u8 fp)
{
	int msb;
	u64 frac;

	if (!v)
		return 0;
	msb = fls64(v) - 1;
	if (msb <= 0)
		return 0;
	if (msb >= fp)
		frac = (v >> (msb - fp)) & ((1ULL << fp) - 1);
	else
		frac = (v << (fp - msb)) & ((1ULL << fp) - 1);
	return ((u32)msb << fp) | (u32)frac;
}

static inline u8 bore_calc_penalty(u64 burst_time)
{
	u32 greed = bore_log2p1_u64_u32fp(burst_time, 8);
	u32 offset = sched_burst_penalty_offset << 8;
	s32 diff = (s32)greed - (s32)offset;
	u32 pen;

	if (diff <= 0)
		return 0;
	pen = (u32)min_t(u64, ((u64)(u32)diff * sched_burst_penalty_scale) >> 16,
			 BORE_MAX_PENALTY);
	return (u8)pen;
}

static inline bool bore_eligible(struct sched_entity *se)
{
	if (!sched_bore || !entity_is_task(se))
		return false;
	if (sched_burst_exclude_kthreads &&
	    (container_of(se, struct task_struct, se)->flags & PF_KTHREAD))
		return false;
	return true;
}

static inline void bore_update_score(struct sched_entity *se)
{
	u8 max_pen = max(se->bore_prev_burst_penalty, se->bore_curr_burst_penalty);

	se->bore_burst_penalty = max_pen;
	se->bore_burst_score = max_pen >> 2;
}

static inline void bore_update_curr(struct sched_entity *curr, u64 delta_exec)
{
	if (!delta_exec || !bore_eligible(curr))
		return;
	curr->bore_burst_time += delta_exec;
	curr->bore_curr_burst_penalty = bore_calc_penalty(curr->bore_burst_time);
	bore_update_score(curr);
}

/*
 * Scale vruntime delta gently by BORE burst score so short-burst UI/input/audio
 * tasks stay ahead of long-running CPU loops without altering EAS util_avg or
 * sum_exec_runtime.
 */
static inline u64 bore_scale_delta(u64 delta, struct sched_entity *se)
{
	u32 score, mult;

	if (!bore_eligible(se))
		return delta;
	score = se->bore_burst_score;
	if (!score)
		return delta;
	/* 0..39 -> 1.00x .. ~2.95x vruntime advance (gentle, zero starvation) */
	mult = 1024U + (min_t(u32, score, 39U) * 51U);
	return mul_u64_u32_shr(delta, mult, 10);
}

static inline void bore_sleep_smooth(struct sched_entity *se)
{
	u32 prev, curr, smooth;

	if (!entity_is_task(se))
		return;
	prev = se->bore_prev_burst_penalty;
	curr = se->bore_curr_burst_penalty;
	smooth = (curr > prev) ? sched_burst_smoothness_long
			       : sched_burst_smoothness_short;
	se->bore_prev_burst_penalty = (u8)((prev * smooth + curr) / (smooth + 1U));
	se->bore_burst_time = 0;
	se->bore_curr_burst_penalty = 0;
	bore_update_score(se);
}

static inline void bore_fork_init(struct task_struct *p)
{
	struct sched_entity *se = &p->se;
	u8 inherited = 0;

	if (sched_bore && current && !(p->flags & PF_KTHREAD)) {
		inherited = READ_ONCE(current->se.bore_burst_penalty) >> 1;
	}
	se->bore_burst_time = 0;
	se->bore_prev_burst_penalty = inherited;
	se->bore_curr_burst_penalty = 0;
	se->bore_burst_penalty = inherited;
	se->bore_burst_score = inherited >> 2;
	se->bore_child_burst = 0;
	se->bore_child_burst_cnt = 0;
	se->bore_pad = 0;
	se->bore_child_burst_last_reset = 0;
}

#else /* !CONFIG_SCHED_BORE */

static inline void bore_update_curr(struct sched_entity *curr, u64 delta_exec) { }
static inline u64 bore_scale_delta(u64 delta, struct sched_entity *se) { return delta; }
static inline void bore_sleep_smooth(struct sched_entity *se) { }
static inline void bore_fork_init(struct task_struct *p) { }

#endif /* CONFIG_SCHED_BORE */

#endif /* _KERNEL_SCHED_BORE_H */
