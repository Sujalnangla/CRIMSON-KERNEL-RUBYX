/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Clean-room Xiaomi HyperOS Millet netlink-30 interface.
 * Struct sizes and offsets verified against HyperOS 4 libmillet_comm.so,
 * millet_monitor, and public GPL-2.0 millet.h ABI (ruby OS4.0.5.0.XPLCNXM).
 */
#ifndef _LINUX_MILLET_H
#define _LINUX_MILLET_H

#include <linux/types.h>

#define NETLINK_MILLET_DEFAULT		30
#define MILLET_MAGIC_SRC_FROM_USER	0xabcddcbaULL
#define MILLET_MAGIC_DST_FROM_USER	0x12341234ULL
/* Kernel swaps src/dest on replies (verified in libmillet_comm.so). */
#define MILLET_MAGIC_SRC_TO_USER	0x12341234ULL
#define MILLET_MAGIC_DST_TO_USER	0xabcddcbaULL

#define MILLET_PRI_USER_LEN		6
#define MILLET_PRI_KERN_LEN		7

enum millet_type {
	MILLET_O_TYPE = 0,
	MILLET_SIG_TYPE = 1,
	MILLET_BINDER_TYPE = 2,
	MILLET_BINDER_ST_TYPE = 3,
	MILLET_MEM_TYPE = 4,
	MILLET_PKG_TYPE = 5,
	MILLET_HANDSHK_TYPE = 6,
	MILLET_TYPES_NUM = 7,
};

enum millet_msg_kind {
	MILLET_MSG_O = 0,
	MILLET_MSG_LOOPBACK = 1,
	MILLET_MSG_TO_USER = 2,
	MILLET_MSG_TO_KERN = 3,
	MILLET_MSG_MAX = 4,
};

enum millet_binder_stat {
	MILLET_BINDER_IN_IDLE = 0,
	MILLET_BINDER_IN_BUSY = 1,
	MILLET_BINDER_THREAD_IN_BUSY = 2,
	MILLET_BINDER_PROC_IN_BUSY = 3,
	MILLET_BINDER_IN_TRANSACTION = 4,
};

enum millet_pkg_cmd {
	MILLET_PKG_ADD_UID = 1,
	MILLET_PKG_DEL_UID = 2,
	MILLET_PKG_CLEAR_UIDS = 3,
};

/* Userspace -> kernel payload (0x50 = 80B; with 16B nlmsghdr = 0x60). */
struct millet_from_user {
	__u32 owner;			/* 0x00: enum millet_type (1..6) */
	__u32 msg_type;			/* 0x04: 1=loopback, 3=to_kern */
	__u64 src_port;			/* 0x08: 0xabcddcba */
	__u64 dest_port;		/* 0x10: 0x12341234 */
	__u64 pri[MILLET_PRI_USER_LEN];	/* 0x18..0x47: reserved / sub-payload */
	union {
		struct {
			__u32 cmd;	/* 0x48: MILLET_PKG_* command */
			__u32 uid;	/* 0x4c: target UID */
		} pkg;
		struct {
			__u32 uid;	/* 0x48: queried UID */
			__u32 reserved;	/* 0x4c */
		} binder_st;
		__u64 raw;
	} mod;
};

/* Kernel -> userspace payload (0x90 = 144B; with 16B nlmsghdr = 0xa0). */
struct millet_to_user {
	__u32 msg_type;			/* 0x00: event subtype */
	__u32 owner;			/* 0x04: enum millet_type (1..6) */
	__u32 msg;			/* 0x08: MILLET_MSG_LOOPBACK / TO_USER */
	__u32 mod_type;			/* 0x0c: reserved */
	__u64 src_port;			/* 0x10: 0x12341234 */
	__u64 dest_port;		/* 0x18: 0xabcddcba */
	__u32 uid;			/* 0x20: target UID */
	__u32 pad1;			/* 0x24: alignment */
	__s64 tv_sec;			/* 0x28: monotonic seconds */
	__s64 tv_nsec;			/* 0x30: monotonic nanoseconds */
	__u64 pri[MILLET_PRI_KERN_LEN];	/* 0x38..0x6f: pri[0] = reason/sig */
	union {
		struct {
			__u64 pad;		/* 0x70 */
			__s32 killed_pid;	/* 0x78 */
			__u32 reserved;		/* 0x7c */
		} k_sig;
		struct {
			__u64 pad;		/* 0x70 */
			__u32 caller_uid;	/* 0x78 */
			__s32 caller_pid;	/* 0x7c */
			__s32 caller_tid;	/* 0x80 */
			__s32 dst_pid;		/* 0x84 */
			__u8  is_oneway;	/* 0x88 */
			__u8  pad2[3];		/* 0x89..0x8b */
			__u32 code;		/* 0x8c */
		} k_binder;
		struct {
			__s32 pid;		/* 0x70 */
			__s32 tid;		/* 0x74 */
			__u32 reason;		/* 0x78 */
			__u32 reserved;		/* 0x7c */
		} k_binder_stat;
		__u8 raw[32];			/* 0x70..0x8f */
	} mod;
};

#ifdef CONFIG_MILLET
bool millet_is_type_active(int type);
bool millet_is_uid_monitored(uid_t uid);
void millet_report_binder(uid_t dst_uid, uid_t caller_uid, pid_t caller_pid,
			  pid_t caller_tid, pid_t dst_pid, bool oneway,
			  u32 code);
void millet_report_sig(uid_t target_uid, pid_t target_pid, int sig);
void millet_report_pkg(uid_t uid, u32 proto);
#else
static inline bool millet_is_type_active(int type) { return false; }
static inline bool millet_is_uid_monitored(uid_t uid) { return false; }
static inline void millet_report_binder(uid_t dst_uid, uid_t caller_uid,
					pid_t caller_pid, pid_t caller_tid,
					pid_t dst_pid, bool oneway,
					u32 code) { }
static inline void millet_report_sig(uid_t target_uid, pid_t target_pid,
				     int sig) { }
static inline void millet_report_pkg(uid_t uid, u32 proto) { }
#endif

#endif /* _LINUX_MILLET_H */
