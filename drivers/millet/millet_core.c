// SPDX-License-Identifier: GPL-2.0
/*
 * Clean-room Xiaomi HyperOS Millet netlink-30 driver for MT6877 / Linux 4.19.
 *
 * Implements:
 *  - Netlink protocol 30 handshake & per-type nl_pid routing (1..6)
 *  - PKG_TYPE (5) concerned-UID tracking (ADD/DEL/CLEAR)
 *  - BINDER_ST_TYPE (3) non-blocking query response
 *  - Exact HyperOS 4 struct millet_to_user wire format (0x90 bytes) with
 *    monotonic timespec64 timestamps and BUILD_BUG_ON offset assertions
 *  - Non-blocking lock-safe ring buffer drained on system_highpri_wq
 *    (safe to invoke from binder_inner_proc_lock, siglock, and softirq)
 *  - Netfilter NF_INET_LOCAL_IN IPv4 + IPv6 packet wakeup notification
 *  - Universal per-(type, uid) rate limiting (even for non-PKG UIDs)
 *  - Read-only /proc/millet_stats diagnostics
 */
#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/init.h>
#include <linux/ktime.h>
#include <linux/millet.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netlink.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#define MILLET_MAX_UIDS		512
#define MILLET_RL_SLOTS		64
#define MILLET_RL_MASK		(MILLET_RL_SLOTS - 1)
#define MILLET_RING_SIZE	128
#define MILLET_RING_MASK	(MILLET_RING_SIZE - 1)
#define MILLET_BINDER_RL_NS	(150ULL * NSEC_PER_MSEC)
#define MILLET_SIG_RL_NS	(150ULL * NSEC_PER_MSEC)
#define MILLET_PKG_RL_NS	(500ULL * NSEC_PER_MSEC)

struct millet_rl_slot {
	u64 key;	/* ((u64)type << 32) | uid */
	u64 last_ns;
};

struct millet_event {
	u32 type;
	u32 uid;
	s64 tv_sec;
	s64 tv_nsec;
	u64 reason;
	u32 caller_uid;
	s32 caller_pid;
	s32 caller_tid;
	s32 dst_pid;
	u32 code;
	u8  is_oneway;
};

static struct sock *millet_nl_sock;
static atomic_t millet_ports[MILLET_TYPES_NUM];
static atomic_t millet_active_mask;
static atomic_t millet_uid_count;

static DEFINE_RAW_SPINLOCK(millet_uid_lock);
static uid_t millet_uids[MILLET_MAX_UIDS];

static DEFINE_RAW_SPINLOCK(millet_rl_lock);
static struct millet_rl_slot millet_rl_tab[MILLET_RL_SLOTS];

static DEFINE_RAW_SPINLOCK(millet_ring_lock);
static struct millet_event millet_ring[MILLET_RING_SIZE];
static u32 ring_head;
static u32 ring_tail;

static atomic64_t stat_handshakes;
static atomic64_t stat_cmd_add;
static atomic64_t stat_cmd_del;
static atomic64_t stat_cmd_clear;
static atomic64_t stat_ev_sent[MILLET_TYPES_NUM];
static atomic64_t stat_ev_ratelimited;
static atomic64_t stat_ev_dropped;
static atomic64_t stat_ev_senderr;

static void millet_tx_work_fn(struct work_struct *work);
static DECLARE_WORK(millet_tx_work, millet_tx_work_fn);

static inline bool millet_valid_type(int type)
{
	return type >= 1 && type < MILLET_TYPES_NUM;
}

bool millet_is_type_active(int type)
{
	if (!millet_valid_type(type))
		return false;
	return !!(atomic_read(&millet_active_mask) & BIT(type));
}
EXPORT_SYMBOL_GPL(millet_is_type_active);

static int millet_find_uid_locked(uid_t uid)
{
	int i;

	for (i = 0; i < MILLET_MAX_UIDS; i++) {
		if (millet_uids[i] == uid)
			return i;
	}
	return -1;
}

bool millet_is_uid_monitored(uid_t uid)
{
	unsigned long flags;
	bool found;

	if (uid == 0 || atomic_read(&millet_uid_count) == 0)
		return false;

	raw_spin_lock_irqsave(&millet_uid_lock, flags);
	found = millet_find_uid_locked(uid) >= 0;
	raw_spin_unlock_irqrestore(&millet_uid_lock, flags);
	return found;
}
EXPORT_SYMBOL_GPL(millet_is_uid_monitored);

static bool millet_ratelimit_allow(int type, uid_t uid, u64 interval_ns)
{
	u64 key = ((u64)(u32)type << 32) | (u32)uid;
	u32 slot = ((u32)uid * 2654435761U + (u32)type * 31U) & MILLET_RL_MASK;
	u64 now = ktime_get_ns();
	unsigned long flags;
	bool allow = true;

	raw_spin_lock_irqsave(&millet_rl_lock, flags);
	if (millet_rl_tab[slot].key == key &&
	    millet_rl_tab[slot].last_ns != 0 &&
	    now - millet_rl_tab[slot].last_ns < interval_ns) {
		allow = false;
	} else {
		millet_rl_tab[slot].key = key;
		millet_rl_tab[slot].last_ns = now ? now : 1;
	}
	raw_spin_unlock_irqrestore(&millet_rl_lock, flags);

	if (!allow)
		atomic64_inc(&stat_ev_ratelimited);
	return allow;
}

static void millet_uid_add(uid_t uid)
{
	unsigned long flags;
	int i, empty = -1;

	if (uid == 0)
		return;

	raw_spin_lock_irqsave(&millet_uid_lock, flags);
	for (i = 0; i < MILLET_MAX_UIDS; i++) {
		if (millet_uids[i] == uid) {
			raw_spin_unlock_irqrestore(&millet_uid_lock, flags);
			return;
		}
		if (empty < 0 && millet_uids[i] == 0)
			empty = i;
	}
	if (empty >= 0) {
		millet_uids[empty] = uid;
		atomic_inc(&millet_uid_count);
		atomic64_inc(&stat_cmd_add);
	}
	raw_spin_unlock_irqrestore(&millet_uid_lock, flags);
}

static void millet_uid_del(uid_t uid)
{
	unsigned long flags;
	int idx;

	if (uid == 0)
		return;

	raw_spin_lock_irqsave(&millet_uid_lock, flags);
	idx = millet_find_uid_locked(uid);
	if (idx >= 0) {
		millet_uids[idx] = 0;
		atomic_dec(&millet_uid_count);
		atomic64_inc(&stat_cmd_del);
	}
	raw_spin_unlock_irqrestore(&millet_uid_lock, flags);
}

static void millet_uid_clear(void)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&millet_uid_lock, flags);
	memset(millet_uids, 0, sizeof(millet_uids));
	atomic_set(&millet_uid_count, 0);
	atomic64_inc(&stat_cmd_clear);
	raw_spin_unlock_irqrestore(&millet_uid_lock, flags);
}

static void millet_fill_to_user(struct millet_to_user *pkt, int type,
				u32 msg_kind, const struct millet_event *ev)
{
	struct timespec64 ts;

	memset(pkt, 0, sizeof(*pkt));
	pkt->msg_type = (u32)type;
	pkt->owner = (u32)type;
	pkt->msg = msg_kind;
	pkt->src_port = MILLET_MAGIC_SRC_TO_USER;
	pkt->dest_port = MILLET_MAGIC_DST_TO_USER;

	if (!ev) {
		ktime_get_ts64(&ts);
		pkt->tv_sec = ts.tv_sec;
		pkt->tv_nsec = ts.tv_nsec;
		return;
	}

	pkt->uid = ev->uid;
	pkt->tv_sec = ev->tv_sec;
	pkt->tv_nsec = ev->tv_nsec;
	pkt->pri[0] = ev->reason;

	switch (type) {
	case MILLET_SIG_TYPE:
		pkt->mod.k_sig.killed_pid = ev->dst_pid;
		break;
	case MILLET_BINDER_TYPE:
		pkt->mod.k_binder.caller_uid = ev->caller_uid;
		pkt->mod.k_binder.caller_pid = ev->caller_pid;
		pkt->mod.k_binder.caller_tid = ev->caller_tid;
		pkt->mod.k_binder.dst_pid = ev->dst_pid;
		pkt->mod.k_binder.is_oneway = ev->is_oneway;
		pkt->mod.k_binder.code = ev->code;
		break;
	case MILLET_BINDER_ST_TYPE:
		pkt->mod.k_binder_stat.pid = ev->dst_pid;
		pkt->mod.k_binder_stat.tid = ev->caller_tid;
		pkt->mod.k_binder_stat.reason = (u32)ev->reason;
		break;
	default:
		break;
	}
}

static int millet_send_to_user(u32 dst_pid, int type, u32 msg_kind,
			       const struct millet_event *ev)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	struct millet_to_user *pkt;
	int ret;

	if (!millet_nl_sock || dst_pid == 0)
		return -ENOTCONN;

	skb = nlmsg_new(sizeof(*pkt), GFP_ATOMIC);
	if (!skb)
		return -ENOMEM;

	nlh = nlmsg_put(skb, 0, 0, NLMSG_DONE, sizeof(*pkt), 0);
	if (!nlh) {
		kfree_skb(skb);
		return -EMSGSIZE;
	}

	pkt = nlmsg_data(nlh);
	millet_fill_to_user(pkt, type, msg_kind, ev);

	NETLINK_CB(skb).dst_group = 0;
	ret = netlink_unicast(millet_nl_sock, skb, dst_pid, MSG_DONTWAIT);
	if (ret < 0) {
		/* Clear dead listener PID on ECONNREFUSED to avoid repeated errors */
		if (ret == -ECONNREFUSED && millet_valid_type(type)) {
			if (atomic_cmpxchg(&millet_ports[type], dst_pid, 0) == dst_pid)
				atomic_and(~(int)BIT(type), &millet_active_mask);
		}
		atomic64_inc(&stat_ev_senderr);
		return ret;
	}
	return 0;
}

static void millet_enqueue_event(const struct millet_event *ev, u64 rl_ns)
{
	unsigned long flags;
	u32 next;

	if (!millet_is_type_active((int)ev->type) || ev->uid == 0)
		return;

	if (!millet_ratelimit_allow((int)ev->type, ev->uid, rl_ns))
		return;

	raw_spin_lock_irqsave(&millet_ring_lock, flags);
	next = (ring_head + 1) & MILLET_RING_MASK;
	if (unlikely(next == ring_tail)) {
		raw_spin_unlock_irqrestore(&millet_ring_lock, flags);
		atomic64_inc(&stat_ev_dropped);
		return;
	}
	millet_ring[ring_head] = *ev;
	ring_head = next;
	raw_spin_unlock_irqrestore(&millet_ring_lock, flags);

	queue_work(system_highpri_wq, &millet_tx_work);
}

void millet_report_binder(uid_t dst_uid, uid_t caller_uid, pid_t caller_pid,
			  pid_t caller_tid, pid_t dst_pid, bool oneway,
			  u32 code)
{
	struct millet_event ev;
	struct timespec64 ts;

	ktime_get_ts64(&ts);
	ev.type = MILLET_BINDER_TYPE;
	ev.uid = dst_uid;
	ev.tv_sec = ts.tv_sec;
	ev.tv_nsec = ts.tv_nsec;
	ev.reason = oneway ? 0ULL : 1ULL;
	ev.caller_uid = caller_uid;
	ev.caller_pid = caller_pid;
	ev.caller_tid = caller_tid;
	ev.dst_pid = dst_pid;
	ev.code = code;
	ev.is_oneway = oneway ? 1 : 0;

	millet_enqueue_event(&ev, MILLET_BINDER_RL_NS);
}
EXPORT_SYMBOL_GPL(millet_report_binder);

void millet_report_sig(uid_t target_uid, pid_t target_pid, int sig)
{
	struct millet_event ev;
	struct timespec64 ts;

	memset(&ev, 0, sizeof(ev));
	ktime_get_ts64(&ts);
	ev.type = MILLET_SIG_TYPE;
	ev.uid = target_uid;
	ev.tv_sec = ts.tv_sec;
	ev.tv_nsec = ts.tv_nsec;
	ev.reason = (u64)(u32)sig;
	ev.dst_pid = target_pid;

	millet_enqueue_event(&ev, MILLET_SIG_RL_NS);
}
EXPORT_SYMBOL_GPL(millet_report_sig);

void millet_report_pkg(uid_t uid, u32 proto)
{
	struct millet_event ev;
	struct timespec64 ts;

	memset(&ev, 0, sizeof(ev));
	ktime_get_ts64(&ts);
	ev.type = MILLET_PKG_TYPE;
	ev.uid = uid;
	ev.tv_sec = ts.tv_sec;
	ev.tv_nsec = ts.tv_nsec;
	ev.reason = proto;

	millet_enqueue_event(&ev, MILLET_PKG_RL_NS);
}
EXPORT_SYMBOL_GPL(millet_report_pkg);

static void millet_tx_work_fn(struct work_struct *work)
{
	struct millet_event ev;
	unsigned long flags;
	int budget = MILLET_RING_SIZE;

	while (budget-- > 0) {
		u32 port;

		raw_spin_lock_irqsave(&millet_ring_lock, flags);
		if (ring_head == ring_tail) {
			raw_spin_unlock_irqrestore(&millet_ring_lock, flags);
			break;
		}
		ev = millet_ring[ring_tail];
		ring_tail = (ring_tail + 1) & MILLET_RING_MASK;
		raw_spin_unlock_irqrestore(&millet_ring_lock, flags);

		if (!millet_valid_type(ev.type))
			continue;
		port = (u32)atomic_read(&millet_ports[ev.type]);
		if (!port)
			continue;

		if (millet_send_to_user(port, ev.type, MILLET_MSG_TO_USER, &ev) == 0)
			atomic64_inc(&stat_ev_sent[ev.type]);
	}
}

static void millet_nl_recv(struct sk_buff *skb)
{
	struct nlmsghdr *nlh;
	struct millet_from_user *req;
	u32 src_nl_pid;
	int owner;

	if (!skb || skb->len < NLMSG_HDRLEN)
		return;

	nlh = nlmsg_hdr(skb);
	if (nlh->nlmsg_len < NLMSG_HDRLEN + 0x18 ||
	    skb->len < NLMSG_HDRLEN + 0x18)
		return;

	req = nlmsg_data(nlh);
	owner = (int)req->owner;
	if (!millet_valid_type(owner))
		return;

	/* Verify HyperOS libmillet_comm.so magic header */
	if (req->src_port != MILLET_MAGIC_SRC_FROM_USER ||
	    req->dest_port != MILLET_MAGIC_DST_FROM_USER)
		return;

	src_nl_pid = nlh->nlmsg_pid ? nlh->nlmsg_pid : NETLINK_CB(skb).portid;

	if (req->msg_type == MILLET_MSG_LOOPBACK) {
		atomic_set(&millet_ports[owner], (int)src_nl_pid);
		atomic_or(BIT(owner), &millet_active_mask);
		atomic64_inc(&stat_handshakes);
		millet_send_to_user(src_nl_pid, owner, MILLET_MSG_LOOPBACK, NULL);
		return;
	}

	/* Handle GreezeManagerServiceNative commands (mod at 0x48..0x4f) */
	if (nlh->nlmsg_len >= NLMSG_HDRLEN + sizeof(*req) &&
	    skb->len >= NLMSG_HDRLEN + sizeof(*req)) {
		if (owner == MILLET_PKG_TYPE) {
			switch (req->mod.pkg.cmd) {
			case MILLET_PKG_ADD_UID:
				millet_uid_add((uid_t)req->mod.pkg.uid);
				break;
			case MILLET_PKG_DEL_UID:
				millet_uid_del((uid_t)req->mod.pkg.uid);
				break;
			case MILLET_PKG_CLEAR_UIDS:
				millet_uid_clear();
				break;
			default:
				break;
			}
		} else if (owner == MILLET_BINDER_ST_TYPE &&
			   req->msg_type == MILLET_MSG_TO_KERN) {
			struct millet_event ev;
			struct timespec64 ts;

			memset(&ev, 0, sizeof(ev));
			ktime_get_ts64(&ts);
			ev.type = MILLET_BINDER_ST_TYPE;
			ev.uid = req->mod.binder_st.uid;
			ev.tv_sec = ts.tv_sec;
			ev.tv_nsec = ts.tv_nsec;
			ev.reason = MILLET_BINDER_IN_IDLE;
			if (millet_send_to_user(src_nl_pid, owner,
						MILLET_MSG_TO_USER, &ev) == 0)
				atomic64_inc(&stat_ev_sent[owner]);
		}
	}
}

static unsigned int millet_pkg_nf_hook(void *priv, struct sk_buff *skb,
					 const struct nf_hook_state *state)
{
	struct sock *sk;
	uid_t uid;

	if (likely(atomic_read(&millet_uid_count) == 0))
		return NF_ACCEPT;
	if (!millet_is_type_active(MILLET_PKG_TYPE))
		return NF_ACCEPT;
	if (!skb)
		return NF_ACCEPT;

	sk = skb_to_full_sk(skb);
	if (!sk || !sk_fullsock(sk))
		return NF_ACCEPT;

	uid = from_kuid_munged(&init_user_ns, sk->sk_uid);
	if (uid < 10000)
		return NF_ACCEPT;

	if (millet_is_uid_monitored(uid))
		millet_report_pkg(uid, sk->sk_protocol);

	return NF_ACCEPT;
}

static struct nf_hook_ops millet_nf_ops[] = {
	{
		.hook		= millet_pkg_nf_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP_PRI_LAST,
	},
	{
		.hook		= millet_pkg_nf_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP6_PRI_LAST,
	},
};

static int millet_stats_show(struct seq_file *m, void *v)
{
	int i;

	seq_printf(m, "netlink_proto: %d\n", NETLINK_MILLET_DEFAULT);
	seq_printf(m, "active_mask: 0x%x\n", atomic_read(&millet_active_mask));
	seq_printf(m, "monitored_uids: %d\n", atomic_read(&millet_uid_count));
	seq_printf(m, "handshakes: %lld\n", (long long)atomic64_read(&stat_handshakes));
	seq_printf(m, "cmd_add: %lld  cmd_del: %lld  cmd_clear: %lld\n",
		   (long long)atomic64_read(&stat_cmd_add),
		   (long long)atomic64_read(&stat_cmd_del),
		   (long long)atomic64_read(&stat_cmd_clear));
	seq_printf(m, "ratelimited: %lld  dropped: %lld  send_err: %lld\n",
		   (long long)atomic64_read(&stat_ev_ratelimited),
		   (long long)atomic64_read(&stat_ev_dropped),
		   (long long)atomic64_read(&stat_ev_senderr));
	for (i = 1; i < MILLET_TYPES_NUM; i++) {
		seq_printf(m, "type[%d]: port=%d sent=%lld\n", i,
			   atomic_read(&millet_ports[i]),
			   (long long)atomic64_read(&stat_ev_sent[i]));
	}
	return 0;
}

static int millet_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, millet_stats_show, NULL);
}

static const struct file_operations millet_stats_fops = {
	.open		= millet_stats_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int __init millet_core_init(void)
{
	struct netlink_kernel_cfg cfg = {
		.input = millet_nl_recv,
	};
	int ret;

	BUILD_BUG_ON(sizeof(struct millet_from_user) != 0x50);
	BUILD_BUG_ON(offsetof(struct millet_from_user, owner) != 0x00);
	BUILD_BUG_ON(offsetof(struct millet_from_user, msg_type) != 0x04);
	BUILD_BUG_ON(offsetof(struct millet_from_user, src_port) != 0x08);
	BUILD_BUG_ON(offsetof(struct millet_from_user, dest_port) != 0x10);
	BUILD_BUG_ON(offsetof(struct millet_from_user, mod.pkg.cmd) != 0x48);
	BUILD_BUG_ON(offsetof(struct millet_from_user, mod.pkg.uid) != 0x4c);

	BUILD_BUG_ON(sizeof(struct millet_to_user) != 0x90);
	BUILD_BUG_ON(offsetof(struct millet_to_user, owner) != 0x04);
	BUILD_BUG_ON(offsetof(struct millet_to_user, msg) != 0x08);
	BUILD_BUG_ON(offsetof(struct millet_to_user, src_port) != 0x10);
	BUILD_BUG_ON(offsetof(struct millet_to_user, dest_port) != 0x18);
	BUILD_BUG_ON(offsetof(struct millet_to_user, uid) != 0x20);
	BUILD_BUG_ON(offsetof(struct millet_to_user, tv_sec) != 0x28);
	BUILD_BUG_ON(offsetof(struct millet_to_user, tv_nsec) != 0x30);
	BUILD_BUG_ON(offsetof(struct millet_to_user, pri[0]) != 0x38);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_sig.killed_pid) != 0x78);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.caller_uid) != 0x78);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.caller_pid) != 0x7c);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.caller_tid) != 0x80);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.dst_pid) != 0x84);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.is_oneway) != 0x88);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder.code) != 0x8c);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder_stat.pid) != 0x70);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder_stat.tid) != 0x74);
	BUILD_BUG_ON(offsetof(struct millet_to_user, mod.k_binder_stat.reason) != 0x78);

	millet_nl_sock = netlink_kernel_create(&init_net,
					       NETLINK_MILLET_DEFAULT, &cfg);
	if (!millet_nl_sock) {
		pr_err("millet: failed to create netlink socket proto=%d\n",
		       NETLINK_MILLET_DEFAULT);
		return -ENOMEM;
	}

	ret = nf_register_net_hooks(&init_net, millet_nf_ops,
				    ARRAY_SIZE(millet_nf_ops));
	if (ret)
		pr_warn("millet: nf_register_net_hooks failed: %d\n", ret);

	proc_create("millet_stats", 0444, NULL, &millet_stats_fops);
	pr_info("millet: initialized clean-room HyperOS netlink-%d driver\n",
		NETLINK_MILLET_DEFAULT);
	return 0;
}
late_initcall(millet_core_init);
