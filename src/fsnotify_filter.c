// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2026 Yervant7
 *
 * HuntMemory-KPM (HMKPM) - /proc fsnotify Event Filter (Linux 5.10 - 6.12)
 */

#include <hmkpm_internal.h>

#define PROC_SUPER_MAGIC	0x9fa0

/* Default GKI 5.10 to 6.12 offsets (overridden dynamically via BTF when available) */
#define SUPER_BLOCK_OFF		40
#define MAGIC_OFF		96

static unsigned long fsnotify_addr = 0;
static bool fsnotify_available = false;
static bool fsnotify_hooked = false;
static int fsnotify_inode_sb_off = SUPER_BLOCK_OFF;
static int fsnotify_sb_magic_off = MAGIC_OFF;
static int fsnotify_cred_off = -1;
static int fsnotify_uid_off = -1;

/*
 * Writer-side cooperative sleepable lock serializing concurrent KPM_CTL0,
 * syscall control mutations, lazy hook installation, and KPM_EXIT cleanup.
 * The fsnotify hook path (before_fsnotify) never takes this lock and reads
 * mode / allowlist entries strictly via READ_ONCE + smp_rmb().
 */
static struct hmkpm_aligned_atomic fsnotify_ctl_lock;

/*
 * Read-mostly filter state isolated from write-heavy locks and counters.
 * The 16-entry allowlist (64 bytes) fits on a single 64-byte cache line.
 */
static volatile uint8_t fsnotify_mode HMKPM_CACHELINE_ALIGN = HMKPM_FSNOTIFY_OFF;
static volatile uint32_t fsnotify_uid_count = 0;
static volatile uint32_t fsnotify_caller_uids[HMKPM_FSNOTIFY_MAX_UIDS]
	__attribute__((aligned(64)));

/* Per-CPU sharded in-flight counters to prevent cross-core cache-line bouncing */
struct hmkpm_fsnotify_shard {
	volatile int count;
	uint8_t _pad[64U - sizeof(int)];
} __attribute__((aligned(64)));

static struct hmkpm_fsnotify_shard fsnotify_in_flight[HMKPM_IN_FLIGHT_SHARDS]
	HMKPM_CACHELINE_ALIGN;

static inline unsigned int hmkpm_fsnotify_enter_in_flight(void)
{
	unsigned int shard = hmkpm_cpu_shard();

	hmkpm_atomic_add_return(&fsnotify_in_flight[shard].count, 1);
	return shard;
}

static inline void hmkpm_fsnotify_leave_in_flight(unsigned int shard)
{
	hmkpm_atomic_add_return(&fsnotify_in_flight[shard].count, -1);
}

int hmkpm_fsnotify_in_flight_sum(void)
{
	int total = 0;
	unsigned int i;

	for (i = 0; i < HMKPM_IN_FLIGHT_SHARDS; i++)
		total += hmkpm_atomic_read(&fsnotify_in_flight[i].count);
	return total;
}

static inline void hmkpm_fsnotify_lock(void)
{
	unsigned int spins = 0;

	while (hmkpm_atomic_cmpxchg(&fsnotify_ctl_lock.count, 0, 1) != 0) {
		if (++spins < 64U) {
			hmkpm_cpu_relax();
		} else if (kf_schedule) {
			kfunc(schedule)();
			spins = 0;
		} else {
			hmkpm_cond_resched();
			hmkpm_cpu_relax();
		}
	}
}

static inline void hmkpm_fsnotify_unlock(void)
{
	hmkpm_atomic_store_release(&fsnotify_ctl_lock.count, 0);
}

static void hmkpm_fsnotify_resolve_offsets(void)
{
	typedef int (*kp_btf_available_fn)(void);
	typedef long (*kp_btf_member_offset_fn)(const char *struct_name, const char *member);

	kp_btf_available_fn btf_avail =
		(kp_btf_available_fn)symbol_lookup_name("kp_btf_available");
	kp_btf_member_offset_fn btf_off =
		(kp_btf_member_offset_fn)symbol_lookup_name("kp_btf_member_offset");
	bool sb_from_btf = false;

	fsnotify_inode_sb_off = SUPER_BLOCK_OFF;
	fsnotify_sb_magic_off = MAGIC_OFF;
	fsnotify_cred_off = (task_struct_offset.cred_offset >= 0 &&
			     (task_struct_offset.cred_offset & 7) == 0) ?
			    (int)task_struct_offset.cred_offset : -1;
	fsnotify_uid_off = (cred_offset.uid_offset >= 0 &&
			    (cred_offset.uid_offset & 3) == 0) ?
			   (int)cred_offset.uid_offset : -1;

	if (btf_avail && btf_off && btf_avail()) {
		long sb_off = btf_off("inode", "i_sb");
		long magic_off = btf_off("super_block", "s_magic");

		if (fsnotify_cred_off < 0) {
			long c_off = btf_off("task_struct", "cred");

			if (c_off >= 0 && c_off < 0x4000 && (c_off & 7) == 0)
				fsnotify_cred_off = (int)c_off;
		}

		if (fsnotify_uid_off < 0) {
			long u_off = btf_off("cred", "uid");

			if (u_off >= 0 && u_off < 512 && (u_off & 3) == 0)
				fsnotify_uid_off = (int)u_off;
		}

		if (sb_off >= 0 && sb_off < 4096 && (sb_off & 7) == 0 &&
		    magic_off >= 0 && magic_off < 4096 && (magic_off & 7) == 0) {
			fsnotify_inode_sb_off = (int)sb_off;
			fsnotify_sb_magic_off = (int)magic_off;
			sb_from_btf = true;
		} else {
			hmkpm_warn("fsnotify BTF lookup returned invalid offsets (i_sb=%ld, s_magic=%ld), using GKI fallback\n",
				   sb_off, magic_off);
		}
	}

	hmkpm_info("fsnotify offsets (%s): inode.i_sb=%d super_block.s_magic=%d task.cred=%d cred.uid=%d\n",
		   sb_from_btf ? "BTF" : "GKI fallback",
		   fsnotify_inode_sb_off, fsnotify_sb_magic_off,
		   fsnotify_cred_off, fsnotify_uid_off);
}

static inline bool hmkpm_fsnotify_can_resolve_uid(void)
{
	return (fsnotify_cred_off >= 0 && (fsnotify_cred_off & 7) == 0 &&
		fsnotify_uid_off >= 0 && (fsnotify_uid_off & 3) == 0);
}

static inline bool hmkpm_fsnotify_current_uid(uint32_t *out_uid)
{
	struct task_struct *cur = current;
	uintptr_t cred_addr = 0;
	uint32_t uid = HMKPM_FSNOTIFY_INVALID_UID;

	if (!hmkpm_fsnotify_can_resolve_uid())
		return false;

	if (!cur || is_bad_address(cur))
		return false;

	if (hmkpm_copy_from_kernel_nofault(&cred_addr,
					   (const void *)((uintptr_t)cur + (uintptr_t)fsnotify_cred_off),
					   sizeof(cred_addr)) != 0)
		return false;

	if (!cred_addr || is_bad_address((void *)cred_addr) ||
	    (cred_addr & 7UL) != 0 || cred_addr >= (uintptr_t)-4096UL)
		return false;

	if (hmkpm_copy_from_kernel_nofault(&uid,
					   (const void *)(cred_addr + (uintptr_t)fsnotify_uid_off),
					   sizeof(uid)) != 0)
		return false;

	if (uid == HMKPM_FSNOTIFY_INVALID_UID)
		return false;

	*out_uid = uid;
	return true;
}

static inline bool is_proc_inode(const struct inode *inode)
{
	uintptr_t i_addr = (uintptr_t)inode;
	uintptr_t sb_addr = 0;
	unsigned long s_magic = 0;

	if (!i_addr || is_bad_address((void *)i_addr) || (i_addr & 7UL) || i_addr >= (uintptr_t)-4096UL)
		return false;

	if (hmkpm_copy_from_kernel_nofault(&sb_addr,
					   (const void *)(i_addr + (uintptr_t)fsnotify_inode_sb_off),
					   sizeof(sb_addr)) != 0)
		return false;

	if (!sb_addr || is_bad_address((void *)sb_addr) || (sb_addr & 7UL) || sb_addr >= (uintptr_t)-4096UL)
		return false;

	if (hmkpm_copy_from_kernel_nofault(&s_magic,
					   (const void *)(sb_addr + (uintptr_t)fsnotify_sb_magic_off),
					   sizeof(s_magic)) != 0)
		return false;

	return (s_magic == PROC_SUPER_MAGIC);
}

/*
 * int fsnotify(__u32 mask, const void *data, int data_type, struct inode *dir,
 *              const struct qstr *file_name, struct inode *inode, u32 cookie)
 */
static void before_fsnotify(hook_fargs7_t *args, void *udata)
{
	struct inode *dir;
	struct inode *inode;
	uint8_t mode;
	unsigned int shard;

	(void)udata;

	if (unlikely(READ_ONCE(module_exiting)) || !READ_ONCE(hook_active) || !args)
		return;

	mode = READ_ONCE(fsnotify_mode);
	if (mode == HMKPM_FSNOTIFY_OFF)
		return;

	if (mode == HMKPM_FSNOTIFY_CALLER_UIDS && READ_ONCE(fsnotify_uid_count) == 0)
		return;

	dir   = (struct inode *)args->arg3;
	inode = (struct inode *)args->arg5;
	if (!inode && !dir)
		return;

	shard = hmkpm_fsnotify_enter_in_flight();
	if (unlikely(READ_ONCE(module_exiting)) || !READ_ONCE(hook_active))
		goto out_leave;

	mode = READ_ONCE(fsnotify_mode);
	if (mode == HMKPM_FSNOTIFY_CALLER_UIDS) {
		uint32_t cur_uid = HMKPM_FSNOTIFY_INVALID_UID;
		uint32_t match_acc = 0;
		unsigned int i;

		if (READ_ONCE(fsnotify_uid_count) == 0)
			goto out_leave;

		if (!hmkpm_fsnotify_current_uid(&cur_uid))
			goto out_leave;

		smp_rmb();
		/* Constant-time branchless scan across the single 64-byte allowlist line */
		for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++)
			match_acc |= (uint32_t)(READ_ONCE(fsnotify_caller_uids[i]) == cur_uid);

		if (!match_acc)
			goto out_leave;
	} else if (mode != HMKPM_FSNOTIFY_GLOBAL) {
		goto out_leave;
	}

	if ((inode && is_proc_inode(inode)) ||
	    (dir && dir != inode && is_proc_inode(dir))) {
		args->skip_origin = 1;
		args->ret = 0;
	}

out_leave:
	hmkpm_fsnotify_leave_in_flight(shard);
}

/* Writer-locked allowlist and mode helpers (caller holds fsnotify_ctl_lock) */
static long hmkpm_fsnotify_ensure_hooked_locked(void)
{
	hook_err_t err;

	if (READ_ONCE(fsnotify_hooked))
		return 0;

	if (unlikely(READ_ONCE(module_exiting)))
		return -EBUSY;

	if (!READ_ONCE(fsnotify_available) || !fsnotify_addr)
		return -EOPNOTSUPP;

	err = hook_wrap7((void *)fsnotify_addr, before_fsnotify, 0, 0);
	if (err) {
		hmkpm_error("hook installation of fsnotify failed: %d\n", err);
		return -EIO;
	}

	WRITE_ONCE(fsnotify_hooked, true);
	smp_wmb();
	hmkpm_info("fsnotify: hook attached on demand\n");
	return 0;
}

static long hmkpm_fsnotify_set_mode_locked(uint32_t mode)
{
	long rc;

	if (mode == HMKPM_FSNOTIFY_OFF) {
		WRITE_ONCE(fsnotify_mode, HMKPM_FSNOTIFY_OFF);
		smp_wmb();
		return 0;
	}

	if (mode == HMKPM_FSNOTIFY_GLOBAL) {
		rc = hmkpm_fsnotify_ensure_hooked_locked();
		if (rc != 0)
			return rc;
		WRITE_ONCE(fsnotify_mode, HMKPM_FSNOTIFY_GLOBAL);
		smp_wmb();
		return 0;
	}

	if (mode == HMKPM_FSNOTIFY_CALLER_UIDS) {
		if (!hmkpm_fsnotify_can_resolve_uid())
			return -EOPNOTSUPP;
		rc = hmkpm_fsnotify_ensure_hooked_locked();
		if (rc != 0)
			return rc;
		WRITE_ONCE(fsnotify_mode, HMKPM_FSNOTIFY_CALLER_UIDS);
		smp_wmb();
		return 0;
	}

	return -EINVAL;
}

static long hmkpm_fsnotify_add_uid_locked(uint32_t uid, bool *already_present)
{
	int free_idx = -1;
	uint32_t cur_count = READ_ONCE(fsnotify_uid_count);
	unsigned int i;

	if (already_present)
		*already_present = false;

	if (uid == HMKPM_FSNOTIFY_INVALID_UID)
		return -EINVAL;

	for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++) {
		uint32_t cur = READ_ONCE(fsnotify_caller_uids[i]);

		if (cur == uid) {
			if (already_present)
				*already_present = true;
			return 0;
		}
		if (cur == HMKPM_FSNOTIFY_INVALID_UID && free_idx < 0)
			free_idx = (int)i;
	}

	if (free_idx < 0)
		return -ENOSPC;

	smp_wmb();
	WRITE_ONCE(fsnotify_caller_uids[free_idx], uid);
	smp_wmb();
	WRITE_ONCE(fsnotify_uid_count, cur_count + 1U);
	smp_wmb();
	return 0;
}

static long hmkpm_fsnotify_del_uid_locked(uint32_t uid)
{
	unsigned int i;

	if (uid == HMKPM_FSNOTIFY_INVALID_UID)
		return -EINVAL;

	for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++) {
		if (READ_ONCE(fsnotify_caller_uids[i]) == uid) {
			uint32_t cur_count = READ_ONCE(fsnotify_uid_count);

			WRITE_ONCE(fsnotify_caller_uids[i], HMKPM_FSNOTIFY_INVALID_UID);
			smp_wmb();
			if (cur_count > 0)
				WRITE_ONCE(fsnotify_uid_count, cur_count - 1U);
			smp_wmb();
			return 0;
		}
	}

	return -ENOENT;
}

static void hmkpm_fsnotify_clear_uids_locked(void)
{
	unsigned int i;

	WRITE_ONCE(fsnotify_uid_count, 0);
	smp_wmb();
	for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++)
		WRITE_ONCE(fsnotify_caller_uids[i], HMKPM_FSNOTIFY_INVALID_UID);
	smp_wmb();
}

static long hmkpm_fsnotify_set_uids_locked(const uint32_t *in_uids, uint32_t in_count)
{
	uint32_t dedup[HMKPM_FSNOTIFY_MAX_UIDS];
	uint32_t out_count = 0;
	unsigned int i;
	unsigned int j;

	if (in_count > HMKPM_FSNOTIFY_MAX_UIDS)
		return -EINVAL;

	for (i = 0; i < in_count; i++) {
		uint32_t uid = in_uids[i];
		bool dup = false;

		if (uid == HMKPM_FSNOTIFY_INVALID_UID)
			return -EINVAL;

		for (j = 0; j < out_count; j++) {
			if (dedup[j] == uid) {
				dup = true;
				break;
			}
		}

		if (!dup)
			dedup[out_count++] = uid;
	}

	for (i = 0; i < out_count; i++)
		WRITE_ONCE(fsnotify_caller_uids[i], dedup[i]);
	for (; i < HMKPM_FSNOTIFY_MAX_UIDS; i++)
		WRITE_ONCE(fsnotify_caller_uids[i], HMKPM_FSNOTIFY_INVALID_UID);
	smp_wmb();
	WRITE_ONCE(fsnotify_uid_count, out_count);
	smp_wmb();
	return 0;
}

static void hmkpm_fsnotify_snapshot_locked(struct hmkpm_fsnotify_ctl *out)
{
	bool hooked = READ_ONCE(fsnotify_hooked);
	uint32_t count = 0;
	unsigned int i;

	out->hooked = hooked ? 1U : 0U;
	out->mode = hooked ? (uint32_t)READ_ONCE(fsnotify_mode) : (uint32_t)HMKPM_FSNOTIFY_OFF;

	for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++) {
		uint32_t uid = READ_ONCE(fsnotify_caller_uids[i]);

		if (uid != HMKPM_FSNOTIFY_INVALID_UID)
			out->uids[count++] = uid;
	}

	out->uid_count = count;
	for (i = count; i < HMKPM_FSNOTIFY_MAX_UIDS; i++)
		out->uids[i] = HMKPM_FSNOTIFY_INVALID_UID;
}

static int hmkpm_parse_uid(const char *s, uint32_t *out_uid)
{
	uint64_t val = 0;
	bool has_digit = false;

	s = hmkpm_skip_spaces(s);
	if (!s || !*s)
		return -EINVAL;

	while (*s >= '0' && *s <= '9') {
		has_digit = true;
		val = val * 10ULL + (uint64_t)(*s - '0');
		if (val >= (uint64_t)HMKPM_FSNOTIFY_INVALID_UID)
			return -EINVAL;
		s++;
	}

	if (!has_digit)
		return -EINVAL;

	s = hmkpm_skip_spaces(s);
	if (*s != '\0')
		return -EINVAL;

	*out_uid = (uint32_t)val;
	return 0;
}

static void hmkpm_fsnotify_format_status(char *out_buf, size_t out_cap)
{
	struct hmkpm_fsnotify_ctl snap;
	struct hmkpm_strbuf sb;
	unsigned int i;

	hmkpm_memzero(&snap, sizeof(snap));
	hmkpm_fsnotify_lock();
	hmkpm_fsnotify_snapshot_locked(&snap);
	hmkpm_fsnotify_unlock();

	hmkpm_sb_init(&sb, out_buf, out_cap);
	hmkpm_sb_puts(&sb, "fsnotify: hooked=");
	hmkpm_sb_putc(&sb, snap.hooked ? '1' : '0');
	hmkpm_sb_puts(&sb, " mode=");
	hmkpm_sb_puts(&sb, hmkpm_fsnotify_mode_name((uint8_t)snap.mode));
	hmkpm_sb_puts(&sb, " uids=[");

	for (i = 0; i < snap.uid_count; i++) {
		if (i > 0)
			hmkpm_sb_putc(&sb, ',');
		hmkpm_sb_put_u64(&sb, (uint64_t)snap.uids[i]);
	}
	hmkpm_sb_puts(&sb, "]\n");
}

bool hmkpm_fsnotify_is_available(void)
{
	return READ_ONCE(fsnotify_available);
}

bool hmkpm_fsnotify_is_hooked(void)
{
	return READ_ONCE(fsnotify_hooked);
}

uint8_t hmkpm_get_fsnotify_mode(void)
{
	if (!READ_ONCE(fsnotify_hooked))
		return HMKPM_FSNOTIFY_OFF;
	return READ_ONCE(fsnotify_mode);
}

long hmkpm_fsnotify_ctl(const char *subcmd, char *out_buf, size_t out_cap)
{
	const char *cmd = hmkpm_skip_spaces(subcmd);
	const char *arg = NULL;
	struct hmkpm_strbuf sb;

	if (*cmd == '\0' || hmkpm_streq(cmd, "status")) {
		hmkpm_fsnotify_format_status(out_buf, out_cap);
		return 0;
	}

	hmkpm_sb_init(&sb, out_buf, out_cap);

	if (!READ_ONCE(fsnotify_available)) {
		hmkpm_sb_puts(&sb, "fsnotify: unavailable on this kernel\n");
		return -EOPNOTSUPP;
	}

	if (hmkpm_streq(cmd, "global")) {
		long rc;

		hmkpm_fsnotify_lock();
		rc = hmkpm_fsnotify_set_mode_locked(HMKPM_FSNOTIFY_GLOBAL);
		hmkpm_fsnotify_unlock();
		if (rc != 0) {
			hmkpm_sb_puts(&sb, "fsnotify: failed to attach hook\n");
			return rc;
		}
		hmkpm_sb_puts(&sb, "fsnotify: mode=global\n");
		return 0;
	}

	if (hmkpm_streq(cmd, "off")) {
		hmkpm_fsnotify_lock();
		(void)hmkpm_fsnotify_set_mode_locked(HMKPM_FSNOTIFY_OFF);
		hmkpm_fsnotify_unlock();
		hmkpm_sb_puts(&sb, "fsnotify: mode=off\n");
		return 0;
	}

	if (hmkpm_streq(cmd, "uids")) {
		long rc;

		hmkpm_fsnotify_lock();
		rc = hmkpm_fsnotify_set_mode_locked(HMKPM_FSNOTIFY_CALLER_UIDS);
		hmkpm_fsnotify_unlock();
		if (rc == -EOPNOTSUPP) {
			hmkpm_sb_puts(&sb, "fsnotify: cred/uid offsets unavailable\n");
			return rc;
		}
		if (rc != 0) {
			hmkpm_sb_puts(&sb, "fsnotify: failed to attach hook\n");
			return rc;
		}
		hmkpm_sb_puts(&sb, "fsnotify: mode=uids\n");
		return 0;
	}

	if (hmkpm_match_prefix_word(cmd, "add", &arg)) {
		uint32_t uid = HMKPM_FSNOTIFY_INVALID_UID;
		bool already = false;
		long rc;

		if (hmkpm_parse_uid(arg, &uid) != 0) {
			hmkpm_sb_puts(&sb, "fsnotify: invalid uid\n");
			return -EINVAL;
		}

		hmkpm_fsnotify_lock();
		rc = hmkpm_fsnotify_add_uid_locked(uid, &already);
		hmkpm_fsnotify_unlock();

		if (rc == -ENOSPC) {
			hmkpm_sb_puts(&sb, "fsnotify: allowlist full\n");
			return rc;
		}
		if (rc != 0) {
			hmkpm_sb_puts(&sb, "fsnotify: invalid uid\n");
			return rc;
		}

		if (already) {
			hmkpm_sb_puts(&sb, "fsnotify: uid ");
			hmkpm_sb_put_u64(&sb, (uint64_t)uid);
			hmkpm_sb_puts(&sb, " already in allowlist\n");
			return 0;
		}

		hmkpm_sb_puts(&sb, "fsnotify: added uid ");
		hmkpm_sb_put_u64(&sb, (uint64_t)uid);
		hmkpm_sb_putc(&sb, '\n');
		return 0;
	}

	if (hmkpm_match_prefix_word(cmd, "del", &arg)) {
		uint32_t uid = HMKPM_FSNOTIFY_INVALID_UID;
		long rc;

		if (hmkpm_parse_uid(arg, &uid) != 0) {
			hmkpm_sb_puts(&sb, "fsnotify: invalid uid\n");
			return -EINVAL;
		}

		hmkpm_fsnotify_lock();
		rc = hmkpm_fsnotify_del_uid_locked(uid);
		hmkpm_fsnotify_unlock();

		if (rc == 0) {
			hmkpm_sb_puts(&sb, "fsnotify: removed uid ");
			hmkpm_sb_put_u64(&sb, (uint64_t)uid);
			hmkpm_sb_putc(&sb, '\n');
			return 0;
		}

		hmkpm_sb_puts(&sb, "fsnotify: uid ");
		hmkpm_sb_put_u64(&sb, (uint64_t)uid);
		hmkpm_sb_puts(&sb, " not found\n");
		return rc;
	}

	if (hmkpm_streq(cmd, "clear")) {
		hmkpm_fsnotify_lock();
		hmkpm_fsnotify_clear_uids_locked();
		hmkpm_fsnotify_unlock();
		hmkpm_sb_puts(&sb, "fsnotify: allowlist cleared\n");
		return 0;
	}

	hmkpm_sb_puts(&sb, "fsnotify: unknown subcommand. Available: status | global | off | uids | add <uid> | del <uid> | clear\n");
	return -EINVAL;
}

void hmkpm_handle_fsnotify_ctl(hook_fargs3_t *args, void __user *user_ptr, uint64_t total_len)
{
	struct hmkpm_fsnotify_ctl req;
	long rc = 0;

	if (total_len < HMKPM_FSNOTIFY_CTL_SIZE) {
		rc = -EINVAL;
		goto out;
	}

	if (hmkpm_copy_from_user(&req, user_ptr, HMKPM_FSNOTIFY_CTL_SIZE) != 0) {
		rc = -EFAULT;
		goto out;
	}

	if (req.flags != 0) {
		rc = -EINVAL;
		goto out;
	}

	if (req.op != HMKPM_FSNOTIFY_OP_GET_STATUS && !READ_ONCE(fsnotify_available)) {
		rc = -EOPNOTSUPP;
		goto out;
	}

	hmkpm_fsnotify_lock();
	switch (req.op) {
	case HMKPM_FSNOTIFY_OP_GET_STATUS:
		rc = 0;
		break;
	case HMKPM_FSNOTIFY_OP_SET_MODE:
		rc = hmkpm_fsnotify_set_mode_locked(req.mode);
		break;
	case HMKPM_FSNOTIFY_OP_ADD_UID:
		rc = hmkpm_fsnotify_add_uid_locked(req.uid, NULL);
		break;
	case HMKPM_FSNOTIFY_OP_DEL_UID:
		rc = hmkpm_fsnotify_del_uid_locked(req.uid);
		break;
	case HMKPM_FSNOTIFY_OP_CLEAR_UIDS:
		hmkpm_fsnotify_clear_uids_locked();
		rc = 0;
		break;
	case HMKPM_FSNOTIFY_OP_SET_UIDS:
		rc = hmkpm_fsnotify_set_uids_locked(req.uids, req.uid_count);
		break;
	default:
		rc = -EINVAL;
		break;
	}

	if (rc == 0)
		hmkpm_fsnotify_snapshot_locked(&req);
	hmkpm_fsnotify_unlock();

	if (rc == 0) {
		if (hmkpm_copy_to_user(user_ptr, &req, HMKPM_FSNOTIFY_CTL_SIZE) != 0)
			rc = -EFAULT;
	}

out:
	args->ret = (uint64_t)rc;
}

void hmkpm_fsnotify_init(void)
{
	unsigned int i;

	hmkpm_atomic_store_release(&fsnotify_ctl_lock.count, 0);
	for (i = 0; i < HMKPM_IN_FLIGHT_SHARDS; i++)
		hmkpm_atomic_store_release(&fsnotify_in_flight[i].count, 0);
	for (i = 0; i < HMKPM_FSNOTIFY_MAX_UIDS; i++)
		WRITE_ONCE(fsnotify_caller_uids[i], HMKPM_FSNOTIFY_INVALID_UID);
	WRITE_ONCE(fsnotify_uid_count, 0);
	WRITE_ONCE(fsnotify_mode, HMKPM_FSNOTIFY_OFF);
	WRITE_ONCE(fsnotify_available, false);
	WRITE_ONCE(fsnotify_hooked, false);
	fsnotify_addr = 0;
	fsnotify_cred_off = -1;
	fsnotify_uid_off = -1;

	if (kver < VERSION(5, 10, 0))
		return;

	hmkpm_fsnotify_resolve_offsets();
	fsnotify_addr = hmkpm_lookup_symbol("fsnotify");
	if (!fsnotify_addr) {
		hmkpm_info("fsnotify_addr not found, skipping fsnotify filter\n");
		return;
	}

	/*
	 * Lazy attach-once: defer hook_wrap7() until the first transition to
	 * global or uids mode so off mode incurs zero VFS trampoline overhead.
	 */
	WRITE_ONCE(fsnotify_available, true);
	smp_wmb();
	hmkpm_info("fsnotify: ready (lazy attach, initial mode=off)\n");
}

void hmkpm_fsnotify_exit(void)
{
	hmkpm_fsnotify_lock();
	WRITE_ONCE(fsnotify_mode, HMKPM_FSNOTIFY_OFF);
	WRITE_ONCE(fsnotify_available, false);
	smp_wmb();
	if (READ_ONCE(fsnotify_hooked) && fsnotify_addr) {
		hook_unwrap((void *)fsnotify_addr, before_fsnotify, 0);
		WRITE_ONCE(fsnotify_hooked, false);
	}
	hmkpm_fsnotify_unlock();
}
