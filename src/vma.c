// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2026 Yervant7
 *
 * HuntMemory-KPM (HMKPM) - Optional BTF-Gated VMA / Maple Tree Enumeration (Layer 2)
 */

#include <hmkpm_internal.h>

/* Standard Linux VM_* permission/sharing flags (invariant across 4.14 - 6.12) */
#define HMKPM_LINUX_VM_READ		0x00000001UL
#define HMKPM_LINUX_VM_WRITE		0x00000002UL
#define HMKPM_LINUX_VM_EXEC		0x00000004UL
#define HMKPM_LINUX_VM_SHARED		0x00000008UL

/* Standard BTF type kind constants */
#define HMKPM_BTF_KIND_PTR		2
#define HMKPM_BTF_KIND_STRUCT		4
#define HMKPM_BTF_KIND_UNION		5

#define HMKPM_VMA_PATH_BUF_SIZE		512
#define HMKPM_VMA_MAX_SCAN_PER_LOCK	8U

struct path;

_Static_assert(__builtin_offsetof(struct hmkpm_vma_hdr, next_va) ==
	       __builtin_offsetof(struct hmkpm_vma_hdr, entries_found) + sizeof(uint32_t),
	       "hmkpm_vma_hdr output fields must remain contiguous");
_Static_assert(__builtin_offsetof(struct hmkpm_vma_hdr, next_va) + sizeof(uint64_t) ==
	       sizeof(struct hmkpm_vma_hdr),
	       "hmkpm_vma_hdr output tail size mismatch");

/* Dynamically resolved kernel symbols (file-local to stay -fno-common clean) */
static struct vm_area_struct *(*kf_vma_find_vma)(struct mm_struct *mm, unsigned long addr) = NULL;
static char *(*kf_vma_d_path)(const struct path *path, char *buf, int buflen) = NULL;

/* BTF-resolved structure layout offsets */
struct hmkpm_vma_layout {
	bool available;
	bool has_anon_name;
	const char *backend;
	int vm_start_off;
	int vm_end_off;
	int vm_flags_off;
	int vm_pgoff_off;
	int vm_file_off;
	int file_f_path_off;
	int path_mnt_off;
	int path_dentry_off;
	int vma_anon_name_off;
	int anon_name_str_off;
	int mm_start_brk_off;
	int mm_brk_off;
	int mm_start_stack_off;
};

static struct hmkpm_vma_layout vma_layout;

typedef int (*hmkpm_btf_available_fn)(void);
typedef long (*hmkpm_btf_member_offset_fn)(const char *struct_name, const char *member);
typedef long (*hmkpm_btf_type_size_fn)(const char *name);
typedef int (*hmkpm_btf_find_type_fn)(const char *name);
typedef int (*hmkpm_btf_type_info_fn)(int type_id, const char **name_out, int *kind_out, long *size_out);
typedef int (*hmkpm_btf_member_fn)(int type_id, int idx, const char **name_out, int *type_id_out, long *bit_offset_out);
typedef int (*hmkpm_btf_skip_mod_fn)(int type_id);

static inline bool hmkpm_cstr_eq(const char *a, const char *b)
{
	if (!a || !b)
		return false;
	while (*a && *b) {
		if (*a != *b)
			return false;
		a++;
		b++;
	}
	return (*a == '\0' && *b == '\0');
}

static inline bool hmkpm_kptr_valid_aligned(uintptr_t addr)
{
	return addr != 0 &&
	       !is_bad_address((void *)addr) &&
	       (addr & 7UL) == 0 &&
	       addr < (uintptr_t)-4096UL;
}

static inline bool hmkpm_off_valid_u64(long off, long struct_sz)
{
	if (off < 0 || off >= 4096 || (off & 7) != 0)
		return false;
	if (struct_sz > 0 && off + 8 > struct_sz)
		return false;
	return true;
}

static int hmkpm_btf_skip_mods_all(hmkpm_btf_skip_mod_fn skip_fn, int tid)
{
	unsigned int step;

	for (step = 0; step < 8 && tid > 0; step++) {
		int next = skip_fn(tid);

		if (next <= 0 || next == tid)
			break;
		tid = next;
	}
	return tid;
}

static int hmkpm_btf_find_member_tid(hmkpm_btf_type_info_fn info_fn,
				     hmkpm_btf_member_fn member_fn,
				     hmkpm_btf_skip_mod_fn skip_fn,
				     int struct_tid, const char *target_member,
				     int depth)
{
	int kind = 0;
	int vlen;
	int i;

	if (struct_tid <= 0 || depth <= 0)
		return -1;

	vlen = info_fn(struct_tid, NULL, &kind, NULL);
	if (vlen <= 0 || (kind != HMKPM_BTF_KIND_STRUCT && kind != HMKPM_BTF_KIND_UNION))
		return -1;

	for (i = 0; i < vlen; i++) {
		const char *mname = NULL;
		int mtid = -1;

		if (member_fn(struct_tid, i, &mname, &mtid, NULL) != 0)
			continue;

		if (mname && mname[0] != '\0') {
			if (hmkpm_cstr_eq(mname, target_member))
				return mtid;
		} else {
			int sub_tid = hmkpm_btf_skip_mods_all(skip_fn, mtid);
			int found = hmkpm_btf_find_member_tid(info_fn, member_fn, skip_fn,
							      sub_tid, target_member, depth - 1);
			if (found > 0)
				return found;
		}
	}

	return -1;
}

/*
 * Confirm via BTF type-graph inspection that vm_area_struct.anon_name is a
 * pointer to struct anon_vma_name (and not a raw const char * from older
 * out-of-tree Android kernels).
 */
static bool hmkpm_btf_verify_anon_name_type(void)
{
	hmkpm_btf_find_type_fn find_type =
		(hmkpm_btf_find_type_fn)symbol_lookup_name("kp_btf_find_type");
	hmkpm_btf_type_info_fn type_info =
		(hmkpm_btf_type_info_fn)symbol_lookup_name("kp_btf_type_info");
	hmkpm_btf_member_fn member_fn =
		(hmkpm_btf_member_fn)symbol_lookup_name("kp_btf_member");
	hmkpm_btf_skip_mod_fn skip_mod =
		(hmkpm_btf_skip_mod_fn)symbol_lookup_name("kp_btf_skip_mod");
	int vma_tid;
	int anon_tid;
	int mtid;
	int kind = 0;
	long pointee_raw = 0;
	int pointee_tid;
	const char *pname = NULL;
	int pkind = 0;

	if (!find_type || !type_info || !member_fn || !skip_mod)
		return false;

	vma_tid = find_type("vm_area_struct");
	anon_tid = find_type("anon_vma_name");
	if (vma_tid <= 0 || anon_tid <= 0)
		return false;

	mtid = hmkpm_btf_find_member_tid(type_info, member_fn, skip_mod,
					 vma_tid, "anon_name", 4);
	if (mtid <= 0)
		return false;

	mtid = hmkpm_btf_skip_mods_all(skip_mod, mtid);
	if (type_info(mtid, NULL, &kind, &pointee_raw) < 0 || kind != HMKPM_BTF_KIND_PTR)
		return false;

	if (pointee_raw <= 0)
		return false;

	pointee_tid = hmkpm_btf_skip_mods_all(skip_mod, (int)pointee_raw);
	if (type_info(pointee_tid, &pname, &pkind, NULL) < 0)
		return false;

	if (pkind != HMKPM_BTF_KIND_STRUCT)
		return false;

	return (pointee_tid == anon_tid) || hmkpm_cstr_eq(pname, "anon_vma_name");
}

static int hmkpm_resolve_mm_field(int16_t kp_off, hmkpm_btf_member_offset_fn btf_off,
				  long mm_sz, const char *member)
{
	if (kp_off >= 0 && (kp_off & 7) == 0 && (mm_sz <= 0 || (long)kp_off + 8 <= mm_sz))
		return (int)kp_off;

	if (btf_off) {
		long off = btf_off("mm_struct", member);

		if (hmkpm_off_valid_u64(off, mm_sz))
			return (int)off;
	}

	return -1;
}

void hmkpm_vma_init(void)
{
	hmkpm_btf_available_fn btf_avail;
	hmkpm_btf_member_offset_fn btf_off;
	hmkpm_btf_type_size_fn btf_size;
	long vma_sz = -1;
	long file_sz = -1;
	long path_sz = -1;
	long mm_sz = -1;
	long vm_start;
	long vm_end;
	long vm_flags;
	long vm_pgoff;
	long vm_file;
	long file_f_path;
	long path_mnt;
	long path_dentry;
	long anon_name_off;
	long anon_str_off;

	hmkpm_memzero(&vma_layout, sizeof(vma_layout));
	vma_layout.backend = "off";
	vma_layout.vm_start_off = -1;
	vma_layout.vm_end_off = -1;
	vma_layout.vm_flags_off = -1;
	vma_layout.vm_pgoff_off = -1;
	vma_layout.vm_file_off = -1;
	vma_layout.file_f_path_off = -1;
	vma_layout.path_mnt_off = -1;
	vma_layout.path_dentry_off = -1;
	vma_layout.vma_anon_name_off = -1;
	vma_layout.anon_name_str_off = -1;
	vma_layout.mm_start_brk_off = -1;
	vma_layout.mm_brk_off = -1;
	vma_layout.mm_start_stack_off = -1;
	kf_vma_find_vma = NULL;
	kf_vma_d_path = NULL;

	if (hmkpm_is_lockless()) {
		hmkpm_info("vma: disabled in lockless mode\n");
		return;
	}

	btf_avail = (hmkpm_btf_available_fn)symbol_lookup_name("kp_btf_available");
	btf_off = (hmkpm_btf_member_offset_fn)symbol_lookup_name("kp_btf_member_offset");
	btf_size = (hmkpm_btf_type_size_fn)symbol_lookup_name("kp_btf_type_size");

	if (!btf_avail || !btf_off || !btf_avail()) {
		hmkpm_info("vma: KernelPatch BTF unavailable, Layer 2 disabled\n");
		return;
	}

	if (btf_size) {
		vma_sz = btf_size("vm_area_struct");
		file_sz = btf_size("file");
		path_sz = btf_size("path");
		mm_sz = btf_size("mm_struct");
	}

	vm_start = btf_off("vm_area_struct", "vm_start");
	vm_end = btf_off("vm_area_struct", "vm_end");
	vm_flags = btf_off("vm_area_struct", "vm_flags");
	vm_pgoff = btf_off("vm_area_struct", "vm_pgoff");
	vm_file = btf_off("vm_area_struct", "vm_file");
	file_f_path = btf_off("file", "f_path");
	path_mnt = btf_off("path", "mnt");
	path_dentry = btf_off("path", "dentry");

	if (!hmkpm_off_valid_u64(vm_start, vma_sz) ||
	    !hmkpm_off_valid_u64(vm_end, vma_sz) ||
	    !hmkpm_off_valid_u64(vm_flags, vma_sz) ||
	    !hmkpm_off_valid_u64(vm_pgoff, vma_sz) ||
	    !hmkpm_off_valid_u64(vm_file, vma_sz)) {
		hmkpm_warn("vma: invalid BTF vm_area_struct offsets (start=%ld end=%ld flags=%ld pgoff=%ld file=%ld)\n",
			   vm_start, vm_end, vm_flags, vm_pgoff, vm_file);
		return;
	}

	if (vm_start == vm_end || vm_start == vm_flags || vm_start == vm_pgoff || vm_start == vm_file ||
	    vm_end == vm_flags || vm_end == vm_pgoff || vm_end == vm_file ||
	    vm_flags == vm_pgoff || vm_flags == vm_file || vm_pgoff == vm_file) {
		hmkpm_warn("vma: colliding BTF vm_area_struct offsets\n");
		return;
	}

	if (file_f_path < 0 || file_f_path >= 4096 || (file_f_path & 7) != 0 ||
	    path_mnt < 0 || path_mnt >= 64 || (path_mnt & 7) != 0 ||
	    path_dentry < 0 || path_dentry >= 64 || (path_dentry & 7) != 0 ||
	    path_mnt == path_dentry) {
		hmkpm_warn("vma: invalid BTF file/path offsets (f_path=%ld mnt=%ld dentry=%ld)\n",
			   file_f_path, path_mnt, path_dentry);
		return;
	}

	if (file_sz > 0 && path_sz > 0 && file_f_path + path_sz > file_sz) {
		hmkpm_warn("vma: BTF file.f_path (%ld + %ld) exceeds file size (%ld)\n",
			   file_f_path, path_sz, file_sz);
		return;
	}

	kf_vma_find_vma = (typeof(kf_vma_find_vma))hmkpm_lookup_symbol("find_vma");
	kf_vma_d_path = (typeof(kf_vma_d_path))hmkpm_lookup_symbol("d_path");
	if (!kf_vma_find_vma || !kf_vma_d_path) {
		hmkpm_warn("vma: required symbols unavailable (find_vma=%d d_path=%d)\n",
			   kf_vma_find_vma != NULL, kf_vma_d_path != NULL);
		kf_vma_find_vma = NULL;
		kf_vma_d_path = NULL;
		return;
	}

	vma_layout.vm_start_off = (int)vm_start;
	vma_layout.vm_end_off = (int)vm_end;
	vma_layout.vm_flags_off = (int)vm_flags;
	vma_layout.vm_pgoff_off = (int)vm_pgoff;
	vma_layout.vm_file_off = (int)vm_file;
	vma_layout.file_f_path_off = (int)file_f_path;
	vma_layout.path_mnt_off = (int)path_mnt;
	vma_layout.path_dentry_off = (int)path_dentry;

	anon_name_off = btf_off("vm_area_struct", "anon_name");
	anon_str_off = btf_off("anon_vma_name", "name");
	if (hmkpm_off_valid_u64(anon_name_off, vma_sz) &&
	    anon_str_off >= 0 && anon_str_off < 128 &&
	    hmkpm_btf_verify_anon_name_type()) {
		vma_layout.vma_anon_name_off = (int)anon_name_off;
		vma_layout.anon_name_str_off = (int)anon_str_off;
		vma_layout.has_anon_name = true;
	}

	vma_layout.mm_start_brk_off =
		hmkpm_resolve_mm_field(mm_struct_offset.start_brk_offset, btf_off, mm_sz, "start_brk");
	vma_layout.mm_brk_off =
		hmkpm_resolve_mm_field(mm_struct_offset.brk_offset, btf_off, mm_sz, "brk");
	vma_layout.mm_start_stack_off =
		hmkpm_resolve_mm_field(mm_struct_offset.start_stack_offset, btf_off, mm_sz, "start_stack");

	if (btf_off("mm_struct", "mm_mt") >= 0)
		vma_layout.backend = "maple_tree";
	else if (btf_off("mm_struct", "mmap") >= 0)
		vma_layout.backend = "rbtree";
	else
		vma_layout.backend = "generic";

	vma_layout.available = true;
	hmkpm_info("vma: initialized backend=%s anon_name=%d (start=%d end=%d flags=%d pgoff=%d file=%d f_path=%d)\n",
		   vma_layout.backend, vma_layout.has_anon_name ? 1 : 0,
		   vma_layout.vm_start_off, vma_layout.vm_end_off,
		   vma_layout.vm_flags_off, vma_layout.vm_pgoff_off,
		   vma_layout.vm_file_off, vma_layout.file_f_path_off);
}

bool hmkpm_vma_is_available(void)
{
	return vma_layout.available && !hmkpm_is_lockless();
}

const char *hmkpm_vma_backend_name(void)
{
	if (!hmkpm_vma_is_available())
		return "off";
	return vma_layout.backend;
}

static inline uint16_t hmkpm_vma_set_cstr(char *dst, size_t cap, const char *src, bool *truncated)
{
	size_t i = 0;

	if (truncated)
		*truncated = false;
	if (!dst || cap == 0)
		return 0;

	if (!src) {
		dst[0] = '\0';
		return 0;
	}

	while (src[i] != '\0' && i + 1 < cap) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';

	if (src[i] != '\0' && truncated)
		*truncated = true;

	return (uint16_t)i;
}

/*
 * Kept noinline so path_buf[512] remains isolated in its own stack frame and
 * never stacks with hmkpm_handle_enum_vmas()'s entry chunk array.
 * Must be called while mmap_read_lock(mm) is held.
 */
static __attribute__((noinline)) void hmkpm_vma_resolve_name(const struct vm_area_struct *vma,
					    uint64_t vm_start, uint64_t vm_end,
					    uintptr_t vm_file,
					    uint64_t mm_start_brk, uint64_t mm_brk,
					    uint64_t mm_start_stack,
					    struct hmkpm_vma_entry *entry)
{
	char path_buf[HMKPM_VMA_PATH_BUF_SIZE];
	bool truncated = false;

	entry->name[0] = '\0';
	entry->name_len = 0;

	if (vm_file != 0) {
		uintptr_t f_path_addr;
		uintptr_t mnt_ptr = 0;
		uintptr_t dentry_ptr = 0;
		char *p;

		entry->flags |= HMKPM_VMA_FLAG_FILE_BACKED;

		if (!hmkpm_kptr_valid_aligned(vm_file))
			return;

		f_path_addr = vm_file + (uintptr_t)vma_layout.file_f_path_off;
		if (hmkpm_copy_from_kernel_nofault(&mnt_ptr,
						   (const void *)(f_path_addr + (uintptr_t)vma_layout.path_mnt_off),
						   sizeof(mnt_ptr)) != 0 ||
		    hmkpm_copy_from_kernel_nofault(&dentry_ptr,
						   (const void *)(f_path_addr + (uintptr_t)vma_layout.path_dentry_off),
						   sizeof(dentry_ptr)) != 0)
			return;

		if (!hmkpm_kptr_valid_aligned(mnt_ptr) || !hmkpm_kptr_valid_aligned(dentry_ptr))
			return;

		p = kf_vma_d_path((const struct path *)f_path_addr, path_buf, (int)sizeof(path_buf));
		if (IS_ERR_OR_NULL(p)) {
			if (IS_ERR(p) && PTR_ERR(p) == -ENAMETOOLONG)
				entry->flags |= HMKPM_VMA_FLAG_NAME_TRUNCATED;
			return;
		}

		if (p < path_buf || p >= path_buf + sizeof(path_buf))
			return;

		path_buf[sizeof(path_buf) - 1] = '\0';
		entry->name_len = hmkpm_vma_set_cstr(entry->name, sizeof(entry->name), p, &truncated);
		if (truncated)
			entry->flags |= HMKPM_VMA_FLAG_NAME_TRUNCATED;
		return;
	}

	if (mm_start_brk != 0 && mm_brk > mm_start_brk &&
	    vm_start <= mm_brk && vm_end >= mm_start_brk) {
		entry->flags |= HMKPM_VMA_FLAG_SPECIAL;
		entry->name_len = hmkpm_vma_set_cstr(entry->name, sizeof(entry->name), "[heap]", NULL);
		return;
	}

	if (mm_start_stack != 0 && vm_start <= mm_start_stack && vm_end >= mm_start_stack) {
		entry->flags |= HMKPM_VMA_FLAG_SPECIAL;
		entry->name_len = hmkpm_vma_set_cstr(entry->name, sizeof(entry->name), "[stack]", NULL);
		return;
	}

	if (vma_layout.has_anon_name) {
		uintptr_t anon_ptr = 0;
		uintptr_t str_va;
		size_t max_raw;
		size_t page_left;
		size_t first_len;
		size_t copied_len = 0;
		size_t raw_len = 0;
		size_t pos = 0;
		const char *prefix = "[anon:";
		size_t i;

		if (hmkpm_copy_from_kernel_nofault(&anon_ptr,
						   (const void *)((uintptr_t)vma +
								  (uintptr_t)vma_layout.vma_anon_name_off),
						   sizeof(anon_ptr)) != 0 ||
		    !hmkpm_kptr_valid_aligned(anon_ptr))
			return;

		/* Read raw NUL-terminated name in at most two page-bounded nofault chunks */
		max_raw = HMKPM_VMA_NAME_MAX - 8U; /* room for "[anon:" + "]" + '\0' */
		if (max_raw > sizeof(path_buf) - 1U)
			max_raw = sizeof(path_buf) - 1U;

		str_va = anon_ptr + (uintptr_t)vma_layout.anon_name_str_off;
		page_left = (size_t)(pgt_page_size - (str_va & (pgt_page_size - 1)));
		first_len = min(max_raw, page_left);

		if (hmkpm_copy_from_kernel_nofault(path_buf, (const void *)str_va, first_len) != 0)
			return;

		copied_len = first_len;
		while (raw_len < copied_len && path_buf[raw_len] != '\0')
			raw_len++;

		if (raw_len == copied_len && first_len < max_raw) {
			size_t second_len = max_raw - first_len;

			if (hmkpm_copy_from_kernel_nofault(path_buf + first_len,
							   (const void *)(str_va + first_len),
							   second_len) == 0) {
				copied_len += second_len;
				while (raw_len < copied_len && path_buf[raw_len] != '\0')
					raw_len++;
			}
		}

		if (raw_len == 0)
			return;

		for (i = 0; prefix[i] != '\0' && pos + 1 < sizeof(entry->name); i++)
			entry->name[pos++] = prefix[i];
		for (i = 0; i < raw_len && pos + 2 < sizeof(entry->name); i++)
			entry->name[pos++] = path_buf[i];
		entry->name[pos++] = ']';
		entry->name[pos] = '\0';
		entry->name_len = (uint16_t)pos;
		entry->flags |= HMKPM_VMA_FLAG_ANON_NAMED;
		if (raw_len == max_raw)
			entry->flags |= HMKPM_VMA_FLAG_NAME_TRUNCATED;
	}
}

static inline uint32_t hmkpm_vma_linux_flags_to_uapi(uint64_t vm_flags)
{
	uint32_t out = 0;

	if (vm_flags & HMKPM_LINUX_VM_READ)
		out |= HMKPM_VMA_FLAG_READ;
	if (vm_flags & HMKPM_LINUX_VM_WRITE)
		out |= HMKPM_VMA_FLAG_WRITE;
	if (vm_flags & HMKPM_LINUX_VM_EXEC)
		out |= HMKPM_VMA_FLAG_EXEC;
	if (vm_flags & HMKPM_LINUX_VM_SHARED)
		out |= HMKPM_VMA_FLAG_SHARED;
	return out;
}

static inline bool hmkpm_vma_filter_match(uint32_t req_flags, uint32_t vma_flags, bool has_file)
{
	if ((req_flags & HMKPM_ENUM_VMA_FLAG_WRITABLE_ONLY) &&
	    !(vma_flags & HMKPM_VMA_FLAG_WRITE))
		return false;
	if ((req_flags & HMKPM_ENUM_VMA_FLAG_EXEC_ONLY) &&
	    !(vma_flags & HMKPM_VMA_FLAG_EXEC))
		return false;
	if ((req_flags & HMKPM_ENUM_VMA_FLAG_FILE_ONLY) && !has_file)
		return false;
	if ((req_flags & HMKPM_ENUM_VMA_FLAG_ANON_ONLY) && has_file)
		return false;
	return true;
}

static __attribute__((noinline)) int hmkpm_vma_flush_chunk(void __user *user_ptr, uint32_t written,
					  const struct hmkpm_vma_entry *chunk, uint32_t count)
{
	void __user *dst;
	uint64_t bytes;

	if (count == 0)
		return 0;

	dst = (void __user *)((uint8_t __user *)user_ptr + HMKPM_VMA_HDR_SIZE +
			      (uint64_t)written * HMKPM_VMA_ENTRY_SIZE);
	bytes = (uint64_t)count * HMKPM_VMA_ENTRY_SIZE;

	if (hmkpm_copy_to_user(dst, chunk, bytes) != 0)
		return -EFAULT;

	return 0;
}

static int hmkpm_vma_write_hdr_out(void __user *user_ptr, uint32_t entries_found, uint64_t next_va)
{
	struct {
		uint32_t entries_found;
		uint64_t next_va;
	} __attribute__((packed)) out_tail;
	void __user *dst = (void __user *)((uint8_t __user *)user_ptr +
					   __builtin_offsetof(struct hmkpm_vma_hdr, entries_found));

	out_tail.entries_found = entries_found;
	out_tail.next_va = next_va;

	if (hmkpm_copy_to_user(dst, &out_tail, sizeof(out_tail)) != 0)
		return -EFAULT;

	return 0;
}

void hmkpm_handle_enum_vmas(hook_fargs3_t *args, void __user *user_ptr, uint64_t total_len)
{
	struct hmkpm_vma_hdr hdr;
	struct hmkpm_vma_entry chunk[HMKPM_VMA_CHUNK_ENTRIES];
	uint64_t entries_bytes;
	uint64_t va_space_end;
	uint64_t start_va;
	uint64_t end_va;
	uint64_t va;
	uint64_t mm_start_brk = 0;
	uint64_t mm_brk = 0;
	uint64_t mm_start_stack = 0;
	uint32_t written = 0;
	uint32_t chunk_count = 0;
	bool done = false;
	int rc = 0;
	struct task_struct *task = NULL;
	struct mm_struct *mm = NULL;

	if (!hmkpm_vma_is_available()) {
		rc = -EOPNOTSUPP;
		goto out;
	}

	if (total_len < HMKPM_VMA_HDR_SIZE) {
		rc = -EINVAL;
		goto out;
	}

	if (hmkpm_copy_from_user(&hdr, user_ptr, HMKPM_VMA_HDR_SIZE) != 0) {
		rc = -EFAULT;
		goto out;
	}

	if (hdr.pid <= 0) {
		rc = -EINVAL;
		goto out;
	}

	if (hdr.flags & ~HMKPM_ENUM_VMA_FLAGS_MASK) {
		rc = -EINVAL;
		goto out;
	}

	if ((hdr.flags & (HMKPM_ENUM_VMA_FLAG_FILE_ONLY | HMKPM_ENUM_VMA_FLAG_ANON_ONLY)) ==
	    (HMKPM_ENUM_VMA_FLAG_FILE_ONLY | HMKPM_ENUM_VMA_FLAG_ANON_ONLY)) {
		rc = -EINVAL;
		goto out;
	}

	if (hdr.max_entries > HMKPM_MAX_ENUM_VMAS) {
		rc = -E2BIG;
		goto out;
	}

	entries_bytes = (uint64_t)hdr.max_entries * HMKPM_VMA_ENTRY_SIZE;
	if (entries_bytes > U64_MAX - HMKPM_VMA_HDR_SIZE) {
		rc = -E2BIG;
		goto out;
	}

	if (total_len < HMKPM_VMA_HDR_SIZE + entries_bytes) {
		rc = -EINVAL;
		goto out;
	}

	va_space_end = 1ULL << pgt_va_bits;
	start_va = pgt_untag_user_va(hdr.start_va);
	end_va = (hdr.end_va == 0) ? va_space_end : pgt_untag_user_va(hdr.end_va);
	if (end_va > va_space_end)
		end_va = va_space_end;

	if (start_va >= end_va) {
		rc = hmkpm_vma_write_hdr_out(user_ptr, 0, 0);
		goto out;
	}

	if (hdr.max_entries == 0) {
		rc = -EINVAL;
		goto out;
	}

	/* Obtain mm_struct for target PID */
	kfunc(__rcu_read_lock)();
	task = kfunc(find_task_by_vpid)((pid_t)hdr.pid);
	if (!task) {
		kfunc(__rcu_read_unlock)();
		rc = -ESRCH;
		goto out;
	}
	mm = kfunc(get_task_mm)(task);
	kfunc(__rcu_read_unlock)();

	if (!mm) {
		rc = -ESRCH;
		goto out;
	}

	if (vma_layout.mm_start_brk_off >= 0)
		(void)hmkpm_copy_from_kernel_nofault(&mm_start_brk,
						     (const void *)((uintptr_t)mm +
								    (uintptr_t)vma_layout.mm_start_brk_off),
						     sizeof(mm_start_brk));
	if (vma_layout.mm_brk_off >= 0)
		(void)hmkpm_copy_from_kernel_nofault(&mm_brk,
						     (const void *)((uintptr_t)mm +
								    (uintptr_t)vma_layout.mm_brk_off),
						     sizeof(mm_brk));
	if (vma_layout.mm_start_stack_off >= 0)
		(void)hmkpm_copy_from_kernel_nofault(&mm_start_stack,
						     (const void *)((uintptr_t)mm +
								    (uintptr_t)vma_layout.mm_start_stack_off),
						     sizeof(mm_start_stack));

	va = start_va;

	while (va < end_va && (written + chunk_count) < hdr.max_entries && !done) {
		unsigned int scanned = 0;

		hmkpm_mmap_read_lock(mm);

		while (va < end_va &&
		       written + chunk_count < hdr.max_entries &&
		       chunk_count < HMKPM_VMA_CHUNK_ENTRIES &&
		       scanned < HMKPM_VMA_MAX_SCAN_PER_LOCK) {
			struct vm_area_struct *vma = kf_vma_find_vma(mm, (unsigned long)va);
			uint64_t vm_start = 0;
			uint64_t vm_end = 0;
			uint64_t vm_flags_raw = 0;
			uint64_t vm_pgoff = 0;
			uintptr_t vm_file = 0;
			uint32_t uapi_flags;

			scanned++;

			if (!vma || !hmkpm_kptr_valid_aligned((uintptr_t)vma)) {
				done = true;
				break;
			}

			if (hmkpm_copy_from_kernel_nofault(&vm_start,
							   (const void *)((uintptr_t)vma +
									  (uintptr_t)vma_layout.vm_start_off),
							   sizeof(vm_start)) != 0 ||
			    hmkpm_copy_from_kernel_nofault(&vm_end,
							   (const void *)((uintptr_t)vma +
									  (uintptr_t)vma_layout.vm_end_off),
							   sizeof(vm_end)) != 0 ||
			    hmkpm_copy_from_kernel_nofault(&vm_flags_raw,
							   (const void *)((uintptr_t)vma +
									  (uintptr_t)vma_layout.vm_flags_off),
							   sizeof(vm_flags_raw)) != 0 ||
			    hmkpm_copy_from_kernel_nofault(&vm_pgoff,
							   (const void *)((uintptr_t)vma +
									  (uintptr_t)vma_layout.vm_pgoff_off),
							   sizeof(vm_pgoff)) != 0 ||
			    hmkpm_copy_from_kernel_nofault(&vm_file,
							   (const void *)((uintptr_t)vma +
									  (uintptr_t)vma_layout.vm_file_off),
							   sizeof(vm_file)) != 0) {
				done = true;
				break;
			}

			if (vm_start >= vm_end || vm_end <= va) {
				done = true;
				break;
			}

			if (vm_start >= end_va) {
				done = true;
				break;
			}

			va = vm_end;

			uapi_flags = hmkpm_vma_linux_flags_to_uapi(vm_flags_raw);
			if (!hmkpm_vma_filter_match(hdr.flags, uapi_flags, vm_file != 0))
				continue;

			{
				struct hmkpm_vma_entry *dst = &chunk[chunk_count++];

				hmkpm_memzero(dst, sizeof(*dst));
				dst->start_va = vm_start;
				dst->end_va = vm_end;
				dst->file_offset = (vm_file != 0) ? (vm_pgoff << pgt_page_shift) : 0ULL;
				dst->flags = uapi_flags;
				hmkpm_vma_resolve_name(vma, vm_start, vm_end, vm_file,
						       mm_start_brk, mm_brk, mm_start_stack, dst);
			}

			/* Release mmap_read_lock after at most one d_path() traversal */
			if (vm_file != 0)
				break;
		}

		hmkpm_mmap_read_unlock(mm);

		if (chunk_count >= HMKPM_VMA_CHUNK_ENTRIES ||
		    (chunk_count > 0 && (done || va >= end_va ||
					 written + chunk_count >= hdr.max_entries))) {
			rc = hmkpm_vma_flush_chunk(user_ptr, written, chunk, chunk_count);
			if (rc != 0)
				goto out_mm;
			written += chunk_count;
			chunk_count = 0;
		}

		if (!done && va < end_va && (written + chunk_count) < hdr.max_entries)
			hmkpm_cond_resched();
	}

	if (chunk_count > 0) {
		rc = hmkpm_vma_flush_chunk(user_ptr, written, chunk, chunk_count);
		if (rc != 0)
			goto out_mm;
		written += chunk_count;
	}

	{
		uint64_t out_next_va = (!done && va < end_va) ? va : 0ULL;

		rc = hmkpm_vma_write_hdr_out(user_ptr, written, out_next_va);
	}

out_mm:
	if (mm) {
		kfunc(mmput)(mm);
		mm = NULL;
	}

out:
	args->ret = (uint64_t)(long)rc;
}
