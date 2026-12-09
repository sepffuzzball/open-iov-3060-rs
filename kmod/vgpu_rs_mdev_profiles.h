/* SPDX-License-Identifier: MIT */
/*
 * vgpu_rs_mdev_profiles.h - Pure parser for the vgpu_rs `profiles` module
 * parameter.
 *
 * This header deliberately depends on nothing but the C language so it can be
 * compiled both inside the kernel module (via mdev_vfio.c) and as a standalone
 * gcc unit test in the scratchpad.  It contains no kernel types, no kernel
 * headers, and no global state: it only writes to the caller-provided output
 * array.
 *
 * Grammar: a comma-separated list of one to VGPU_MDEV_MAX_TYPES slice sizes,
 * each written as a decimal integer followed by a `g` (GiB) or `m` (MiB)
 * unit suffix, e.g. `7g,3g,2g,1g` or `7168m,2048m`.
 *
 * Validation performed here (all violations return -EINVAL):
 *   - 1..VGPU_MDEV_MAX_TYPES entries (0 entries only for a blank string,
 *     which the caller interprets as "use the built-in set");
 *   - each size >= VGPU_MDEV_MIN_SLICE_BYTES (1 GiB);
 *   - each size is a multiple of VGPU_MDEV_SLICE_ALIGN_BYTES (2 MiB);
 *   - no duplicate sizes;
 *   - no overflow while accumulating the decimal value or scaling to bytes.
 *
 * The "size must not exceed the usable heap" check needs runtime data
 * (d->usable_size), so it is applied by the caller after a successful parse.
 */
#ifndef VGPU_RS_MDEV_PROFILES_H
#define VGPU_RS_MDEV_PROFILES_H

#define VGPU_MDEV_MAX_TYPES         8u
#define VGPU_MDEV_MIN_SLICE_BYTES   (1024u * 1024u * 1024u) /* 1 GiB */
#define VGPU_MDEV_SLICE_ALIGN_BYTES (2u * 1024u * 1024u)    /* 2 MiB */

#ifndef EINVAL
#define EINVAL 22
#endif

/*
 * Parse a `profiles` string into per-slice byte sizes.
 *
 * @s          NUL-terminated comma-separated list, may be NULL.
 * @out_sizes  Array with room for at least VGPU_MDEV_MAX_TYPES entries;
 *             on success it receives the byte size of each slice in order.
 * @count_out  On success receives the number of entries written.
 *
 * Returns 0 on success.  The special case of a blank string (empty or only
 * whitespace) returns 0 with *count_out == 0.  Any violation returns -EINVAL.
 */
static inline int vgpu_rs_mdev_parse_profiles(const char *s,
					      unsigned long long *out_sizes,
					      unsigned int *count_out)
{
	unsigned int count = 0;
	const char *p;

	if (!s)
		return -EINVAL;

	/* A blank string (empty or only whitespace) selects the built-in set,
	 * reported as a zero-entry count for the caller to interpret. */
	p = s;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p == '\0') {
		*count_out = 0;
		return 0;
	}
	s = p;

	while (*s) {
		unsigned long long val = 0;
		unsigned long long unit;
		unsigned long long bytes;
		unsigned int digits = 0;
		unsigned int i;

		p = s;
		/* Skip leading spaces around the token. */
		while (*p == ' ' || *p == '\t')
			p++;
		/* End of string reached (e.g. a trailing comma followed by
		 * spaces) -> stop, not an error. */
		if (*p == '\0')
			break;

		/* Accumulate the decimal value with overflow detection. */
		while (*p >= '0' && *p <= '9') {
			unsigned long long d = (unsigned long long)(*p - '0');
			if (val > ((~0ULL) - d) / 10ULL)
				return -EINVAL; /* numeric overflow */
			val = val * 10ULL + d;
			digits++;
			p++;
		}

		if (digits == 0)
			return -EINVAL; /* empty or malformed token */

		/* Unit suffix: `g` = GiB, `m` = MiB (case-insensitive). */
		if (*p == 'g' || *p == 'G')
			unit = 1024ULL * 1024ULL * 1024ULL;
		else if (*p == 'm' || *p == 'M')
			unit = 1024ULL * 1024ULL;
		else
			return -EINVAL;
		p++;

		/* Skip trailing spaces before the separator. */
		while (*p == ' ' || *p == '\t')
			p++;

		if (*p == '\0')
			; /* end of string, handled below */
		else if (*p == ',')
			; /* separator consumed after the check */
		else
			return -EINVAL; /* trailing garbage after the unit */

		if (val > (~0ULL) / unit)
			return -EINVAL; /* overflow scaling to bytes */
		bytes = val * unit;

		if (bytes < VGPU_MDEV_MIN_SLICE_BYTES)
			return -EINVAL; /* must be >= 1 GiB */

		if ((bytes % VGPU_MDEV_SLICE_ALIGN_BYTES) != 0ULL)
			return -EINVAL; /* must be 2 MiB aligned */

		if (count >= VGPU_MDEV_MAX_TYPES)
			return -EINVAL; /* too many entries */

		/* No duplicate sizes. */
		for (i = 0; i < count; i++) {
			if (out_sizes[i] == bytes)
				return -EINVAL;
		}

		out_sizes[count++] = bytes;

		if (*p == '\0')
			break;
		s = p + 1; /* skip the comma */
	}

	*count_out = count;
	return 0;
}

#endif /* VGPU_RS_MDEV_PROFILES_H */
