/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Oxide Computer Company
 */

/*
 * Usage: mmap_read_sync [-s] <file>
 *
 * Open <file> read-only (with O_SYNC if -s is given), map its first page
 * shared and read-only, read it, then msync(MS_SYNC) the mapping.  This
 * works on a read-only file system, such as a snapshot.
 */

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

int
main(int argc, char **argv)
{
	int flags = O_RDONLY;
	size_t len = getpagesize();
	volatile char *map;
	int c, fd;

	while ((c = getopt(argc, argv, "s")) != -1) {
		if (c != 's')
			goto usage;
		flags |= O_SYNC;
	}
	if (optind != argc - 1)
		goto usage;

	if ((fd = open(argv[optind], flags)) == -1) {
		perror("open");
		return (1);
	}
	map = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		perror("mmap");
		return (1);
	}
	(void) map[0];
	if (msync((char *)map, len, MS_SYNC) != 0) {
		perror("msync");
		return (1);
	}
	return (0);

usage:
	(void) fprintf(stderr, "usage: %s [-s] <file>\n", argv[0]);
	return (2);
}
