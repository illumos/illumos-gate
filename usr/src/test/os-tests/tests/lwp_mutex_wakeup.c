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
 * Regression test for illumos bug 18670.
 *
 * When a thread unlocks an LWP mutex whose waiters byte is set,
 * _lwp_mutex_unlock() releases the lock in userland and then calls the
 * lwp_mutex_wakeup() system call.  By then another thread may already have
 * acquired and released the mutex and reused its memory, in which case the
 * system call must not modify the mutex.
 *
 * This program tries to catch the system call modifying the mutex after its
 * memory has been reused.  In each round, a second thread locks the mutex,
 * sets its waiters byte (as a contending thread would) and unlocks it, which
 * enters lwp_mutex_wakeup().  Meanwhile the main thread takes the mutex as
 * soon as it is released, unlocks it and overwrites it, as a new owner of the
 * memory would.  Once the second thread's unlock has returned, the
 * overwritten bytes should be unchanged.
 *
 * To widen the window between the system call reading mutex_type and writing
 * it back, the process forks before each round, which makes both pages
 * copy-on-write, and the mutex straddles a page boundary, with mutex_type on
 * the first page and the lock word on the second.  Releasing the lock in
 * userland writes only the second page, so the first is still copy-on-write
 * when the kernel would store to mutex_type, and that store would have to
 * take a page fault.
 */

#include <sys/types.h>
#include <sys/fork.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <atomic.h>
#include <err.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <synch.h>
#include <unistd.h>

#define	LWPW_ROUNDS	500
#define	LWPW_FILL	0x55
#define	LWPW_EXIT_SKIP	4	/* reported as SKIP by the test runner */

/*
 * The waiters byte of an LWP mutex (mutex_waiters in <sys/synch32.h>, which
 * is not shipped).
 */
#if defined(__x86)
#define	LWPW_WAITERS(mp)	((mp)->lock.lock64.pad[6])
#elif defined(__sparc)
#define	LWPW_WAITERS(mp)	((mp)->lock.lock64.pad[7])
#else
#error "unhandled arch"
#endif

typedef enum {
	LWPW_IDLE,
	LWPW_GO,
	LWPW_LOCKED,
	LWPW_DONE
} lwpw_phase_t;

/* The type of libfakekernel's kmutex_t, where this bug was found. */
#define	LWPW_TYPE	(USYNC_THREAD | LOCK_ERRORCHECK)

static volatile uint_t lwpw_phase;
static lwp_mutex_t *volatile lwpw_mp;
static volatile int lwpw_err;

/*
 * The membar_producer() here pairs with the membar_consumer() after each wait
 * loop, so the thread that sees the new phase also sees the stores made
 * before the phase changed (lwpw_mp, lwpw_err).
 */
static void
lwpw_set_phase(lwpw_phase_t phase)
{
	membar_producer();
	lwpw_phase = phase;
}

static void
lwpw_wait_phase(lwpw_phase_t phase)
{
	while (lwpw_phase < phase)
		membar_consumer();
	membar_consumer();
}

static void *
lwpw_unlocker(void *arg __unused)
{
	for (;;) {
		lwp_mutex_t *mp;
		int ret;

		/*
		 * Not lwpw_wait_phase(LWPW_GO): until the main thread resets
		 * it to LWPW_IDLE, the phase is still LWPW_DONE from our last
		 * round, which is past LWPW_GO.
		 */
		while (lwpw_phase != LWPW_GO)
			membar_consumer();
		membar_consumer();
		if ((mp = lwpw_mp) == NULL)
			return (NULL);

		if ((ret = _lwp_mutex_lock(mp)) != 0)
			errc(EXIT_FAILURE, ret, "_lwp_mutex_lock");
		LWPW_WAITERS(mp) = 1;
		lwpw_set_phase(LWPW_LOCKED);
		lwpw_err = _lwp_mutex_unlock(mp);
		lwpw_set_phase(LWPW_DONE);
	}
}

int
main(void)
{
	long pgsz = sysconf(_SC_PAGESIZE);
	uint8_t *pages, *bytes;
	lwp_mutex_t *mp;
	pthread_t tid;
	uint_t nbad = 0;
	int ret;

	if (sysconf(_SC_NPROCESSORS_ONLN) < 2) {
		(void) printf("TEST SKIPPED: needs at least 2 CPUs\n");
		return (LWPW_EXIT_SKIP);
	}

	pages = mmap(NULL, 2 * pgsz, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (pages == MAP_FAILED)
		err(EXIT_FAILURE, "mmap");

	/* mutex_type is in the first page, the lock word in the second */
	mp = (lwp_mutex_t *)(pages + pgsz - 8);
	bytes = (uint8_t *)mp;

	if ((ret = pthread_create(&tid, NULL, lwpw_unlocker, NULL)) != 0)
		errc(EXIT_FAILURE, ret, "pthread_create");

	for (uint_t i = 0; i < LWPW_ROUNDS; i++) {
		pid_t pid;

		if ((ret = mutex_init(mp, LWPW_TYPE, NULL)) != 0)
			errc(EXIT_FAILURE, ret, "mutex_init");

		/* Make both pages copy-on-write. */
		if ((pid = forkx(FORK_NOSIGCHLD | FORK_WAITPID)) == -1)
			err(EXIT_FAILURE, "forkx");
		if (pid == 0)
			_exit(0);
		if (waitpid(pid, NULL, 0) != pid)
			err(EXIT_FAILURE, "waitpid");

		lwpw_mp = mp;
		lwpw_set_phase(LWPW_GO);
		lwpw_wait_phase(LWPW_LOCKED);

		while (_lwp_mutex_trylock(mp) != 0)
			;
		if ((ret = _lwp_mutex_unlock(mp)) != 0)
			errc(EXIT_FAILURE, ret, "_lwp_mutex_unlock");
		(void) memset(mp, LWPW_FILL, sizeof (*mp));

		lwpw_wait_phase(LWPW_DONE);
		lwpw_set_phase(LWPW_IDLE);

		if (lwpw_err != 0) {
			warnx("TEST FAILED: round %u: _lwp_mutex_unlock() "
			    "returned %d", i, lwpw_err);
			nbad++;
		}
		for (size_t off = 0; off < sizeof (*mp); off++) {
			if (bytes[off] != LWPW_FILL) {
				warnx("TEST FAILED: round %u: byte %zu of the "
				    "released mutex changed to 0x%02x", i, off,
				    bytes[off]);
				nbad++;
				break;
			}
		}
	}

	lwpw_mp = NULL;
	lwpw_set_phase(LWPW_GO);
	(void) pthread_join(tid, NULL);

	if (nbad != 0) {
		warnx("%u of %u rounds failed", nbad, LWPW_ROUNDS);
		return (EXIT_FAILURE);
	}
	(void) printf("TEST PASSED: %u rounds\n", LWPW_ROUNDS);
	return (EXIT_SUCCESS);
}
