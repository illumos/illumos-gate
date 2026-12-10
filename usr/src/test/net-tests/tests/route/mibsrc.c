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
 * Look up a route in the IP routing MIB and through a routing socket, and
 * check that both report the expected RTF_SETSRC source address.
 *
 *	mibsrc <destination>/<prefixlen> <source address>|none
 *
 * With "none", the route is expected not to have RTF_SETSRC set and to
 * report no source address.
 */

#include <err.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stropts.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <inet/mib2.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stream.h>
#include <sys/tihdr.h>
#include <sys/types.h>

typedef union addr {
	struct in_addr	a_v4;
	struct in6_addr	a_v6;
} addr_t;

typedef struct rtspec {
	sa_family_t	r_af;
	addr_t		r_dst;
	int		r_plen;
} rtspec_t;

static const addr_t addr_none;
static uint_t failures;

static void
fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vwarnx(fmt, ap);
	va_end(ap);
	failures++;
}

static const char *
addr_str(sa_family_t af, const addr_t *addr, char *buf, size_t len)
{
	if (inet_ntop(af, addr, buf, len) == NULL)
		err(EXIT_FAILURE, "inet_ntop");
	return (buf);
}

static void
plen_to_mask(const rtspec_t *rt, addr_t *mask)
{
	uint8_t *p = (uint8_t *)mask;
	int plen = rt->r_plen;

	*mask = addr_none;
	for (; plen >= 8; plen -= 8)
		*p++ = 0xff;
	if (plen > 0)
		*p = 0xff << (8 - plen);
}

/*
 * Find the route in the MIB, returning its flags and source address.
 */
static bool
mib_lookup(const rtspec_t *rt, int *flagsp, addr_t *srcp)
{
	uintptr_t buf[512 / sizeof (uintptr_t)];
	struct T_optmgmt_req *tor = (struct T_optmgmt_req *)buf;
	struct T_optmgmt_ack *toa = (struct T_optmgmt_ack *)buf;
	struct opthdr *hdr = (struct opthdr *)&tor[1];
	struct strbuf ctl, data;
	bool found = false;
	addr_t mask;
	int fd;

	plen_to_mask(rt, &mask);

	if ((fd = open("/dev/arp", O_RDWR)) == -1)
		err(EXIT_FAILURE, "open /dev/arp");
	if (ioctl(fd, I_PUSH, "tcp") == -1 || ioctl(fd, I_PUSH, "udp") == -1 ||
	    ioctl(fd, I_PUSH, "icmp") == -1) {
		err(EXIT_FAILURE, "I_PUSH");
	}

	tor->PRIM_type = T_SVR4_OPTMGMT_REQ;
	tor->OPT_offset = sizeof (*tor);
	tor->OPT_length = sizeof (*hdr);
	tor->MGMT_flags = T_CURRENT;
	hdr->level = MIB2_IP;
	hdr->name = 0;
	hdr->len = 1;

	ctl.buf = (char *)buf;
	ctl.len = tor->OPT_offset + tor->OPT_length;
	if (putmsg(fd, &ctl, NULL, 0) == -1)
		err(EXIT_FAILURE, "putmsg");

	hdr = (struct opthdr *)&toa[1];
	ctl.maxlen = sizeof (buf);
	for (;;) {
		int flags = 0, ret;

		if ((ret = getmsg(fd, &ctl, NULL, &flags)) == -1)
			err(EXIT_FAILURE, "getmsg control");
		if ((size_t)ctl.len < sizeof (*toa) + sizeof (*hdr) ||
		    toa->PRIM_type != T_OPTMGMT_ACK ||
		    toa->MGMT_flags != T_SUCCESS) {
			errx(EXIT_FAILURE, "unexpected reply to MIB request");
		}
		if (ret == 0 && hdr->len == 0)
			break;
		if (ret != MOREDATA)
			errx(EXIT_FAILURE, "MIB reply has no data");

		if ((data.buf = malloc(hdr->len)) == NULL)
			err(EXIT_FAILURE, "malloc");
		data.maxlen = hdr->len;
		data.len = 0;
		flags = 0;
		if (getmsg(fd, NULL, &data, &flags) != 0)
			err(EXIT_FAILURE, "getmsg data");

		if (rt->r_af == AF_INET && hdr->level == MIB2_IP &&
		    hdr->name == MIB2_IP_ROUTE) {
			const mib2_ipRouteEntry_t *re = (void *)data.buf;
			size_t n = data.len / sizeof (*re);

			for (size_t i = 0; i < n && !found; i++, re++) {
				if (re->ipRouteDest != rt->r_dst.a_v4.s_addr ||
				    re->ipRouteMask != mask.a_v4.s_addr) {
					continue;
				}
				*flagsp = re->ipRouteInfo.re_flags;
				*srcp = addr_none;
				srcp->a_v4.s_addr = re->ipRouteInfo.re_src_addr;
				found = true;
			}
		} else if (rt->r_af == AF_INET6 && hdr->level == MIB2_IP6 &&
		    hdr->name == MIB2_IP6_ROUTE) {
			const mib2_ipv6RouteEntry_t *re = (void *)data.buf;
			size_t n = data.len / sizeof (*re);

			for (size_t i = 0; i < n && !found; i++, re++) {
				if (!IN6_ARE_ADDR_EQUAL(&re->ipv6RouteDest,
				    &rt->r_dst.a_v6) ||
				    re->ipv6RoutePfxLength != rt->r_plen) {
					continue;
				}
				*flagsp = re->ipv6RouteInfo.re_flags;
				srcp->a_v6 = re->ipv6RouteInfo.re_src_addr;
				found = true;
			}
		}
		free(data.buf);
	}

	(void) close(fd);
	return (found);
}

static size_t
sockaddr_size(const struct sockaddr *sa)
{
	switch (sa->sa_family) {
	case AF_INET:
		return (sizeof (struct sockaddr_in));
	case AF_INET6:
		return (sizeof (struct sockaddr_in6));
	case AF_LINK:
		return (sizeof (struct sockaddr_dl));
	default:
		errx(EXIT_FAILURE,
		    "unexpected address family %d in RTM_GET reply",
		    sa->sa_family);
	}
}

static size_t
sockaddr_fill(sa_family_t af, const addr_t *addr, void *buf)
{
	if (af == AF_INET) {
		struct sockaddr_in *sin = buf;

		sin->sin_family = AF_INET;
		sin->sin_addr = addr->a_v4;
		return (sizeof (*sin));
	} else {
		struct sockaddr_in6 *sin6 = buf;

		sin6->sin6_family = AF_INET6;
		sin6->sin6_addr = addr->a_v6;
		return (sizeof (*sin6));
	}
}

/*
 * Ask the routing socket for the route, returning its flags and RTA_SRC.
 * The source address is left unspecified if the reply does not carry one.
 */
static void
rtm_lookup(const rtspec_t *rt, int *flagsp, addr_t *srcp)
{
	union {
		struct rt_msghdr hdr;
		char buf[1024];
	} m = { 0 };
	const pid_t pid = getpid();
	const int seq = 1;
	const char *cp, *end;
	addr_t mask;
	ssize_t n;
	int fd;

	plen_to_mask(rt, &mask);

	if ((fd = socket(PF_ROUTE, SOCK_RAW, rt->r_af)) == -1)
		err(EXIT_FAILURE, "socket(PF_ROUTE)");

	m.hdr.rtm_version = RTM_VERSION;
	m.hdr.rtm_type = RTM_GET;
	m.hdr.rtm_addrs = RTA_DST | RTA_NETMASK;
	m.hdr.rtm_seq = seq;
	m.hdr.rtm_msglen = sizeof (m.hdr);
	m.hdr.rtm_msglen += sockaddr_fill(rt->r_af, &rt->r_dst,
	    m.buf + m.hdr.rtm_msglen);
	m.hdr.rtm_msglen += sockaddr_fill(rt->r_af, &mask,
	    m.buf + m.hdr.rtm_msglen);

	if (write(fd, &m, m.hdr.rtm_msglen) == -1)
		err(EXIT_FAILURE, "RTM_GET write");

	/* The socket also receives messages that are not our reply. */
	do {
		if ((n = read(fd, &m, sizeof (m))) == -1)
			err(EXIT_FAILURE, "RTM_GET read");
	} while (m.hdr.rtm_type != RTM_GET || m.hdr.rtm_pid != pid ||
	    m.hdr.rtm_seq != seq);
	(void) close(fd);

	if (m.hdr.rtm_errno != 0)
		errc(EXIT_FAILURE, m.hdr.rtm_errno, "RTM_GET");

	*flagsp = m.hdr.rtm_flags;
	*srcp = addr_none;

	cp = m.buf + sizeof (m.hdr);
	end = m.buf + n;
	for (int bit = 1; bit <= RTA_SRC && cp < end; bit <<= 1) {
		const struct sockaddr *sa = (const struct sockaddr *)cp;

		if ((m.hdr.rtm_addrs & bit) == 0)
			continue;
		if (bit == RTA_SRC) {
			if (sa->sa_family != rt->r_af) {
				errx(EXIT_FAILURE,
				    "RTA_SRC has address family %d",
				    sa->sa_family);
			}
			if (rt->r_af == AF_INET) {
				srcp->a_v4 = ((const struct sockaddr_in *)
				    sa)->sin_addr;
			} else {
				srcp->a_v6 = ((const struct sockaddr_in6 *)
				    sa)->sin6_addr;
			}
		}
		cp += sockaddr_size(sa);
	}
}

static void
check(const rtspec_t *rt, const char *what, int flags, const addr_t *src,
    const addr_t *exp)
{
	const bool expset = (memcmp(exp, &addr_none, sizeof (*exp)) != 0);
	char sbuf[INET6_ADDRSTRLEN], ebuf[INET6_ADDRSTRLEN];

	if (((flags & RTF_SETSRC) != 0) != expset) {
		fail("%s: RTF_SETSRC is %s, flags 0x%x", what,
		    expset ? "not set" : "set", flags);
	}
	if (memcmp(src, exp, sizeof (*src)) != 0) {
		fail("%s: source address is %s, expected %s", what,
		    addr_str(rt->r_af, src, sbuf, sizeof (sbuf)),
		    addr_str(rt->r_af, exp, ebuf, sizeof (ebuf)));
	}
}

int
main(int argc, char **argv)
{
	rtspec_t rt = { 0 };
	addr_t exp = addr_none, src;
	const char *errstr;
	char *slash;
	int flags;

	if (argc != 3 || (slash = strchr(argv[1], '/')) == NULL) {
		errx(EXIT_FAILURE,
		    "Usage: <destination>/<prefixlen> <source address>|none");
	}

	*slash = '\0';
	if (inet_pton(AF_INET, argv[1], &rt.r_dst) == 1)
		rt.r_af = AF_INET;
	else if (inet_pton(AF_INET6, argv[1], &rt.r_dst) == 1)
		rt.r_af = AF_INET6;
	else
		errx(EXIT_FAILURE, "invalid destination '%s'", argv[1]);

	rt.r_plen = strtonum(slash + 1, 0, (rt.r_af == AF_INET) ? 32 : 128,
	    &errstr);
	if (errstr != NULL) {
		errx(EXIT_FAILURE, "prefix length '%s' is %s", slash + 1,
		    errstr);
	}

	if (strcmp(argv[2], "none") != 0 &&
	    inet_pton(rt.r_af, argv[2], &exp) != 1) {
		errx(EXIT_FAILURE, "invalid source address '%s'", argv[2]);
	}

	if (mib_lookup(&rt, &flags, &src))
		check(&rt, "MIB", flags, &src, &exp);
	else
		fail("route not found in the MIB");

	rtm_lookup(&rt, &flags, &src);
	check(&rt, "RTM_GET", flags, &src, &exp);

	return ((failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE);
}
