// Darwin routing sockets on rtnetlink; see route_socket.h.
//
// The message layouts are Darwin's <net/route.h> and <net/if.h> (version RTM_VERSION): a header, then the
// sockaddrs its rtm_addrs / ifam_addrs bits name, in bit order, each padded to 4 bytes. Translated:
// - RTM_NEWLINK / RTM_DELLINK: RTM_IFINFO with the interface's flags (no IFF_UP once it is gone);
// - RTM_NEWADDR / RTM_DELADDR: the same types, with RTA_NETMASK, RTA_IFA and (IPv4) RTA_BRD;
// - RTM_NEWROUTE / RTM_DELROUTE of the main table: RTM_ADD / RTM_DELETE with RTA_DST, RTA_GATEWAY and
//   RTA_NETMASK.
// Other netlink messages (and the rest of a datagram after the first translated message) are skipped: a
// routing socket reader re-reads the state it watches when told something changed.

#include <darling/emulation/xnu_syscall/bsd/helper/network/route_socket.h>

#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/ifreq.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>

extern void* memset(void* dest, int c, __SIZE_TYPE__ n);
extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ n);

#define LINUX_AF_NETLINK 16
#define LINUX_AF_INET6 10
#define LINUX_NETLINK_ROUTE 0
#define LINUX_SOCK_CLOEXEC 02000000
#define LINUX_MSG_DONTWAIT 0x40

#define LINUX_RTMGRP_LINK 0x1
#define LINUX_RTMGRP_IPV4_IFADDR 0x10
#define LINUX_RTMGRP_IPV4_ROUTE 0x40
#define LINUX_RTMGRP_IPV6_IFADDR 0x100
#define LINUX_RTMGRP_IPV6_ROUTE 0x400

#define LINUX_RTM_NEWLINK 16
#define LINUX_RTM_DELLINK 17
#define LINUX_RTM_NEWADDR 20
#define LINUX_RTM_DELADDR 21
#define LINUX_RTM_NEWROUTE 24
#define LINUX_RTM_DELROUTE 25
#define LINUX_NLMSG_ERROR 2
#define LINUX_NLMSG_DONE 3

#define LINUX_IFA_ADDRESS 1
#define LINUX_IFA_LOCAL 2
#define LINUX_IFA_BROADCAST 4
#define LINUX_RTA_DST 1
#define LINUX_RTA_OIF 4
#define LINUX_RTA_GATEWAY 5
#define LINUX_RTA_TABLE 15
#define LINUX_RT_TABLE_MAIN 254

struct linux_sockaddr_nl {
	uint16_t nl_family;
	uint16_t nl_pad;
	uint32_t nl_pid;
	uint32_t nl_groups;
};

struct linux_nlmsghdr {
	uint32_t nlmsg_len;
	uint16_t nlmsg_type;
	uint16_t nlmsg_flags;
	uint32_t nlmsg_seq;
	uint32_t nlmsg_pid;
};

struct linux_ifinfomsg {
	uint8_t ifi_family;
	uint8_t ifi_pad;
	uint16_t ifi_type;
	int32_t ifi_index;
	uint32_t ifi_flags;
	uint32_t ifi_change;
};

struct linux_ifaddrmsg {
	uint8_t ifa_family;
	uint8_t ifa_prefixlen;
	uint8_t ifa_flags;
	uint8_t ifa_scope;
	uint32_t ifa_index;
};

struct linux_rtmsg {
	uint8_t rtm_family;
	uint8_t rtm_dst_len;
	uint8_t rtm_src_len;
	uint8_t rtm_tos;
	uint8_t rtm_table;
	uint8_t rtm_protocol;
	uint8_t rtm_scope;
	uint8_t rtm_type;
	uint32_t rtm_flags;
};

struct linux_rtattr {
	uint16_t rta_len;
	uint16_t rta_type;
};

#define NL_ALIGN(len) (((len) + 3) & ~3u)

#pragma mark - Descriptors

#define ROUTE_MAX_FDS 65536
#define ROUTE_WORD_BITS (8 * sizeof(unsigned long))

int route_socket_fd_count;
static unsigned long route_bits[ROUTE_MAX_FDS / ROUTE_WORD_BITS];

#define WORD(fd) route_bits[(unsigned int)(fd) / ROUTE_WORD_BITS]
#define BIT(fd) (1UL << ((unsigned int)(fd) % ROUTE_WORD_BITS))

bool route_socket_is(int fd)
{
	if (fd < 0 || fd >= ROUTE_MAX_FDS || !__atomic_load_n(&route_socket_fd_count, __ATOMIC_RELAXED))
		return false;
	return (__atomic_load_n(&WORD(fd), __ATOMIC_RELAXED) & BIT(fd)) != 0;
}

static void mark(int fd, bool on)
{
	if (fd < 0 || fd >= ROUTE_MAX_FDS)
		return;
	unsigned long old = on ? __atomic_fetch_or(&WORD(fd), BIT(fd), __ATOMIC_RELAXED)
		: __atomic_fetch_and(&WORD(fd), ~BIT(fd), __ATOMIC_RELAXED);
	bool was = (old & BIT(fd)) != 0;
	if (on && !was)
		__atomic_fetch_add(&route_socket_fd_count, 1, __ATOMIC_RELAXED);
	else if (!on && was)
		__atomic_fetch_sub(&route_socket_fd_count, 1, __ATOMIC_RELAXED);
}

void route_socket_close(int fd)
{
	if (route_socket_is(fd))
		mark(fd, false);
}

void route_socket_dup(int oldfd, int newfd)
{
	if (oldfd == newfd)
		return;
	mark(newfd, route_socket_is(oldfd));
}

long route_socket_create(int type, int protocol)
{
	if (type != SOCK_RAW)
		return -EPROTONOSUPPORT;
	(void) protocol; // the address family whose changes are wanted; all are reported

	int fd;
#ifdef __NR_socketcall
	fd = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SOCKET, ((long[6]) { LINUX_AF_NETLINK, SOCK_RAW, LINUX_NETLINK_ROUTE }));
#else
	fd = LINUX_SYSCALL(__NR_socket, LINUX_AF_NETLINK, SOCK_RAW, LINUX_NETLINK_ROUTE);
#endif
	if (fd < 0)
		return errno_linux_to_bsd(fd);

	struct linux_sockaddr_nl address = {
		.nl_family = LINUX_AF_NETLINK,
		.nl_groups = LINUX_RTMGRP_LINK | LINUX_RTMGRP_IPV4_IFADDR | LINUX_RTMGRP_IPV6_IFADDR
			| LINUX_RTMGRP_IPV4_ROUTE | LINUX_RTMGRP_IPV6_ROUTE,
	};
	int status;
#ifdef __NR_socketcall
	status = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_BIND, ((long[6]) { fd, (long) &address, sizeof(address) }));
#else
	status = LINUX_SYSCALL(__NR_bind, fd, &address, sizeof(address));
#endif
	if (status < 0) {
		LINUX_SYSCALL1(__NR_close, fd);
		return errno_linux_to_bsd(status);
	}

	fd = nofile_limit_check_new(fd);
	if (fd >= 0) {
		if (fd >= ROUTE_MAX_FDS) {
			LINUX_SYSCALL1(__NR_close, fd);
			return -EMFILE;
		}
		mark(fd, true);
	}
	return fd;
}

bool route_socket_write(int fd, long* ret)
{
	if (!route_socket_is(fd))
		return false;
	*ret = -EOPNOTSUPP;
	return true;
}

#pragma mark - Messages

// Appends a Darwin sockaddr for a Linux address of family (AF_INET / LINUX_AF_INET6), padded to 4 bytes.
// Returns the bytes used, or 0 without room or for another family.
static size_t put_address(uint8_t* out, size_t room, int family, const void* address, size_t length)
{
	if (family == AF_INET && length >= 4) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		memcpy(&sin.sin_addr, address, 4);
		if (room < NL_ALIGN(sizeof(sin)))
			return 0;
		memcpy(out, &sin, sizeof(sin));
		return NL_ALIGN(sizeof(sin));
	}
	if (family == LINUX_AF_INET6 && length >= 16) {
		struct sockaddr_in6 sin6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_len = sizeof(sin6);
		sin6.sin6_family = AF_INET6;
		memcpy(&sin6.sin6_addr, address, 16);
		if (room < NL_ALIGN(sizeof(sin6)))
			return 0;
		memcpy(out, &sin6, sizeof(sin6));
		return NL_ALIGN(sizeof(sin6));
	}
	return 0;
}

// The netmask of a prefix length, as a Darwin sockaddr of the family.
static size_t put_netmask(uint8_t* out, size_t room, int family, unsigned prefix)
{
	uint8_t mask[16];
	memset(mask, 0, sizeof(mask));
	unsigned bytes = family == AF_INET ? 4 : 16;
	if (prefix > bytes * 8)
		prefix = bytes * 8;
	for (unsigned i = 0; i < prefix; i++)
		mask[i / 8] |= (uint8_t)(0x80 >> (i % 8));
	return put_address(out, room, family, mask, bytes);
}

// The attribute of a netlink message whose payload (after the fixed header of headerSize) is attributes.
static const struct linux_rtattr* find_attribute(const struct linux_nlmsghdr* nl, size_t headerSize, int type)
{
	size_t offset = NL_ALIGN(sizeof(*nl)) + NL_ALIGN(headerSize);
	while (offset + sizeof(struct linux_rtattr) <= nl->nlmsg_len) {
		const struct linux_rtattr* rta = (const void*)((const uint8_t*) nl + offset);
		if (rta->rta_len < sizeof(*rta) || offset + rta->rta_len > nl->nlmsg_len)
			break;
		if (rta->rta_type == type)
			return rta;
		offset += NL_ALIGN(rta->rta_len);
	}
	return NULL;
}

#define RTA_PAYLOAD_OF(rta) ((const void*)((const uint8_t*)(rta) + NL_ALIGN(sizeof(struct linux_rtattr))))
#define RTA_PAYLOAD_LENGTH(rta) ((size_t)(rta)->rta_len - NL_ALIGN(sizeof(struct linux_rtattr)))

// Translates one netlink message into a Darwin routing message in out (of size room). Returns its length,
// or 0 if the message has no Darwin counterpart.
static size_t translate(const struct linux_nlmsghdr* nl, uint8_t* out, size_t room)
{
	switch (nl->nlmsg_type) {
	case LINUX_RTM_NEWLINK:
	case LINUX_RTM_DELLINK: {
		if (nl->nlmsg_len < NL_ALIGN(sizeof(*nl)) + sizeof(struct linux_ifinfomsg) || room < sizeof(struct if_msghdr))
			return 0;
		const struct linux_ifinfomsg* ifi = (const void*)((const uint8_t*) nl + NL_ALIGN(sizeof(*nl)));
		struct if_msghdr* ifm = (void*) out;
		memset(ifm, 0, sizeof(*ifm));
		ifm->ifm_msglen = sizeof(*ifm);
		ifm->ifm_version = RTM_VERSION;
		ifm->ifm_type = RTM_IFINFO;
		ifm->ifm_index = (unsigned short) ifi->ifi_index;
		ifm->ifm_flags = (int) if_flags_linux_to_bsd((unsigned short) ifi->ifi_flags);
		if (nl->nlmsg_type == LINUX_RTM_DELLINK)
			ifm->ifm_flags &= ~(IFF_UP | IFF_RUNNING);
		return sizeof(*ifm);
	}
	case LINUX_RTM_NEWADDR:
	case LINUX_RTM_DELADDR: {
		if (nl->nlmsg_len < NL_ALIGN(sizeof(*nl)) + sizeof(struct linux_ifaddrmsg) || room < sizeof(struct ifa_msghdr))
			return 0;
		const struct linux_ifaddrmsg* ifa = (const void*)((const uint8_t*) nl + NL_ALIGN(sizeof(*nl)));
		if (ifa->ifa_family != AF_INET && ifa->ifa_family != LINUX_AF_INET6)
			return 0;
		const struct linux_rtattr* local = find_attribute(nl, sizeof(*ifa), LINUX_IFA_LOCAL);
		const struct linux_rtattr* address = find_attribute(nl, sizeof(*ifa), LINUX_IFA_ADDRESS);
		const struct linux_rtattr* own = local ? local : address;
		if (own == NULL)
			return 0;
		struct ifa_msghdr* ifam = (void*) out;
		memset(ifam, 0, sizeof(*ifam));
		size_t length = sizeof(*ifam);
		int family = ifa->ifa_family == AF_INET ? AF_INET : LINUX_AF_INET6;
		size_t used = put_netmask(out + length, room - length, family == AF_INET ? AF_INET : LINUX_AF_INET6, ifa->ifa_prefixlen);
		if (used) {
			ifam->ifam_addrs |= RTA_NETMASK;
			length += used;
		}
		used = put_address(out + length, room - length, family, RTA_PAYLOAD_OF(own), RTA_PAYLOAD_LENGTH(own));
		if (used) {
			ifam->ifam_addrs |= RTA_IFA;
			length += used;
		}
		const struct linux_rtattr* broadcast = family == AF_INET ? find_attribute(nl, sizeof(*ifa), LINUX_IFA_BROADCAST) : NULL;
		if (broadcast) {
			used = put_address(out + length, room - length, family, RTA_PAYLOAD_OF(broadcast), RTA_PAYLOAD_LENGTH(broadcast));
			if (used) {
				ifam->ifam_addrs |= RTA_BRD;
				length += used;
			}
		}
		ifam->ifam_msglen = (unsigned short) length;
		ifam->ifam_version = RTM_VERSION;
		ifam->ifam_type = nl->nlmsg_type == LINUX_RTM_NEWADDR ? RTM_NEWADDR : RTM_DELADDR;
		ifam->ifam_index = (unsigned short) ifa->ifa_index;
		return length;
	}
	case LINUX_RTM_NEWROUTE:
	case LINUX_RTM_DELROUTE: {
		if (nl->nlmsg_len < NL_ALIGN(sizeof(*nl)) + sizeof(struct linux_rtmsg) || room < sizeof(struct rt_msghdr))
			return 0;
		const struct linux_rtmsg* rt = (const void*)((const uint8_t*) nl + NL_ALIGN(sizeof(*nl)));
		if (rt->rtm_family != AF_INET && rt->rtm_family != LINUX_AF_INET6)
			return 0;
		const struct linux_rtattr* table = find_attribute(nl, sizeof(*rt), LINUX_RTA_TABLE);
		uint32_t tableID = table && RTA_PAYLOAD_LENGTH(table) >= 4 ? *(const uint32_t*) RTA_PAYLOAD_OF(table) : rt->rtm_table;
		if (tableID != LINUX_RT_TABLE_MAIN)
			return 0; // local, broadcast and policy tables have no counterpart in Darwin's routing table
		int family = rt->rtm_family;
		unsigned bytes = family == AF_INET ? 4 : 16;
		uint8_t zero[16];
		memset(zero, 0, sizeof(zero));
		const struct linux_rtattr* dst = find_attribute(nl, sizeof(*rt), LINUX_RTA_DST);
		const struct linux_rtattr* gateway = find_attribute(nl, sizeof(*rt), LINUX_RTA_GATEWAY);
		const struct linux_rtattr* oif = find_attribute(nl, sizeof(*rt), LINUX_RTA_OIF);

		struct rt_msghdr* rtm = (void*) out;
		memset(rtm, 0, sizeof(*rtm));
		size_t length = sizeof(*rtm);
		size_t used = put_address(out + length, room - length, family, dst ? RTA_PAYLOAD_OF(dst) : zero,
			dst ? RTA_PAYLOAD_LENGTH(dst) : bytes);
		if (used) {
			rtm->rtm_addrs |= RTA_DST;
			length += used;
		}
		if (gateway) {
			used = put_address(out + length, room - length, family, RTA_PAYLOAD_OF(gateway), RTA_PAYLOAD_LENGTH(gateway));
			if (used) {
				rtm->rtm_addrs |= RTA_GATEWAY;
				length += used;
			}
		}
		used = put_netmask(out + length, room - length, family, rt->rtm_dst_len);
		if (used) {
			rtm->rtm_addrs |= RTA_NETMASK;
			length += used;
		}
		rtm->rtm_msglen = (unsigned short) length;
		rtm->rtm_version = RTM_VERSION;
		rtm->rtm_type = nl->nlmsg_type == LINUX_RTM_NEWROUTE ? RTM_ADD : RTM_DELETE;
		rtm->rtm_index = oif && RTA_PAYLOAD_LENGTH(oif) >= 4 ? (unsigned short) *(const uint32_t*) RTA_PAYLOAD_OF(oif) : 0;
		rtm->rtm_flags = RTF_UP | (gateway ? RTF_GATEWAY : 0) | (rt->rtm_dst_len == bytes * 8 ? RTF_HOST : 0);
		return length;
	}
	default:
		return 0;
	}
}

bool route_socket_read(int fd, void* buf, unsigned long len, int flags, bool cancelable, long* ret)
{
	if (!route_socket_is(fd))
		return false;

	int linux_flags = (flags & MSG_DONTWAIT) ? LINUX_MSG_DONTWAIT : 0;
	uint8_t datagram[8192] __attribute__((aligned(8)));
	uint8_t message[1024] __attribute__((aligned(8)));
	for (;;) {
		long received;
#ifdef __NR_socketcall
		received = LINUX_SYSCALL_C(cancelable, __NR_socketcall, LINUX_SYS_RECVFROM,
			((long[6]) { fd, (long) datagram, sizeof(datagram), linux_flags, 0, 0 }));
#else
		received = LINUX_SYSCALL_C(cancelable, __NR_recvfrom, fd, datagram, sizeof(datagram), linux_flags, NULL, NULL);
#endif
		if (received < 0) {
			*ret = errno_linux_to_bsd(received);
			return true;
		}
		if (received == 0) {
			*ret = 0;
			return true;
		}
		size_t offset = 0;
		while (offset + sizeof(struct linux_nlmsghdr) <= (size_t) received) {
			const struct linux_nlmsghdr* nl = (const void*)(datagram + offset);
			if (nl->nlmsg_len < sizeof(*nl) || offset + nl->nlmsg_len > (size_t) received)
				break;
			size_t length = translate(nl, message, sizeof(message));
			if (length > 0) {
				size_t copied = length < len ? length : len;
				memcpy(buf, message, copied);
				*ret = (long) copied;
				return true;
			}
			offset += NL_ALIGN(nl->nlmsg_len);
		}
		// Nothing Darwin would have reported: wait for the next change (or report there is none yet).
	}
}
