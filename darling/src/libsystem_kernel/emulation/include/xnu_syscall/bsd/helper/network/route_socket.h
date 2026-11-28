#ifndef DARLING_EMULATION_ROUTE_SOCKET_H
#define DARLING_EMULATION_ROUTE_SOCKET_H

#include <stdbool.h>

// Darwin's routing sockets, socket(PF_ROUTE, SOCK_RAW, family): a stream of messages about interfaces,
// addresses and routes as they change (RTM_IFINFO, RTM_NEWADDR/RTM_DELADDR, RTM_ADD/RTM_DELETE). Linux tells
// the same through rtnetlink, so the descriptor is a NETLINK_ROUTE socket subscribed to those groups: it is
// readable exactly when Darwin's would be (select, poll and kqueue work unchanged), and a read turns the next
// netlink notification into the Darwin message. Requests written to the socket (RTM_GET and the like) are not
// carried out: writes fail with EOPNOTSUPP. Microsoft Teams' call engine opens one to watch the network and
// treated its failure as having no network.

// The number of routing sockets open in the process; the read and write paths check it first.
extern int route_socket_fd_count;

// socket(PF_ROUTE, type, protocol): the descriptor, or a negative Darwin errno.
long route_socket_create(int type, int protocol);

// If fd is a routing socket: reads one message into buf (truncated to len), sets *ret to its length or a
// negative Darwin errno and returns true. Otherwise returns false. flags are Darwin MSG_* flags (MSG_PEEK
// is not supported, MSG_DONTWAIT is).
bool route_socket_read(int fd, void* buf, unsigned long len, int flags, bool cancelable, long* ret);

// If fd is a routing socket: refuses the write (*ret = -EOPNOTSUPP) and returns true.
bool route_socket_write(int fd, long* ret);

// Descriptor bookkeeping, as for the other emulated descriptors: close (before the descriptor is closed),
// dup/dup2/F_DUPFD (after newfd was made), and a new descriptor that may reuse a number.
void route_socket_close(int fd);
void route_socket_dup(int oldfd, int newfd);
bool route_socket_is(int fd);

#endif
