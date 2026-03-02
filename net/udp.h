/*
 * Mini-IKE-TB — UDP networking helpers
 */

#ifndef UDP_H
#define UDP_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>   /* ssize_t */

/*
 * Create a UDP socket bound to 0.0.0.0:port.
 * Returns the socket fd, or -1 on error.
 */
int udp_bind(uint16_t port);

/*
 * Create an unbound UDP socket (for client use).
 * Returns the socket fd, or -1 on error.
 */
int udp_socket(void);

/*
 * Send `len` bytes of `buf` to ip:port over `sockfd`.
 * Returns bytes sent, or -1.
 */
ssize_t udp_send(int sockfd,
                 const char *ip, uint16_t port,
                 const void *buf, size_t len);

/*
 * Receive up to `maxlen` bytes into `buf` from `sockfd`.
 * Optionally stores sender address in *sender_ip (dotted-quad, ≥ 16 bytes)
 * and *sender_port.  Pass NULL to ignore.
 * Returns bytes received, or -1.
 */
ssize_t udp_recv(int sockfd,
                 void *buf, size_t maxlen,
                 char *sender_ip, uint16_t *sender_port);

#endif /* UDP_H */
