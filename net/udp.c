/*
 * Mini-IKE-TB — UDP networking helpers
 *
 * Thin wrappers around POSIX socket calls for sending and receiving
 * datagrams on localhost.
 */

#include "udp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* ── udp_bind ───────────────────────────────────────────────────────── */

int udp_bind(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    return fd;
}

/* ── udp_socket ─────────────────────────────────────────────────────── */

int udp_socket(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        perror("socket");
    return fd;
}

/* ── udp_send ───────────────────────────────────────────────────────── */

ssize_t udp_send(int sockfd,
                 const char *ip, uint16_t port,
                 const void *buf, size_t len)
{
    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_port   = htons(port);

    if (inet_pton(AF_INET, ip, &dest.sin_addr) != 1) {
        fprintf(stderr, "[udp] invalid address: %s\n", ip);
        return -1;
    }

    ssize_t n = sendto(sockfd, buf, len, 0,
                       (struct sockaddr *)&dest, sizeof(dest));
    if (n < 0)
        perror("sendto");
    return n;
}

/* ── udp_recv ───────────────────────────────────────────────────────── */

ssize_t udp_recv(int sockfd,
                 void *buf, size_t maxlen,
                 char *sender_ip, uint16_t *sender_port)
{
    struct sockaddr_in src;
    socklen_t srclen = sizeof(src);

    ssize_t n = recvfrom(sockfd, buf, maxlen, 0,
                         (struct sockaddr *)&src, &srclen);
    if (n < 0) {
        perror("recvfrom");
        return -1;
    }

    if (sender_ip)
        inet_ntop(AF_INET, &src.sin_addr, sender_ip, 16);
    if (sender_port)
        *sender_port = ntohs(src.sin_port);

    return n;
}
