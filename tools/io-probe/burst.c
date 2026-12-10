// Sends a pattern of UDP datagrams in one sendmmsg call, so they reach the
// receiver's NAPI poll together (Python's one-send-per-call pacing is too
// slow for veth GRO to merge anything). Used by probe.py for D3(d)(f).
//
// Usage: burst <dst-ip> <port> <src-port> <repeat> <len>:<type>[:<index>] ...
// Each pattern element is one datagram of <len> bytes whose first word is
// <type> (little-endian) and whose receiver index is <index>.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

int main(int argc, char** argv)
{
    if (argc < 6) {
        return 2;
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in src = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[3]))};
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[2]))};
    inet_pton(AF_INET, argv[1], &dst.sin_addr);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr*)&src, sizeof src) ||
        connect(s, (struct sockaddr*)&dst, sizeof dst)) {
        perror("bind/connect");
        return 1;
    }
    int repeat = atoi(argv[4]);
    int pat = argc - 5;
    int n = repeat * pat;
    struct mmsghdr* m = calloc(n, sizeof *m);
    struct iovec* iov = calloc(n, sizeof *iov);
    static unsigned char buf[1024][1500];
    for (int i = 0; i < n && i < 1024; ++i) {
        unsigned len = 0, type = 0, index = 0;
        sscanf(argv[5 + (i % pat)], "%u:%u:%u", &len, &type, &index);
        memset(buf[i], 0x33, sizeof buf[i]);
        memcpy(buf[i], &type, 4);
        memcpy(buf[i] + 4, &index, 4);
        iov[i].iov_base = buf[i];
        iov[i].iov_len = len;
        m[i].msg_hdr.msg_iov = &iov[i];
        m[i].msg_hdr.msg_iovlen = 1;
    }
    int sent = 0;
    while (sent < n) {
        int r = sendmmsg(s, m + sent, (unsigned)(n - sent), 0);
        if (r <= 0) {
            perror("sendmmsg");
            return 1;
        }
        sent += r;
    }
    printf("%d\n", sent);
    return 0;
}
