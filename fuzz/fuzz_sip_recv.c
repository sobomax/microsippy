/*
 * libFuzzer harness for the usipy (microsippy) SIP receive path.
 *
 * One input is a stream of received UDP packets. It is cut into records
 * with the length-prefix framing of rtpproxy's fuzz helper rfz_get_chunk()
 * (scripts/fuzz/rfz_chunk.c), and each record holds one packet: the peer
 * address and port it came from, then the packet bytes. See fuzz/README.md
 * for the byte layout.
 *
 * For each input the harness creates one transaction manager (TM),
 * passes every record, in order and synchronously, to
 * usipy_sip_tm_handle_incoming() on that TM, then destroys the TM.
 * usipy_sip_tm_handle_incoming() is the first function the POSIX CLIs
 * (ua_cli, usipy_register_cli) call on a packet after recv(2); the CLIs
 * are not changed. The packet bytes are passed unchanged and are never
 * generated or interpreted by the harness.
 *
 * No packet is sent or received: there is no socket I/O and
 * usipy_sip_tm_run(), the only TM function that transmits, is never
 * called. usipy_sip_tm_ctor() takes its local address from an AF_INET or
 * AF_INET6 socket with getsockname(2) and does nothing else with it, so the
 * TM is given one AF_INET datagram socket, created once per process and
 * never bound, connected, read or written (local address 0.0.0.0:0).
 *
 * This file is compiled twice:
 *   - into usipy_fuzz_sip_recv, linked with the fuzzing engine (libFuzzer
 *     provides main(); OSS-Fuzz ships it as fuzz_sip_recv)
 *   - into usipy_fuzz_sip_recv_smoke, alongside fuzz_sip_recv_smoke.c,
 *     which feeds fixed local files only.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "fuzz_sip_recv.h"

void (*fuzz_sip_recv_observe)(const struct fuzz_sip_dispatch *);
struct fuzz_sip_recv_stats fuzz_sip_recv_last;

/*
 * Same framing as rfz_get_chunk(): the record length minus one is the sum
 * of the leading length bytes, where every 255 byte means "another length
 * byte follows". A record running past the end of the input is cut to
 * the bytes that remain.
 */
struct fuzz_sip_chunk
fuzz_sip_get_chunk(const uint8_t *data, size_t size)
{
    struct fuzz_sip_chunk chunk = {0};

    while (chunk.size < size) {
        size -= 1;
        chunk.size += data[0];
        data += 1;
        if (data[-1] != 255)
            break;
    }
    chunk.size += 1;
    if (chunk.size > size)
        chunk.size = size;
    chunk.data = data;
    chunk.rem_size = size - chunk.size;
    chunk.rem_data = data + chunk.size;
    return (chunk);
}

static int
fuzz_tm_sock(void)
{
    static int sock = -1;

    if (sock < 0) {
        sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock < 0) {
            perror("socket");
            abort();
        }
    }
    return (sock);
}

/* Decode a record body's source metadata; returns the header length or 0. */
static size_t
fuzz_decode_peer(const uint8_t *p, size_t len, struct usipy_sip_tm_addr *peer,
  char *host, size_t hostlen)
{
    const int v6 = (p[0] & FUZZ_SIP_REC_F_IPV6) != 0;
    const size_t alen = v6 ? 16 : 4;
    const size_t hlen = v6 ? FUZZ_SIP_REC_HDR_V6 : FUZZ_SIP_REC_HDR_V4;

    if (len < hlen)
        return (0);
    if (inet_ntop(v6 ? AF_INET6 : AF_INET, p + 1, host, hostlen) == NULL) {
        perror("inet_ntop");
        abort();
    }
    peer->af = v6 ? AF_INET6 : AF_INET;
    peer->port = (uint16_t)((p[1 + alen] << 8) | p[2 + alen]);
    peer->transport = USIPY_SIP_TM_TRANSPORT_UDP;
    peer->host = (struct usipy_str){.s.ro = host, .l = strlen(host)};
    return (hlen);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const struct usipy_sip_tm_timer_policy timers;
    static const struct usipy_sip_tm_addr local = {
        .af = AF_INET,
        .port = 0,
        .transport = USIPY_SIP_TM_TRANSPORT_UDP,
        .host = {.s.ro = "0.0.0.0", .l = 7},
    };
    static const char empty[1];
    const struct usipy_sip_tm_ctor_params tm_ctorp = {
        .sock = fuzz_tm_sock(),
        .transport = USIPY_SIP_TM_TRANSPORT_UDP,
        .max_transactions = 2,
    };
    struct fuzz_sip_chunk chunk = {.rem_size = size, .rem_data = data};
    struct usipy_sip_tm *tm;
    uint64_t now_ms = 1000;
    size_t index = 0;

    memset(&fuzz_sip_recv_last, '\0', sizeof(fuzz_sip_recv_last));
    if (size == 0)
        return (0);
    tm = usipy_sip_tm_ctor(&tm_ctorp);
    if (tm == NULL) {
        fprintf(stderr, "usipy_sip_tm_ctor failed\n");
        abort();
    }
    do {
        char host[INET6_ADDRSTRLEN];
        struct usipy_sip_tm_addr peer;
        struct usipy_sip_tm_handle_incoming_in hin;
        struct usipy_sip_tm_handle_incoming_out hout;
        size_t hlen, plen;
        char *pkt;

        chunk = fuzz_sip_get_chunk(chunk.rem_data, chunk.rem_size);
        if (chunk.size == 0)
            break;
        hlen = fuzz_decode_peer(chunk.data, chunk.size, &peer, host,
          sizeof(host));
        if (hlen == 0)
            break;
        plen = chunk.size - hlen;
        if (plen > FUZZ_SIP_MAX_PAYLOAD)
            break;
        /* Exact-size copy, so the sanitizer sees reads past the packet. */
        pkt = NULL;
        if (plen > 0) {
            pkt = malloc(plen);
            if (pkt == NULL)
                abort();
            memcpy(pkt, chunk.data + hlen, plen);
        }

        memset(&hin, '\0', sizeof(hin));
        hin.now_ms = now_ms++;
        hin.tm = tm;
        hin.timers = &timers;
        hin.peer = &peer;
        hin.local = &local;
        hin.buf = pkt != NULL ? pkt : empty;
        hin.len = plen;
        const int rval = usipy_sip_tm_handle_incoming(&hin, &hout);

        fuzz_sip_recv_last.ndispatched++;
        fuzz_sip_recv_last.consumed = size - chunk.rem_size;
        if (fuzz_sip_recv_observe != NULL) {
            const struct fuzz_sip_dispatch ev = {
                .index = index,
                .offset = (size_t)(chunk.data + hlen - data),
                .hin = &hin,
                .hout = &hout,
                .rval = rval,
            };

            fuzz_sip_recv_observe(&ev);
        }
        free(pkt);
        index++;
    } while (chunk.rem_size > 1);
    usipy_sip_tm_dtor(tm);
    return (0);
}
