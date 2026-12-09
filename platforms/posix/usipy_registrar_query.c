/*
 * usipy_registrar_query: the separate query of an ESP32 registrar.
 *
 * It is independent of the guest and of the registrar service's own
 * accounting: it speaks raw SIP over its own socket, sends a query
 * REGISTER (no Contact, a fresh Call-ID, RFC 3261 10.3) for an address
 * of record, and checks the 200's headers, as structured fields:
 *
 *   - it is a 200 of its own Call-ID, CSeq 1 REGISTER;
 *   - its Contact header carries the expected stored Contact URI,
 *     byte for byte (the <...> form stripped);
 *   - the expires granted it (the Contact's expires parameter, else the
 *     Expires header) is positive, and not above the caller's requested
 *     maximum, when one is given.
 *
 * usage: usipy_registrar_query ip port aor-user expected-contact [max-expires]
 */
#include <poll.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/*
 * The value of a named header, as its line in the response: the first
 * line starting with name + ":" (case-insensitively), its value from
 * after the colon, surrounding blanks trimmed. -1 for absent, 0 for a
 * bad (too long or empty) value.
 */
static int
hdr_value(const char *buf, size_t len, const char *name, char *out,
  size_t outlen)
{
    size_t nl = strlen(name);
    size_t i = 0;
    size_t v;
    size_t l;

    while (i + 1 < len) {
        size_t eol = i;

        while (eol < len && buf[eol] != '\r' && buf[eol] != '\n') {
            eol++;
        }
        if (eol - i > nl + 1 && strncasecmp(buf + i, name, nl) == 0 &&
          buf[i + nl] == ':') {
            v = i + nl + 1;
            while (v < eol && (buf[v] == ' ' || buf[v] == '\t')) {
                v++;
            }
            while (eol > v && (buf[eol - 1] == ' ' || buf[eol - 1] == '\t')) {
                eol--;
            }
            l = eol - v;
            if (l == 0 || l >= outlen) {
                return (0);
            }
            memcpy(out, buf + v, l);
            out[l] = '\0';
            return (1);
        }
        i = eol + 1;
        if (i == len) {
            break;
        }
    }
    return (-1);
}

/*
 * The expected stored Contact, from the response's Contact header: the
 * URI, the <...> form stripped, byte for byte. 1 for a match, 0 for a
 * different Contact, -1 for a missing or non-URI one.
 */
static int
contact_uri(const char *buf, size_t len, const char *expected, char *out,
  size_t outlen)
{
    char val[512];
    const char *lb;
    const char *rb;

    if (hdr_value(buf, len, "Contact", val, sizeof(val)) != 1) {
        return (-1);
    }
    lb = strrchr(val, '<');
    rb = strrchr(val, '>');
    if (lb != NULL && rb != NULL && rb > lb) {
        /* the URI form: between the last < and > */
        size_t ulen = (size_t)(rb - lb - 1);

        if (ulen >= outlen) {
            return (-1);
        }
        memcpy(out, lb + 1, ulen);
        out[ulen] = '\0';
    } else {
        if (strlen(val) >= outlen) {
            return (-1);
        }
        strcpy(out, val);
    }
    if (strncmp(out, "sip:", 4) != 0) {
        return (-1);
    }
    if (strcmp(out, expected) != 0) {
        return (0);
    }
    return (1);
}

int
main(int argc, char **argv)
{
    struct sockaddr_in dest;
    struct sockaddr_in src;
    char rxbuf[4096];
    char raw[1024];
    char branch[48];
    char call_id[64];
    char from_tag[32];
    char hdr[256];
    char contact[256];
    char expires_hdr[32];
    const char *expires_src;
    int max_expires = -1;
    int sock;
    ssize_t nread;
    int blen;
    int poll_r;
    long expires;
    uint32_t seed;

    if (argc != 5 && argc != 6) {
        fprintf(stderr,
          "usage: %s ip port aor-user expected-contact [max-expires]\n",
          argv[0]);
        return (1);
    }
    if (argc == 6) {
        max_expires = (int)atoi(argv[5]);
        if (max_expires <= 0) {
            fprintf(stderr, "bad max-expires %s\n", argv[5]);
            return (1);
        }
    }
    seed = (uint32_t)time(NULL) ^ (uint32_t) getpid();
    snprintf(branch, sizeof(branch), "z9hG4bK-q-%x", seed);
    snprintf(call_id, sizeof(call_id), "esp32-query-%x@queryer", seed);
    snprintf(from_tag, sizeof(from_tag), "q-%x", seed);

    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_port = htons((uint16_t)atoi(argv[2]));
    if (inet_pton(AF_INET, argv[1], &dest.sin_addr) != 1) {
        fprintf(stderr, "bad ip %s\n", argv[1]);
        return (1);
    }
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return (1);
    }
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(sock, (const struct sockaddr *)&src, sizeof(src)) != 0) {
        perror("bind");
        return (1);
    }
    /* The Via carries the socket's real source port: the registrar's TM
     * rejects a sent-by port outside [1, 65535], so a literal :0 would be
     * a BADMSG. */
    {
        socklen_t slen = sizeof(src);

        if (getsockname(sock, (struct sockaddr *)&src, &slen) != 0) {
            perror("getsockname");
            return (1);
        }
        blen = snprintf(raw, sizeof(raw),
          "REGISTER sip:registrar@%s SIP/2.0\r\n"
          "Via: SIP/2.0/UDP 127.0.0.1:%u;branch=%s\r\n"
          "Max-Forwards: 70\r\n"
          "From: <sip:queryer@127.0.0.1>;tag=%s\r\n"
          "To: <sip:%s@%s>\r\n"
          "Call-ID: %s\r\n"
          "CSeq: 1 REGISTER\r\n"
          "Content-Length: 0\r\n"
          "\r\n",
          argv[1], (unsigned int)ntohs(src.sin_port), branch, from_tag,
          argv[3], argv[1], call_id);
    }
    if (blen < 0 || (size_t)blen >= sizeof(raw)) {
        fprintf(stderr, "raw too big\n");
        return (1);
    }
    if (sendto(sock, raw, (size_t)blen, 0, (const struct sockaddr *)&dest,
      sizeof(dest)) != blen) {
        perror("sendto");
        return (1);
    }
    for (int tries = 0; tries < 50; tries++) {
        struct pollfd pfd = { .fd = sock, .events = POLLIN };

        poll_r = poll(&pfd, 1, 100);
        if (poll_r <= 0) {
            continue;
        }
        nread = recvfrom(sock, rxbuf, sizeof(rxbuf) - 1, 0, NULL, NULL);
        if (nread <= 0) {
            continue;
        }
        rxbuf[nread] = '\0';
        printf("query: 200 response:\n%s\n", rxbuf);
        fflush(stdout);
        if (strncmp(rxbuf, "SIP/2.0 200 ", 12) != 0) {
            printf("query: FAIL: response is not a 200\n");
            return (1);
        }
        /* Its own: the response's Call-ID and CSeq are the query's */
        if (hdr_value(rxbuf, (size_t)nread, "Call-ID", hdr, sizeof(hdr)) != 1 ||
          strcmp(hdr, call_id) != 0) {
            printf("query: FAIL: the 200 is not the query's (Call-ID %s)\n",
              hdr);
            return (1);
        }
        if (hdr_value(rxbuf, (size_t)nread, "CSeq", hdr, sizeof(hdr)) != 1 ||
          strcmp(hdr, "1 REGISTER") != 0) {
            printf("query: FAIL: the 200 is not the query's (CSeq %s)\n",
              hdr);
            return (1);
        }
        /* The stored Contact, byte for byte, from the Contact header */
        switch (contact_uri(rxbuf, (size_t)nread, argv[4], contact,
          sizeof(contact))) {
        case 1:
            break;
        case 0:
            printf("query: FAIL: the stored Contact %s is not the expected "
              "%s\n", contact, argv[4]);
            return (1);
        default:
            printf("query: FAIL: the 200 has no %s Contact\n", argv[4]);
            return (1);
        }
        /* The granted expires: the Contact's expires parameter, else the
         * Expires header; positive, and within the requested maximum */
        {
            char cval[512];
            const char *ep;

            expires = -1;
            expires_src = "the Expires header";
            if (hdr_value(rxbuf, (size_t)nread, "Expires", expires_hdr,
              sizeof(expires_hdr)) == 1) {
                expires = (long)atol(expires_hdr);
            }
            if (expires < 0 && hdr_value(rxbuf, (size_t)nread, "Contact",
              cval, sizeof(cval)) == 1 &&
              (ep = strstr(cval, ";expires=")) != NULL) {
                expires = (long)atol(ep + 9);
                expires_src = "the Contact's expires parameter";
            }
            if (expires < 1) {
                printf("query: FAIL: the 200 grants no positive expires\n");
                return (1);
            }
            if (max_expires != -1 && expires > max_expires) {
                printf("query: FAIL: the granted expires %ld is above the "
                  "requested maximum %d\n", expires, max_expires);
                return (1);
            }
            printf("query: granted expires %ld, from %s\n", expires,
              expires_src);
        }
        printf("query: OK: the separate query returned the stored Contact %s\n",
          argv[4]);
        return (0);
    }
    printf("query: FAIL: no response in time\n");
    return (1);
}
