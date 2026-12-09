/*
 * usipy_sip_hostd: the host side of the ESP32 ESP32 QEMU test.
 *
 * One UDP port serves both of the guest's targets:
 *
 *   - an INVITE gets a UAS transaction and the matching 100 Trying
 *     (the guest verifies status, Call-ID and CSeq of it);
 *   - the host's own outgoing INVITE is verified twice: the guest's
 *     matching 100 Trying and its 486 final, each checked for status,
 *     Call-ID and CSeq. The test fails if either is missing, wrong, or
 *     the transaction times out.
 *   - a REGISTER goes to the MicroSIP registrar (store-then-answer),
 *     which keeps the address of record's bindings and answers with
 *     the 200 carrying them.
 *
 * The stored binding is verified after the run by a separate query of
 * its own, usipy_registrar_query, so the guest's own 200 and the
 * registrar's state are checked independently.
 *
 * usage: usipy_sip_hostd [--port port] [--bind ip]
 */
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "public/microsippy.h"
#include "public/usipy_sip_registrar.h"
#include "public/usipy_sip_tm_sockaddr.h"
#include "usipy_sip_hdr.h"
#include "usipy_sip_hdr_cseq.h"
#include "usipy_sip_hdr_db.h"
#include "usipy_sip_method_db.h"
#include "usipy_sip_res.h"

static int volatile g_stop;

static void
on_term(int sig)
{
    (void)sig;
    g_stop = 1;
}

struct hostd {
    int sock;
    struct usipy_sip_tm *tm;
    struct usipy_sip_registrar reg;
    struct usipy_sip_registrar_binding bindings[USIPY_SIP_REGISTRAR_AOR_BINDINGS];
    struct usipy_sip_tm_addr local;
};

static struct hostd h;

static int
socket_send_to(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  const struct usipy_sip_tm_outbound *outp)
{
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    ssize_t sent;

    (void)arg;
    (void)tx_index;
    (void)txp;
    if (usipy_sip_tm_addr_to_sockaddr(&outp->target, &ss, &slen) != 0) {
        return (-1);
    }
    sent = sendto(h.sock, outp->raw.s.ro, outp->raw.l, 0,
      (const struct sockaddr *)&ss, slen);
    if (sent != (ssize_t)outp->raw.l) {
        fprintf(stderr, "send_to: %s\n", strerror(errno));
    }
    return (sent == (ssize_t)outp->raw.l ? 0 : -1);
}

/*
 * The host-originated INVITE to the guest: once the watched aor is
 * registered, the host dials the guest's stored Contact with a
 * well-known Call-ID, and verifies the guest's provisional 100 Trying
 * and its 486 final: each must carry the matching status, Call-ID and
 * CSeq, and both must arrive (the transaction's T1 timeout fails the
 * run if they don't).
 */
struct invite {
    int enabled;
    int fired;
    int ok100;    /* the matching 100 Trying arrived */
    int ok486;    /* the matching 486 final arrived */
    int pass;     /* both of the matching responses arrived */
    char user[32];
    char host[64];
    int port;
    /* Where the INVITE's UDP actually goes (QEMU slirp hostfwd). Empty:
     * dial the guest's Contact address directly. */
    char dial_host[64];
    int dial_port;
};

static struct invite iv;
static char iv_ruri[96];
static struct usipy_sip_tm_addr iv_addr;
static const char *const IV_CALL_ID = "host-invite@qemu";

/* The guest's response to the host's INVITE: does the message carry the
 * status, Call-ID and CSeq of it? */
static int
invite_resp_matches(const struct usipy_msg *msg)
{
    struct usipy_sip_hdr_match *match;
    const struct usipy_sip_hdr *callidh = NULL;
    const struct usipy_sip_hdr *cseqh = NULL;
    int ok;

    match = __builtin_alloca(USIPY_SIP_HDR_MATCH_SIZE(2));
    match->hdrslen = 2;
    ok = (usipy_sip_msg_parse_hdrs_get((struct usipy_msg *)msg,
      USIPY_HFT_MASK(USIPY_HF_CALLID) | USIPY_HFT_MASK(USIPY_HF_CSEQ),
      0, match) == 0 && match->nhdrs == 2);
    if (ok) {
        for (unsigned int i = 0; i < match->nhdrs; i++) {
            if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CALLID) {
                callidh = match->hdrsp[i];
            }
            if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CSEQ) {
                cseqh = match->hdrsp[i];
            }
        }
        ok = (callidh != NULL && cseqh != NULL &&
          callidh->onwire.value.l == strlen(IV_CALL_ID) &&
          memcmp(callidh->onwire.value.s.ro, IV_CALL_ID,
            callidh->onwire.value.l) == 0 &&
          cseqh->parsed.cseq->val == 1 &&
          cseqh->parsed.cseq->method->cantype == USIPY_SIP_METHOD_INVITE);
    }
    return (ok);
}

static int
contact_hostport(const char *uri, size_t len, char *host, size_t hostlen,
  int *portp)
{
    const char *at = NULL;
    const char *colon = NULL;
    size_t i;
    size_t hl;

    if (len < 5 || strncmp(uri, "sip:", 4) != 0) {
        return (-1);
    }
    for (i = 4; i < len; i++) {
        if (uri[i] == '@') {
            at = uri + i;
        } else if (uri[i] == ':' && at != NULL) {
            colon = uri + i;
            break;
        }
    }
    if (at == NULL || colon == NULL || at + 1 >= colon) {
        return (-1);
    }
    hl = (size_t)(colon - at - 1);
    if (hl == 0 || hl >= hostlen) {
        return (-1);
    }
    memcpy(host, at + 1, hl);
    host[hl] = '\0';
    *portp = (int)atoi(colon + 1);
    if (*portp <= 0 || *portp > 65535) {
        return (-1);
    }
    return (0);
}

static void
invite_response(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  const struct usipy_msg *msg)
{
    unsigned int code;

    (void)arg;
    (void)tx_index;
    (void)txp;
    if (msg->kind != USIPY_SIP_MSG_RES) {
        return;
    }
    code = msg->sline.parsed.sl.status.code;
    if (code == 100) {
        if (invite_resp_matches(msg)) {
            iv.ok100 = 1;
            printf("hostd: the 100 Trying matches the INVITE\n");
        } else {
            fprintf(stderr, "ESP32-HINVITE FAIL: the 100 does not match the "
              "INVITE\n");
        }
    } else if (code == 486) {
        if (invite_resp_matches(msg)) {
            iv.ok486 = 1;
            printf("hostd: the 486 final matches the INVITE\n");
        } else {
            fprintf(stderr, "ESP32-HINVITE FAIL: the 486 does not match the "
              "INVITE\n");
        }
    } else {
        if (code >= 200) {
            fprintf(stderr, "ESP32-HINVITE FAIL: the INVITE got the final "
              "%u, not 486\n", code);
        } else {
            printf("hostd: INVITE response %u\n", code);
        }
    }
    if (!iv.pass && iv.ok100 && iv.ok486) {
        iv.pass = 1;
        printf("ESP32-HINVITE PASS: the guest answered with the matching "
          "100 Trying and the 486 final (Call-ID %s, CSeq 1 INVITE)\n",
          IV_CALL_ID);
    }
    fflush(stdout);
}

static void
invite_timeout(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  enum usipy_sip_tm_uac_timeout_id timeout_id)
{
    (void)arg;
    (void)tx_index;
    (void)txp;
    (void)timeout_id;
    fprintf(stderr, "ESP32-HINVITE FAIL: the transaction timed out\n");
    fflush(stderr);
}

static void
fire_invite(void)
{
    static const struct usipy_sip_tm_timer_policy rfc =
      USIPY_SIP_TM_TIMER_POLICY_RFC3261;
    static const struct usipy_sip_tm_uac_callbacks cbs = {
      .arg = NULL,
      .response = invite_response,
      .timeout = invite_timeout,
    };
    size_t tx_index;
    int rval;

    /* The SIP Request-URI/To carry the guest's real (Contact) address;
     * the UDP goes to the dial host:port (slirp hostfwd), if set. */
    snprintf(iv_ruri, sizeof(iv_ruri), "sip:%s@%s:%d", iv.user, iv.host,
      iv.port);
    {
        const char *th = iv.dial_host[0] != '\0' ? iv.dial_host : iv.host;
        int tp = iv.dial_port != 0 ? iv.dial_port : iv.port;

        iv_addr = (struct usipy_sip_tm_addr){
          .af = AF_INET,
          .port = tp,
          .transport = USIPY_SIP_TM_TRANSPORT_UDP,
          .host = { .s.ro = th, .l = strlen(th) },
        };
    }
    rval = usipy_sip_tm_new_uac_tr(h.tm, &(struct usipy_sip_tm_new_uac_tr_params){
      .request_id = &(struct usipy_sip_tm_request_id){
        .call_id = &(struct usipy_str){
          .s.ro = IV_CALL_ID, .l = strlen(IV_CALL_ID) },
        .cseq = 1,
        .method_type = USIPY_SIP_METHOD_INVITE,
      },
      .request_target = &(struct usipy_sip_tm_request_target){
        .request_uri = &(struct usipy_str){
          .s.ro = iv_ruri, .l = strlen(iv_ruri) },
        .target = &iv_addr,
      },
      .parties_by_username = &(struct usipy_sip_tm_request_parties){
        .from = &(struct usipy_str){ .s.ro = "hostd", .l = 5 },
        .to = &(struct usipy_str){ .s.ro = iv.user, .l = strlen(iv.user) },
        .contact = &(struct usipy_str){ .s.ro = "hostd", .l = 5 },
      },
      .invite_expires = 10,
      .callbacks = &cbs,
    }, &tx_index);
    if (rval != USIPY_SIP_TM_OK) {
        fprintf(stderr, "hostd: cannot create the INVITE transaction: %d\n",
          rval);
        fflush(stderr);
        return;
    }
    printf("hostd: dialing %s (uri %s, udp %s:%d, Call-ID %s)\n", iv.user,
      iv_ruri, iv_addr.host.s.ro, iv_addr.port, IV_CALL_ID);
    fflush(stdout);
}

static void
reg_bound(void *arg, const struct usipy_sip_registrar_binding *bp)
{
    (void)arg;
    printf("hostd: bound aor %.*s -> %.*s (expires at %llu ms)\n",
      (int)bp->aor_len, bp->aor, (int)bp->contact_len, bp->contact,
      (unsigned long long)bp->expires_at_ms);
    fflush(stdout);
    if (iv.enabled && !iv.fired &&
      bp->aor_len == strlen(iv.user) &&
      memcmp(bp->aor, iv.user, bp->aor_len) == 0) {
        iv.fired = 1;
        if (contact_hostport(bp->contact, bp->contact_len, iv.host,
          sizeof(iv.host), &iv.port) != 0) {
            fprintf(stderr, "hostd: cannot parse the contact %.*s\n",
              (int)bp->contact_len, bp->contact);
            fflush(stderr);
            return;
        }
        fire_invite();
    }
}

static void
reg_unbound(void *arg, const struct usipy_sip_registrar_binding *bp)
{
    (void)arg;
    printf("hostd: unbound aor %.*s -> %.*s\n",
      (int)bp->aor_len, bp->aor, (int)bp->contact_len, bp->contact);
    fflush(stdout);
}

/* The TM's incoming_request: a REGISTER goes to the registrar, an INVITE
 * gets its 100 Trying, anything else is a 501. */
static void
incoming_request(void *arg, const struct usipy_sip_tm_handle_incoming_in *in,
  const struct usipy_msg *msg)
{
    (void)arg;
    if (msg->kind != USIPY_SIP_MSG_REQ || msg->sline.parsed.rl.method == NULL) {
        return;
    }
    switch (msg->sline.parsed.rl.method->cantype) {
    case USIPY_SIP_METHOD_REGISTER: {
        size_t tx_index = USIPY_SIP_TM_TX_INDEX_NONE;

        (void)usipy_sip_registrar_handle(&h.reg, in->tm, in, msg, &tx_index);
        break;
    }
    case USIPY_SIP_METHOD_INVITE: {
        size_t tx_index = USIPY_SIP_TM_TX_INDEX_NONE;
        static const struct usipy_sip_tm_timer_policy rfc =
          USIPY_SIP_TM_TIMER_POLICY_RFC3261;

        if (usipy_sip_tm_new_uas_tr(in->tm, &(struct usipy_sip_tm_new_uas_tr_params){
          .request = msg,
          .timers = &rfc,
          .peer = in->peer,
          .local = in->local,
        }, &tx_index) == USIPY_SIP_TM_OK) {
            printf("hostd: INVITE, answering 100 Trying\n");
            fflush(stdout);
            (void)usipy_sip_tm_send_uas_response(in->tm, tx_index,
              &(struct usipy_sip_tm_uas_response_params){
                .status = &usipy_sip_res_trying,
              });
        }
        break;
    }
    default:
        printf("hostd: method not implemented, ignoring\n");
        fflush(stdout);
        break;
    }
}

int
main(int argc, char **argv)
{
    struct sockaddr_storage laddr;
    struct sockaddr_storage peer_ss;
    char peer_host[USIPY_SIP_TM_ADDR_HOSTBUF_SIZE];
    struct usipy_sip_tm_addr peer;
    struct usipy_sip_tm_ctor_params tmc;
    struct usipy_sip_tm_callbacks tmcbs = {
      .arg = NULL,
      .incoming_request = incoming_request,
    };
    struct usipy_sip_tm_run_in rin;
    struct usipy_sip_tm_run_out rout;
    struct usipy_sip_tm_handle_incoming_in hin;
    struct usipy_sip_tm_handle_incoming_out hout;
    struct usipy_sip_registrar_callbacks reg_cbs = {
      .arg = NULL,
      .bound = reg_bound,
      .unbound = reg_unbound,
    };
    struct pollfd pfd;
    uint16_t port = 5060;
    const char *bind_ip = "0.0.0.0";
    uint64_t last_reap_ms = 0;
    int argi = 1;

    while (argi < argc) {
        if (strcmp(argv[argi], "--port") == 0 && argi + 1 < argc) {
            port = (uint16_t)atoi(argv[++argi]);
        } else if (strcmp(argv[argi], "--bind") == 0 && argi + 1 < argc) {
            bind_ip = argv[++argi];
        } else if (strcmp(argv[argi], "--invite-user") == 0 &&
          argi + 1 < argc) {
            /* Once this aor registers, dial its Contact with an INVITE
             * (Call-ID host-invite@qemu) and verify the 100 Trying. */
            if (snprintf(iv.user, sizeof(iv.user), "%s", argv[++argi])
              >= (int)sizeof(iv.user)) {
                fprintf(stderr, "invite user too long\n");
                return (1);
            }
            iv.enabled = 1;
        } else if (strcmp(argv[argi], "--dial-host") == 0 &&
          argi + 1 < argc) {
            /* The UDP destination of the outgoing INVITE (the QEMU
             * slirp hostfwd port). The SIP URI keeps the guest's
             * Contact address. */
            if (snprintf(iv.dial_host, sizeof(iv.dial_host), "%s", argv[++argi])
              >= (int)sizeof(iv.dial_host)) {
                fprintf(stderr, "dial host too long\n");
                return (1);
            }
        } else if (strcmp(argv[argi], "--dial-port") == 0 &&
          argi + 1 < argc) {
            iv.dial_port = (int)atoi(argv[++argi]);
            if (iv.dial_port <= 0 || iv.dial_port > 65535) {
                fprintf(stderr, "bad dial port\n");
                return (1);
            }
        } else {
            fprintf(stderr,
              "usage: %s [--port port] [--bind ip] [--invite-user user] "
              "[--dial-host ip] [--dial-port port]\n",
              argv[0]);
            return (1);
        }
        argi++;
    }

    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);

    memset(&laddr, 0, sizeof(laddr));
    laddr.ss_family = AF_INET;
    ((struct sockaddr_in *)&laddr)->sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip, &((struct sockaddr_in *)&laddr)->sin_addr) != 1) {
        fprintf(stderr, "bad bind address %s\n", bind_ip);
        return (1);
    }
    h.sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (h.sock < 0) {
        perror("socket");
        return (1);
    }
    if (bind(h.sock, (const struct sockaddr *)&laddr, sizeof(laddr)) != 0) {
        perror("bind");
        return (1);
    }

    if (usipy_sip_tm_addr_from_sockaddr((const struct sockaddr *)&laddr,
      sizeof(laddr), USIPY_SIP_TM_TRANSPORT_UDP, peer_host,
      sizeof(peer_host), &h.local) != 0) {
        fprintf(stderr, "local addr\n");
        return (1);
    }

    memset(&h.bindings, 0, sizeof(h.bindings));
    h.reg = (struct usipy_sip_registrar){
      .bindings = h.bindings,
      .nbindings = sizeof(h.bindings) / sizeof(h.bindings[0]),
      .callbacks = &reg_cbs,
    };

    tmc = (struct usipy_sip_tm_ctor_params){
      .sock = h.sock,
      .transport = USIPY_SIP_TM_TRANSPORT_UDP,
      .max_transactions = 16,
      .callbacks = &tmcbs,
    };
    h.tm = usipy_sip_tm_ctor(&tmc);
    if (h.tm == NULL) {
        fprintf(stderr, "tm ctor\n");
        return (1);
    }

    printf("hostd: ready, listening on %s:%d\n", bind_ip, port);
    fflush(stdout);

    memset(&rin, 0, sizeof(rin));
    rin.tm = h.tm;
    rin.send_to = socket_send_to;
    memset(&hin, 0, sizeof(hin));
    hin.tm = h.tm;
    while (!g_stop) {
        char rxbuf[2048];
        uint64_t now_ms;
        int poll_r;
        ssize_t nread;
        socklen_t peer_slen;

        now_ms = usipy_platform_mono_ms();
        rin.now_ms = now_ms;
        if (usipy_sip_tm_run(&rin, &rout) != USIPY_SIP_TM_OK) {
            fprintf(stderr, "tm run failed\n");
            break;
        }
        if (now_ms - last_reap_ms > 1000) {
            last_reap_ms = now_ms;
            (void)usipy_sip_registrar_reap(&h.reg, now_ms);
        }
        pfd = (struct pollfd){ .fd = h.sock, .events = POLLIN };
        poll_r = poll(&pfd, 1, 100);
        if (poll_r <= 0) {
            continue;
        }
        peer_slen = sizeof(peer_ss);
        nread = recvfrom(h.sock, rxbuf, sizeof(rxbuf), 0,
          (struct sockaddr *)&peer_ss, &peer_slen);
        if (nread <= 0) {
            continue;
        }
        if (usipy_sip_tm_addr_from_sockaddr((const struct sockaddr *)&peer_ss,
          sizeof(peer_ss), USIPY_SIP_TM_TRANSPORT_UDP, peer_host,
          sizeof(peer_host), &peer) != 0) {
            continue;
        }
        hin.now_ms = usipy_platform_mono_ms();
        hin.buf = rxbuf;
        hin.len = (size_t)nread;
        hin.peer = &peer;
        hin.local = &h.local;
        if (usipy_sip_tm_handle_incoming(&hin, &hout) != USIPY_SIP_TM_OK &&
          hout.error != USIPY_SIP_TM_ERR_NOT_FOUND) {
            fprintf(stderr, "incoming handling failed: rval != OK, hout.error = %d\n",
              hout.error);
            fflush(stderr);
            break;
        }
    }

    usipy_sip_tm_dtor(h.tm);
    close(h.sock);
    return (0);
}
