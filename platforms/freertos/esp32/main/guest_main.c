/*
 * ESP32 SIP guest for the classic ESP32 OpenEth on QEMU (the "esp32"
 * machine, -nic user,model=open_eth).
 *
 * The guest runs the committed MicroSIP stack as a UAC against a
 * host-side MicroSIP service (usipy_sip_hostd, built from the same
 * source tree):
 *
 *   1. INVITE to the host UAS, and check the matching 100 Trying:
 *      the response's status, Call-ID and CSeq are verified against
 *      the guest's own request.
 *   2. REGISTER with the sample guest registration client
 *      (usipy_sip_register) to the host's registrar, whose address is
 *      configurable (GUEST_SIP_HOST / GUEST_SIP_PORT), and check the
 *      matching 200: its stored Contact (the guest's own URI, parsed
 *      from the response's Contact header) and its granted expires
 *      (from the response's Contact's expires parameter or its Expires
 *      header, both within the guest's requested range).
 *
 * The host then verifies the stored binding with a query of its own
 * (usipy_registrar_query), which is not part of this firmware.
 *
 * Each step is reported on the UART as "ESP32-<STEP> PASS" or
 * "ESP32-<STEP> FAIL", and the whole run as "ESP32-ALL PASS" / "ESP32-ALL
 * FAIL".
 */
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_eth.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#include "public/microsippy.h"
#include "public/usipy_sip_register.h"
#include "public/usipy_sip_ua_utils.h"
#include "public/usipy_sip_tm_sockaddr.h"
#include "usipy_sip_hdr.h"
#include "usipy_sip_hdr_cseq.h"
#include "usipy_sip_hdr_db.h"
#include "usipy_sip_hdr_nameaddr.h"
#include "usipy_sip_method_db.h"
#include "usipy_sip_res.h"

static const char *TAG = "esp32";

#define IP_GOT_BIT (1u << 0)

static struct {
    char local_ip[16];
    char host_ip[32];
    char user[32];
    struct usipy_sip_tm *tm;
    int sock;
    struct usipy_sip_tm_addr local_addr;
    struct usipy_sip_tm_addr peer_addr;
    EventGroupHandle_t ip_eg;
    /* the INVITE */
    char call_id[64];
    int invite_pass;
    int invite_fail;
    /* the REGISTER */
    char reg_call_id[64];
    struct usipy_sip_register_state reg;
    int reg_pass;
    int reg_fail;
    /* the host-originated INVITE the guest must answer */
    int incoming_pass;
    int incoming_fail;
    size_t incoming_tx;
    int incoming_final_pending;  /* the 486 is to be queued on the next run */
    int incoming_final_queued;   /* queued; the TM transmits it on a tm_run */
    int incoming_final_sent;     /* socket_send_to sent it, for our tx */
    int stop;
} g;

static void
report_fail(const char *step)
{
    printf("ESP32-%s FAIL\n", step);
    printf("ESP32-ALL FAIL\n");
    fflush(stdout);
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

static void
eth_got_ip(void *arg, esp_event_base_t base, int32_t event_id, void *data)
{
    ip_event_got_ip_t *ev = data;
    esp_netif_ip_info_t info;

    (void)arg;
    (void)base;
    (void)event_id;
    if (esp_netif_get_ip_info(ev->esp_netif, &info) != ESP_OK) {
        return;
    }
    esp_ip4addr_ntoa(&info.ip, g.local_ip, sizeof(g.local_ip));
    ESP_LOGI(TAG, "got IP %s", g.local_ip);
    xEventGroupSetBits(g.ip_eg, IP_GOT_BIT);
}

static int
socket_send_to(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  const struct usipy_sip_tm_outbound *outp)
{
    static const char final486[] = "SIP/2.0 486 ";
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    ssize_t sent;

    (void)arg;
    (void)txp;
    if (usipy_sip_tm_addr_to_sockaddr(&outp->target, &ss, &slen) != 0) {
        return (-1);
    }
    sent = sendto(g.sock, outp->raw.s.ro, outp->raw.l, 0,
      (const struct sockaddr *)&ss, slen);
    if (sent == (ssize_t)outp->raw.l && g.incoming_final_queued &&
      tx_index == g.incoming_tx && outp->raw.l >= sizeof(final486) - 1 &&
      memcmp(outp->raw.s.ro, final486, sizeof(final486) - 1) == 0) {
        /* The 486 final of our incoming transaction really went out the
         * socket: the UAS response starts with its status line. */
        g.incoming_final_sent = 1;
    }
    return (sent == (ssize_t)outp->raw.l ? 0 : -1);
}

static int
str_eq(const struct usipy_str *sp, const char *s)
{

    return (sp->l == strlen(s) && memcmp(sp->s.ro, s, sp->l) == 0);
}

static void
invite_response(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  const struct usipy_msg *msg)
{
    struct usipy_sip_hdr_match *match;
    const struct usipy_sip_hdr *callidh = NULL;
    const struct usipy_sip_hdr *cseqh = NULL;
    unsigned int code;

    (void)arg;
    (void)tx_index;
    (void)txp;
    if (msg->kind != USIPY_SIP_MSG_RES) {
        return;
    }
    code = msg->sline.parsed.sl.status.code;
    if (code != 100) {
        ESP_LOGI(TAG, "invite: response %u, waiting for 100 Trying", code);
        return;
    }
    match = __builtin_alloca(USIPY_SIP_HDR_MATCH_SIZE(2));
    match->hdrslen = 2;
    if (usipy_sip_msg_parse_hdrs_get((struct usipy_msg *)msg,
      USIPY_HFT_MASK(USIPY_HF_CALLID) | USIPY_HFT_MASK(USIPY_HF_CSEQ),
      0, match) != 0 || match->nhdrs < 2) {
        g.invite_fail = 1;
        return;
    }
    for (unsigned int i = 0; i < match->nhdrs; i++) {
        if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CALLID) {
            callidh = match->hdrsp[i];
        }
        if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CSEQ) {
            cseqh = match->hdrsp[i];
        }
    }
    if (callidh == NULL || cseqh == NULL ||
      !str_eq(&callidh->onwire.value, g.call_id) ||
      cseqh->parsed.cseq->val != 1 ||
      cseqh->parsed.cseq->method->cantype != USIPY_SIP_METHOD_INVITE) {
        ESP_LOGE(TAG, "invite: 100 does not match the INVITE");
        g.invite_fail = 1;
        return;
    }
    g.invite_pass = 1;
    printf("ESP32-INVITE PASS: matching 100 Trying (Call-ID %s, CSeq 1 INVITE)\n",
      g.call_id);
}

static void
register_response(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  const struct usipy_msg *msg)
{
    enum usipy_sip_register_response_result result;
    static const struct usipy_str empty = { .s.ro = "", .l = 0 };
    static const struct usipy_str qop = USIPY_2STR("auth");
    struct usipy_str user = { .s.ro = g.user, .l = strlen(g.user) };

    (void)txp;
    if (usipy_sip_register_handle_response(&g.reg, g.tm, tx_index, txp, msg,
      &user, &empty, &qop, usipy_platform_mono_ms(), &result) != USIPY_SIP_TM_OK) {
        g.reg_fail = 1;
        return;
    }
    switch (result) {
    case USIPY_SIP_REGISTER_RESPONSE_ESTABLISHED: {
        char contact[80];
        unsigned int granted = 0;
        struct usipy_sip_hdr_match *match;
        int cfound = 0;

        snprintf(contact, sizeof(contact), "sip:%s@%s:%d",
          g.user, g.local_ip, CONFIG_GUEST_SIP_LOCAL_PORT);
        /* The 200's Contact, parsed: res_expires reads the parsed ones,
         * and the stored URI is checked against them below. */
        match = __builtin_alloca(USIPY_SIP_HDR_MATCH_SIZE(8));
        match->hdrslen = 8;
        if (usipy_sip_msg_parse_hdrs_get((struct usipy_msg *)msg,
          USIPY_HFT_MASK(USIPY_HF_CONTACT), 0, match) != 0) {
            ESP_LOGE(TAG, "register: the 200 has no parseable Contact");
            g.reg_fail = 1;
            return;
        }
        /* The granted expires, from the 200's parsed Contact/Expires:
         * present, nonzero, and not above what the guest asked for. */
        if (usipy_sip_register_res_expires(msg, &user, &granted) != 0 ||
          granted == 0 || granted > g.reg.requested_expires) {
            ESP_LOGE(TAG, "register: the 200 grants no valid expires "
              "(requested %lu, granted %u)",
              (unsigned long)g.reg.requested_expires, granted);
            g.reg_fail = 1;
            return;
        }
        for (unsigned int i = 0; i < match->nhdrs; i++) {
            const struct usipy_sip_hdr *hp = match->hdrsp[i];
            const struct usipy_sip_hdr_nameaddr *cp;

            if (hp->hf_type->cantype != USIPY_HF_CONTACT ||
              hp->parsed.contact == NULL) {
                continue;
            }
            cp = hp->parsed.contact;
            if (str_eq(&cp->addr_spec, contact)) {
                cfound = 1;
                break;
            }
        }
        if (!cfound) {
            ESP_LOGE(TAG, "register: the 200 does not store the guest's "
              "Contact %s", contact);
            g.reg_fail = 1;
            return;
        }
        g.reg_pass = 1;
        printf("ESP32-REGISTER PASS: matching 200 OK from the registrar "
          "(granted expires %u, stored Contact %s)\n", granted, contact);
        printf("ESP32-REGISTER CONTACT %s\n", contact);
        fflush(stdout);
        break;
    }
    case USIPY_SIP_REGISTER_RESPONSE_FINAL:
        g.reg_fail = 1;
        break;
    default:
        break;
    }
}

static void
register_timeout(void *arg, size_t tx_index, const struct usipy_sip_tm_tx *txp,
  enum usipy_sip_tm_uac_timeout_id timeout_id)
{
    (void)arg;
    (void)tx_index;
    (void)txp;
    (void)timeout_id;
    usipy_sip_register_handle_timeout(&g.reg);
    g.reg_fail = 1;
}

/* The host dials the guest once it is registered: an INVITE with a
 * well-known Call-ID. Answer it with 100 Trying and a 486 final so the
 * host's transaction completes. */
static void
incoming_invite(void *arg, const struct usipy_sip_tm_handle_incoming_in *in,
  const struct usipy_msg *msg)
{
    struct usipy_sip_hdr_match *match;
    const struct usipy_sip_hdr *callidh = NULL;
    const struct usipy_sip_hdr *cseqh = NULL;
    static const struct usipy_sip_tm_timer_policy rfc =
      USIPY_SIP_TM_TIMER_POLICY_RFC3261;
    size_t tx_index;

    (void)arg;
    if (msg->kind != USIPY_SIP_MSG_REQ || msg->sline.parsed.rl.method == NULL ||
      msg->sline.parsed.rl.method->cantype != USIPY_SIP_METHOD_INVITE) {
        return;
    }
    match = __builtin_alloca(USIPY_SIP_HDR_MATCH_SIZE(2));
    match->hdrslen = 2;
    if (usipy_sip_msg_parse_hdrs_get((struct usipy_msg *)msg,
      USIPY_HFT_MASK(USIPY_HF_CALLID) | USIPY_HFT_MASK(USIPY_HF_CSEQ),
      0, match) != 0 || match->nhdrs < 2) {
        ESP_LOGE(TAG, "incoming: cannot parse the INVITE headers");
        g.incoming_fail = 1;
        return;
    }
    for (unsigned int i = 0; i < match->nhdrs; i++) {
        if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CALLID) {
            callidh = match->hdrsp[i];
        }
        if (match->hdrsp[i]->hf_type->cantype == USIPY_HF_CSEQ) {
            cseqh = match->hdrsp[i];
        }
    }
    if (callidh == NULL || cseqh == NULL ||
      !str_eq(&callidh->onwire.value, "host-invite@qemu") ||
      cseqh->parsed.cseq->val != 1 ||
      cseqh->parsed.cseq->method->cantype != USIPY_SIP_METHOD_INVITE) {
        ESP_LOGW(TAG, "incoming: the INVITE is not the ESP32 test one, ignoring");
        return;
    }
    if (usipy_sip_tm_new_uas_tr(g.tm, &(struct usipy_sip_tm_new_uas_tr_params){
      .request = msg,
      .timers = &rfc,
      .peer = in->peer,
      .local = in->local,
    }, &tx_index) != USIPY_SIP_TM_OK) {
        ESP_LOGE(TAG, "incoming: cannot create the UAS transaction");
        g.incoming_fail = 1;
        return;
    }
    if (usipy_sip_tm_send_uas_response(g.tm, tx_index,
      &(struct usipy_sip_tm_uas_response_params){
        .status = &usipy_sip_res_trying,
      }) != USIPY_SIP_TM_OK) {
        ESP_LOGE(TAG, "incoming: cannot send 100 Trying");
        g.incoming_fail = 1;
        return;
    }
    /* The 486 final is deferred to the run loop: the transaction has one
     * outbound, so a second send_uas_response in this same callback would
     * overwrite the 100 before the TM transmits it. */
    g.incoming_tx = tx_index;
    g.incoming_final_pending = 1;
    ESP_LOGI(TAG, "incoming: sent 100 Trying, queuing the 486 final");
}

static int
init_eth(void)
{
    static const uint8_t guest_mac[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x50 };
    esp_netif_config_t ncfg = ESP_NETIF_DEFAULT_ETH();
    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    esp_eth_config_t eth_cfg;
    esp_eth_handle_t eth = NULL;
    esp_eth_netif_glue_handle_t glue;
    esp_netif_t *netif;
    esp_eth_mac_t *mac;
    esp_eth_phy_t *phy;

    /* QEMU's open_eth device models a standard MII PHY: BMSR reports
     * auto-negotiation complete and link up. The generic (IEEE 802.3)
     * PHY driver talks to exactly those registers. */
    phy_cfg.autonego_timeout_ms = 100;
    (void)esp_netif_init();
    netif = esp_netif_new(&ncfg);
    if (netif == NULL) {
        ESP_LOGE(TAG, "eth: esp_netif_new failed");
        return (-1);
    }
    mac = esp_eth_mac_new_openeth(&mac_cfg);
    if (mac == NULL) {
        ESP_LOGE(TAG, "eth: esp_eth_mac_new_openeth failed");
        return (-1);
    }
    phy = esp_eth_phy_new_generic(&phy_cfg);
    if (phy == NULL) {
        ESP_LOGE(TAG, "eth: esp_eth_phy_new_generic failed");
        return (-1);
    }
    eth_cfg = (esp_eth_config_t)ETH_DEFAULT_CONFIG(mac, phy);
    if (esp_eth_driver_install(&eth_cfg, &eth) != ESP_OK) {
        ESP_LOGE(TAG, "eth: esp_eth_driver_install failed");
        return (-1);
    }
    /* QEMU's eFuses are blank; present a fixed locally-administered MAC. */
    if (esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, (void *)guest_mac) != ESP_OK) {
        ESP_LOGE(TAG, "eth: set MAC failed");
        return (-1);
    }
    glue = esp_eth_new_netif_glue(eth);
    if (glue == NULL) {
        ESP_LOGE(TAG, "eth: esp_eth_new_netif_glue failed");
        return (-1);
    }
    if (esp_netif_attach(netif, glue) != ESP_OK) {
        ESP_LOGE(TAG, "eth: esp_netif_attach failed");
        return (-1);
    }
    if (esp_eth_start(eth) != ESP_OK) {
        ESP_LOGE(TAG, "eth: esp_eth_start failed");
        return (-1);
    }
    ESP_LOGI(TAG, "eth: OpenEth driver started, waiting for IP");
    return (0);
}

void
app_main(void)
{
    struct usipy_sip_tm_run_in rin;
    struct usipy_sip_tm_run_out rout;
    struct usipy_sip_tm_handle_incoming_in hin;
    struct usipy_sip_tm_handle_incoming_out hout;
    struct usipy_sip_tm_uac_callbacks reg_cbs = {
      .arg = NULL,
      .response = register_response,
      .timeout = register_timeout,
    };
    char ruri[80];
    size_t tx_index;
    int sock;
    int rval;
    uint64_t deadline_ms;

    snprintf(g.host_ip, sizeof(g.host_ip), "%s", CONFIG_GUEST_SIP_HOST);
    snprintf(g.user, sizeof(g.user), "%s", CONFIG_GUEST_SIP_USER);
    printf("ESP32 guest: host %s:%d, local port %d, user %s\n",
      g.host_ip, CONFIG_GUEST_SIP_PORT, CONFIG_GUEST_SIP_LOCAL_PORT, g.user);

    /* Make sure the default event loop exists: the esp_eth netif glue and
     * the IP_EVENT_ETH_GOT_IP handler both register on it, and in this
     * minimal QEMU build it is not brought up before app_main. */
    (void)esp_event_loop_create_default();

    /* The IP_GOT_IP handler is armed before the Ethernet driver starts,
     * so a fast DHCP cannot win the race and the wait below cannot miss
     * the event. */
    g.ip_eg = xEventGroupCreate();
    (void)esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, eth_got_ip, NULL);

    if (init_eth() != 0) {
        report_fail("ETH");
    }
    if (xEventGroupWaitBits(g.ip_eg, IP_GOT_BIT, false, true,
      pdMS_TO_TICKS(15000)) == 0) {
        report_fail("ETH");
    }

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        report_fail("SOCK");
    }
    g.sock = sock;
    {
        struct sockaddr_in laddr;

        memset(&laddr, 0, sizeof(laddr));
        laddr.sin_family = AF_INET;
        laddr.sin_port = htons(CONFIG_GUEST_SIP_LOCAL_PORT);
        laddr.sin_addr.s_addr = inet_addr(g.local_ip);
        if (bind(sock, (const struct sockaddr *)&laddr, sizeof(laddr)) != 0) {
            report_fail("SOCK");
        }
    }
    g.local_addr = (struct usipy_sip_tm_addr){
      .af = AF_INET,
      .port = CONFIG_GUEST_SIP_LOCAL_PORT,
      .transport = USIPY_SIP_TM_TRANSPORT_UDP,
      .host = { .s.ro = g.local_ip, .l = strlen(g.local_ip) },
    };
    g.peer_addr = (struct usipy_sip_tm_addr){
      .af = AF_INET,
      .port = CONFIG_GUEST_SIP_PORT,
      .transport = USIPY_SIP_TM_TRANSPORT_UDP,
      .host = { .s.ro = g.host_ip, .l = strlen(g.host_ip) },
    };

    g.tm = usipy_sip_tm_ctor(&(struct usipy_sip_tm_ctor_params){
      .sock = sock,
      .transport = USIPY_SIP_TM_TRANSPORT_UDP,
      .max_transactions = 8,
      .callbacks = &(struct usipy_sip_tm_callbacks){
        .incoming_request = incoming_invite,
      },
    });
    if (g.tm == NULL) {
        report_fail("TM");
    }

    /* 1. the INVITE, expecting the matching 100 Trying */
    snprintf(g.call_id, sizeof(g.call_id), "esp32-invite@%s", g.local_ip);
    snprintf(ruri, sizeof(ruri), "sip:esp32@%s", g.host_ip);
    rval = usipy_sip_tm_new_uac_tr(g.tm, &(struct usipy_sip_tm_new_uac_tr_params){
      .request_id = &(struct usipy_sip_tm_request_id){
        .call_id = &(struct usipy_str){ .s.ro = g.call_id, .l = strlen(g.call_id) },
        .cseq = 1,
        .method_type = USIPY_SIP_METHOD_INVITE,
      },
      .request_target = &(struct usipy_sip_tm_request_target){
        .request_uri = &(struct usipy_str){ .s.ro = ruri, .l = strlen(ruri) },
        .target = &g.peer_addr,
      },
      .parties_by_username = &(struct usipy_sip_tm_request_parties){
        .from = &(struct usipy_str){ .s.ro = g.user, .l = strlen(g.user) },
        .to = &(struct usipy_str){ .s.ro = "esp32", .l = 5 },
        .contact = &(struct usipy_str){ .s.ro = g.user, .l = strlen(g.user) },
      },
       .invite_expires = 10,
       .callbacks = &(struct usipy_sip_tm_uac_callbacks){
         .arg = NULL,
         .response = invite_response,
       },
     }, &tx_index);
    if (rval != USIPY_SIP_TM_OK) {
        report_fail("INVITE");
    }

    /* 2. the REGISTER, via the sample guest registration client */
    snprintf(g.reg_call_id, sizeof(g.reg_call_id), "esp32-reg@%s", g.local_ip);
    g.reg = (struct usipy_sip_register_state){
      .next_cseq = 1,
      .requested_expires = 300,
    };
    reg_cbs.arg = NULL;
    rval = usipy_sip_register_start(&g.reg, &(struct usipy_sip_register_start_params){
      .tm = g.tm,
      .call_id = &(struct usipy_str){ .s.ro = g.reg_call_id, .l = strlen(g.reg_call_id) },
      .target = &g.peer_addr,
      .username = &(struct usipy_str){ .s.ro = g.user, .l = strlen(g.user) },
      .callbacks = &reg_cbs,
    }, NULL);
    if (rval != USIPY_SIP_TM_OK) {
        report_fail("REGISTER");
    }

    deadline_ms = usipy_platform_mono_ms() + 30000;
    memset(&rin, 0, sizeof(rin));
    rin.tm = g.tm;
    rin.send_to = socket_send_to;
    rin.send_to_arg = NULL;
    memset(&hin, 0, sizeof(hin));
    hin.tm = g.tm;
    hin.local = &g.local_addr;
    while (!g.stop) {
        char rxbuf[2048];
        char peer_host[USIPY_SIP_TM_ADDR_HOSTBUF_SIZE];
        struct sockaddr_storage peer_ss;
        struct usipy_sip_tm_addr peer;
        fd_set rfds;
        struct timeval tv;
        uint64_t now_ms;
        int sel;
        ssize_t nread;
        socklen_t peer_slen;

        now_ms = usipy_platform_mono_ms();
        if (now_ms >= deadline_ms) {
            break;
        }
        rin.now_ms = now_ms;
        if (usipy_sip_tm_run(&rin, &rout) != USIPY_SIP_TM_OK) {
            g.stop = 1;
            break;
        }
        /* The 486 was queued on the previous pass; this tm_run just
         * transmitted it (socket_send_to saw it go out), so the host has
         * been answered with the 100 and the matching 486 final. */
        if (g.incoming_final_queued && g.incoming_final_sent) {
            g.incoming_pass = 1;
            printf("ESP32-INCOMING PASS: answered the host INVITE with 100 "
              "Trying + 486 (Call-ID host-invite@qemu, CSeq 1 INVITE)\n");
            fflush(stdout);
        }
        if (g.incoming_final_pending) {
            g.incoming_final_pending = 0;
            if (usipy_sip_tm_send_uas_response(g.tm, g.incoming_tx,
              &(struct usipy_sip_tm_uas_response_params){
                .status = &usipy_sip_res_busy_here,
              }) != USIPY_SIP_TM_OK) {
                ESP_LOGE(TAG, "incoming: cannot send the 486 final");
                g.incoming_fail = 1;
                break;
            }
            /* Queued only: the next tm_run transmits it. Until it has
             * really gone out the socket, the run keeps servicing the TM
             * (no early exit, even with the other steps passed). */
            g.incoming_final_queued = 1;
        }
        if (g.invite_pass && g.reg_pass && g.incoming_pass) {
            g.stop = 1;
            break;
        }
        if (g.invite_fail || g.reg_fail || g.incoming_fail) {
            g.stop = 1;
            break;
        }
        /* lwIP 2.1's sockets have select(), no poll() */
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        sel = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) {
            continue;
        }
        memset(&peer_ss, 0, sizeof(peer_ss));
        peer_slen = sizeof(peer_ss);
        nread = recvfrom(sock, rxbuf, sizeof(rxbuf), 0,
          (struct sockaddr *)&peer_ss, &peer_slen);
        if (nread <= 0) {
            continue;
        }
        if (usipy_sip_tm_addr_from_sockaddr((const struct sockaddr *)&peer_ss,
          peer_slen, USIPY_SIP_TM_TRANSPORT_UDP, peer_host,
          sizeof(peer_host), &peer) != 0) {
            ESP_LOGE(TAG, "incoming: cannot make the sender's address");
            g.stop = 1;
            break;
        }
        hin.now_ms = usipy_platform_mono_ms();
        hin.buf = rxbuf;
        hin.len = (size_t)nread;
        hin.peer = &peer;
        if (usipy_sip_tm_handle_incoming(&hin, &hout) != USIPY_SIP_TM_OK &&
          hout.error != USIPY_SIP_TM_ERR_NOT_FOUND) {
            ESP_LOGE(TAG, "incoming handling failed");
            g.stop = 1;
            break;
        }
    }

    if (g.invite_fail) {
        report_fail("INVITE");
    }
    if (!g.invite_pass) {
        report_fail("INVITE");
    }
    if (g.reg_fail) {
        report_fail("REGISTER");
    }
    if (!g.reg_pass) {
        report_fail("REGISTER");
    }
    if (g.incoming_fail) {
        report_fail("INCOMING");
    }
    if (!g.incoming_pass) {
        report_fail("INCOMING");
    }
    printf("ESP32-ALL PASS\n");
    fflush(stdout);
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
