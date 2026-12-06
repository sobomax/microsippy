#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "public/usipy_platform.h"
#include "public/usipy_str.h"
#include "usipy_sip_hdr.h"
#include "usipy_sip_hdr_auth.h"
#include "usipy_sip_hdr_db.h"

#include "usipy_tm_uac.h"

uint64_t
usipy_tm_uac_mono_ms(void)
{

    return (usipy_platform_mono_ms());
}

void
usipy_tm_uac_sleep_until_ms(uint64_t when_ms)
{

    usipy_platform_sleep_until_ms(when_ms);
}

int
usipy_tm_uac_register_reply_auth(struct usipy_sip_tm *tm, size_t tx_index,
  const struct usipy_msg *msg, const struct usipy_str *usernamep,
  const struct usipy_str *passwordp, const struct usipy_str *qopp,
  const struct usipy_sip_tm_extra_header *base_hdrsp, size_t nbase_hdrs)
{
    struct usipy_sip_tm_extra_header *hdrsp;
    const struct usipy_str *effective_qopp;
    const struct usipy_sip_hdr_auth *challengep = NULL;
    uint64_t parse_mask;
    uint8_t auth_hf_type;
    struct usipy_msg *cmsg = (struct usipy_msg *)msg;
    char auth_storage[1024];
    size_t auth_cpts[4];
    struct usipy_msg_heap auth_heap;
    int rval = USIPY_SIP_TM_ERR_INVAL;

    if (tm == NULL || msg == NULL || usernamep == NULL || passwordp == NULL ||
      (nbase_hdrs != 0 && base_hdrsp == NULL)) {
        return (USIPY_SIP_TM_ERR_INVAL);
    }
    struct usipy_sip_hdr_match *hdr_matches = __builtin_alloca(
      USIPY_SIP_HDR_MATCH_SIZE(cmsg->nhdrs));

    hdr_matches->hdrslen = cmsg->nhdrs;

    switch (msg->sline.parsed.sl.status.code) {
    case 401:
        parse_mask = USIPY_HFT_MASK(USIPY_HF_WWWAUTHENTICATE);
        auth_hf_type = USIPY_HF_AUTHORIZATION;
        break;

    case 407:
        parse_mask = USIPY_HFT_MASK(USIPY_HF_PROXYAUTHENTICATE);
        auth_hf_type = USIPY_HF_PROXYAUTHORIZATION;
        break;

    default:
        return (USIPY_SIP_TM_ERR_UNSUPPORTED);
    }
    if (usipy_sip_msg_parse_hdrs_get(cmsg, parse_mask, 0, hdr_matches) != 0) {
        return (USIPY_SIP_TM_ERR_PARSE);
    }
    if (hdr_matches->nhdrs != 0) {
        challengep = hdr_matches->hdrsp[0]->parsed.auth;
    }
    if (challengep == NULL) {
        return (USIPY_SIP_TM_ERR_NOT_FOUND);
    }
    effective_qopp = (challengep->qop.l != 0 ? qopp : NULL);
    hdrsp = __builtin_alloca(sizeof(*hdrsp) * (nbase_hdrs + 1));
    if (nbase_hdrs != 0) {
        memcpy(hdrsp, base_hdrsp, sizeof(*hdrsp) * nbase_hdrs);
    }
    usipy_msg_heap_init(&auth_heap, auth_storage, sizeof(auth_storage),
      auth_cpts, sizeof(auth_cpts) / sizeof(auth_cpts[0]));
    rval = usipy_sip_tm_gen_authz_hf(tm, tx_index, auth_hf_type, &auth_heap,
      challengep, usernamep, passwordp, NULL, effective_qopp, &hdrsp[nbase_hdrs]);
    if (rval == USIPY_SIP_TM_OK) {
        rval = usipy_sip_tm_next_transaction(tm, tx_index, NULL, hdrsp, nbase_hdrs + 1);
    }
    return (rval);
}
