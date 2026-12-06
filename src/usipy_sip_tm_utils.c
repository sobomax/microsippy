#include <string.h>

#include "external/mackron_md5/md5.h"
#include "public/usipy_msg_heap.h"
#include "public/usipy_platform.h"
#include "public/usipy_str.h"
#include "public/usipy_sip_tm_utils.h"
#include "usipy_sip_tm_priv.h"

void
usipy_sip_tm_reap_terminated(struct usipy_sip_tm *tm)
{
    size_t i, nactive;

    if (tm == NULL) {
        return;
    }
    nactive = usipy_sip_tm_nactive(tm);
    if (nactive == 0) {
        return;
    }
    for (i = 0; i < tm->max_transactions; i++) {
        const struct usipy_sip_tm_tx *txp = usipy_sip_tm_get_transaction(tm, i);

        if (txp != NULL && txp->state == USIPY_SIP_TM_STATE_TERMINATED) {
            (void)usipy_sip_tm_drop_transaction(tm, i);
        }
    }
}

int
usipy_sip_tm_production_ids_init(struct usipy_sip_tm_production_ids *idsp)
{
    md5_context ctx;
    unsigned char seed[MD5_SIZE];
    unsigned char hash[MD5_SIZE];
    char hash_hex[MD5_SIZE_FORMATTED];

    if (idsp == NULL) {
        return (-1);
    }
    if (usipy_platform_random_fill(seed, sizeof(seed)) != 0) {
        return (-1);
    }
    md5_init(&ctx);
    md5_update(&ctx, seed, sizeof(seed));
    md5_finalize(&ctx, hash);
    md5_format(hash_hex, sizeof(hash_hex), hash);
    memcpy(idsp->branch_seed, hash_hex, USIPY_SIP_TM_ID_SEED_HEXLEN);
    idsp->branch_seed[USIPY_SIP_TM_ID_SEED_HEXLEN] = '\0';
    memcpy(idsp->local_tag, hash_hex + USIPY_SIP_TM_ID_SEED_HEXLEN,
      USIPY_SIP_TM_ID_SEED_HEXLEN);
    idsp->local_tag[USIPY_SIP_TM_ID_SEED_HEXLEN] = '\0';
    memcpy(idsp->call_id, hash_hex, sizeof(hash_hex));
    idsp->call_id_s = (struct usipy_str){
      .s.ro = idsp->call_id,
      .l = sizeof(hash_hex) - 1,
    };
    idsp->seq = 0;
    return (0);
}

int
usipy_sip_tm_production_id_policy(void *arg, struct usipy_msg_heap *mhp,
  const struct usipy_sip_tm_id_policy_in *inp,
  struct usipy_sip_tm_id_policy_out *outp)
{
    struct usipy_sip_tm_production_ids *idsp = arg;
    unsigned long long seq;

    if (idsp == NULL || mhp == NULL || inp == NULL || outp == NULL) {
        return (-1);
    }
    seq = (unsigned long long)++idsp->seq;
    if (usipy_msg_heap_sprintf(mhp, &outp->branch, "z9hG4bK-%.*s-%llx",
      USIPY_SIP_TM_ID_SEED_HEXLEN, idsp->branch_seed, seq) != 0) {
        return (-1);
    }
    if (usipy_msg_heap_sprintf(mhp, &outp->call_id, "%.*s-%llx",
      USIPY_SFMT(&idsp->call_id_s), seq) != 0) {
        return (-1);
    }
    if (usipy_msg_heap_sprintf(mhp, &outp->local_tag, "%.*s-%llx",
      USIPY_SIP_TM_ID_SEED_HEXLEN, idsp->local_tag, seq) != 0) {
        return (-1);
    }
    return (0);
}
