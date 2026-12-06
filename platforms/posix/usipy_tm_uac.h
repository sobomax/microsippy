#pragma once

#include <stdint.h>

#include "public/microsippy.h"

uint64_t usipy_tm_uac_mono_ms(void);
void usipy_tm_uac_sleep_until_ms(uint64_t);

int usipy_tm_uac_register_reply_auth(struct usipy_sip_tm *, size_t,
  const struct usipy_msg *, const struct usipy_str *, const struct usipy_str *,
  const struct usipy_str *, const struct usipy_sip_tm_extra_header *, size_t);
