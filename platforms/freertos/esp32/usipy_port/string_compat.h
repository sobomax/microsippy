#pragma once

#include <stddef.h>
#include <string.h>

/* newlib's <string.h> already declares memmem; keep the platform's
 * port header in the same shape as the others' */
void *memmem(const void *, size_t, const void *, size_t);
