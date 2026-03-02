/*
 * Mini-IKE-TB — Message helpers + hex dump
 */

#include "protocol.h"

#include <stdio.h>

void hex_dump(const char *label, const uint8_t *data, size_t len)
{
    printf("  %-22s: ", label);
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    putchar('\n');
}
