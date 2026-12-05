/*
 * Test-only LD_PRELOAD allocator for the stage-1 RSS hard-limit check.
 *
 * This is not part of the product. The stage-1 capture process checks
 * /proc/self/status VmRSS once per second and must stop with a clear error when
 * it exceeds 512 MiB. A clean capture never allocates that much, and the app
 * intentionally exposes no "pretend to use memory" switch, so the test injects
 * a resident 600 MiB mapping before main() runs. The real guard, the real error
 * path and the real metadata finalisation are exercised unchanged.
 *
 * Build in CI only:
 *   cc -shared -fPIC -O2 -o rss_pressure.so tests/e2e/rss_pressure.c
 */

#define _GNU_SOURCE
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define PRESSURED_BYTES (600UL * 1024UL * 1024UL)

__attribute__((constructor))
static void inflate_rss(void) {
    if (getenv("NSMBIT_RSS_PRESSURE") == NULL) {
        return;
    }
    void *region = mmap(NULL, PRESSURED_BYTES, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (region == MAP_FAILED) {
        return;
    }
    memset(region, 0xA5, PRESSURED_BYTES);
}
