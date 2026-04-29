#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include "slirp/libslirp.h"

__AFL_FUZZ_INIT();

/*
 * send_packet returns long in libslirp 4.7.0 — the number of bytes
 * sent, or -1 on error. We return len to indicate success.
 */
static long send_packet(const void *buf, size_t len, void *opaque) {
    (void)buf; (void)opaque;
    return (long)len;
}

static void guest_error(const char *msg, void *opaque) {
    (void)msg; (void)opaque;
}

static int64_t clock_get_ns(void *opaque) {
    (void)opaque;
    return 0;
}

/*
 * timer_new must return void* — a handle representing the created timer.
 * We return NULL since we're not implementing real timers.
 * libslirp will pass this NULL back to timer_mod/timer_free which
 * we also stub out, so NULL is safe here.
 */
static void *timer_new(SlirpTimerCb cb, void *cb_opaque, void *opaque) {
    (void)cb; (void)cb_opaque; (void)opaque;
    return NULL;
}

static void timer_free(void *timer, void *opaque) {
    (void)timer; (void)opaque;
}

static void timer_mod(void *timer, int64_t expire_timer, void *opaque) {
    (void)timer; (void)expire_timer; (void)opaque;
}

static void register_poll_fd(int fd, void *opaque) {
    (void)fd; (void)opaque;
}

static void unregister_poll_fd(int fd, void *opaque) {
    (void)fd; (void)opaque;
}

static void notify(void *opaque) {
    (void)opaque;
}

int main(void) {
    SlirpConfig cfg = {
        .version        = 4,
        .restricted     = true,
        .in_enabled     = true,
        .vnetwork       = { .s_addr = 0x0a000200 },
        .vnetmask       = { .s_addr = 0xffffff00 },
        .vhost          = { .s_addr = 0x0a000202 },
        .vdhcp_start    = { .s_addr = 0x0a00020f },
    };

    SlirpCb callbacks = {
        .send_packet        = send_packet,
        .guest_error        = guest_error,
        .clock_get_ns       = clock_get_ns,
        .timer_new          = timer_new,
        .timer_free         = timer_free,
        .timer_mod          = timer_mod,
        .register_poll_fd   = register_poll_fd,
        .unregister_poll_fd = unregister_poll_fd,
        .notify             = notify,
    };

    Slirp *slirp = slirp_new(&cfg, &callbacks, NULL);
    if (!slirp) {
        fprintf(stderr, "Failed to initialise libslirp\n");
        return 1;
    }

    uint8_t *buf = __AFL_FUZZ_TESTCASE_BUF;

    while (__AFL_LOOP(10000)) {
        int len = __AFL_FUZZ_TESTCASE_LEN;
        if (len < 14) continue;
        slirp_input(slirp, buf, len);
    }

    slirp_cleanup(slirp);
    return 0;
}
