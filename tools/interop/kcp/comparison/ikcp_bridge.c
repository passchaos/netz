/* Same pinned ikcp engine, with benchmark-only timing and ACK policy adapters. */
#include "../reference/ikcp.h"
#include <stdint.h>
#include <stdlib.h>

typedef int (*output_fn)(void *, const uint8_t *, size_t);
struct peer { ikcpcb *kcp; output_fn output; void *context; uint32_t threshold, delay, due; int has_due; };
static int emit(const char *data, int len, ikcpcb *kcp, void *user) {
    struct peer *p = user; (void)kcp;
    return p->output(p->context, (const uint8_t *)data, (size_t)len);
}
void *netz_kcp_ref_create(uint32_t conv, uint32_t threshold, uint32_t delay, output_fn output, void *context) {
    struct peer *p = calloc(1, sizeof(*p)); if (!p) return NULL;
    p->kcp = ikcp_create(conv, p); if (!p->kcp) { free(p); return NULL; }
    p->threshold = threshold; p->delay = delay; p->output = output; p->context = context;
    ikcp_setoutput(p->kcp, emit); ikcp_setmtu(p->kcp, 1280); ikcp_wndsize(p->kcp, 256, 256);
    ikcp_nodelay(p->kcp, 1, 10, 2, 1); p->kcp->stream = 1;
    return p;
}
void netz_kcp_ref_destroy(void *p) { struct peer *q = p; ikcp_release(q->kcp); free(q); }
void netz_kcp_ref_flush(void *p) { struct peer *q = p; ikcp_flush(q->kcp); if (q->kcp->ackcount == 0) q->has_due = 0; }
int netz_kcp_ref_input(void *p, const uint8_t *data, long len, uint32_t now) {
    struct peer *q = p; q->kcp->current = now;
    int rc = ikcp_input(q->kcp, (const char *)data, len); if (rc != 0) return rc;
    if (q->kcp->ackcount) {
        if (q->threshold && q->kcp->ackcount >= q->threshold) netz_kcp_ref_flush(p);
        else if (q->delay && !q->has_due) { q->has_due = 1; q->due = now + q->delay; }
    }
    return 0;
}
void netz_kcp_ref_update(void *p, uint32_t now) {
    struct peer *q = p; ikcp_update(q->kcp, now);
    if (!q->kcp->ackcount) q->has_due = 0;
    else if (q->has_due && (int32_t)(now - q->due) >= 0) netz_kcp_ref_flush(p);
}
uint32_t netz_kcp_ref_check(void *p, uint32_t now) {
    struct peer *q = p; uint32_t next = ikcp_check(q->kcp, now);
    if (q->has_due) { if ((int32_t)(now - q->due) >= 0) return now; if ((int32_t)(q->due - next) < 0) next = q->due; }
    return next;
}
int netz_kcp_ref_send(void *p, const uint8_t *data, int len) { return ikcp_send(((struct peer *)p)->kcp, (const char *)data, len); }
int netz_kcp_ref_recv(void *p, uint8_t *data, int len) { return ikcp_recv(((struct peer *)p)->kcp, (char *)data, len); }
int netz_kcp_ref_peek(void *p) { return ikcp_peeksize(((struct peer *)p)->kcp); }
uint32_t netz_kcp_ref_pending(void *p) { return (uint32_t)ikcp_waitsnd(((struct peer *)p)->kcp); }
uint32_t netz_kcp_ref_acks(void *p) { return ((struct peer *)p)->kcp->ackcount; }
uint32_t netz_kcp_ref_timeouts(void *p) { return ((struct peer *)p)->kcp->xmit; }
