#include "reference/ikcp.h"
#include <stdint.h>
#include <stdlib.h>

typedef int (*netz_output_fn)(void *, const uint8_t *, size_t);
struct netz_peer { ikcpcb *kcp; netz_output_fn output; void *context; };
static int emit(const char *data, int length, ikcpcb *kcp, void *user) {
    struct netz_peer *peer = user;
    (void)kcp;
    return peer->output(peer->context, (const uint8_t *)data, (size_t)length);
}
void *netz_ikcp_create(uint32_t conv, int fast, int stream, netz_output_fn output, void *context) {
    struct netz_peer *peer = calloc(1, sizeof(*peer));
    if (!peer) return NULL;
    peer->kcp = ikcp_create(conv, peer);
    if (!peer->kcp) { free(peer); return NULL; }
    peer->output = output;
    peer->context = context;
    ikcp_setoutput(peer->kcp, emit);
    ikcp_setmtu(peer->kcp, 200);
    ikcp_wndsize(peer->kcp, 32, 128);
    ikcp_nodelay(peer->kcp, fast ? 1 : 0, fast ? 10 : 100, fast ? 2 : 0, fast ? 1 : 0);
    peer->kcp->stream = stream;
    return peer;
}
void netz_ikcp_destroy(void *p) { struct netz_peer *peer = p; ikcp_release(peer->kcp); free(peer); }
int netz_ikcp_send(void *p, const uint8_t *data, int len) { return ikcp_send(((struct netz_peer *)p)->kcp, (const char *)data, len); }
int netz_ikcp_input(void *p, const uint8_t *data, long len) { return ikcp_input(((struct netz_peer *)p)->kcp, (const char *)data, len); }
int netz_ikcp_recv(void *p, uint8_t *data, int len) { return ikcp_recv(((struct netz_peer *)p)->kcp, (char *)data, len); }
int netz_ikcp_pending(void *p) { return ikcp_waitsnd(((struct netz_peer *)p)->kcp); }
void netz_ikcp_update(void *p, uint32_t now) { ikcp_update(((struct netz_peer *)p)->kcp, now); }
/* Seed an empty test peer so both send directions exercise serial wrap. */
void netz_ikcp_seed_sequence(void *p, uint32_t sequence) {
    ikcpcb *kcp = ((struct netz_peer *)p)->kcp;
    kcp->snd_una = sequence;
    kcp->snd_nxt = sequence;
    kcp->rcv_nxt = sequence;
}
