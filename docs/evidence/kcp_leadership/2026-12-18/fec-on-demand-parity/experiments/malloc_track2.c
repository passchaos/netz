#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <malloc.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
static void* (*real_malloc)(size_t);
static void* (*real_calloc)(size_t,size_t);
static void* (*real_realloc)(void*,size_t);
static void (*real_free)(void*);
static size_t live=0, peak=0;
static size_t cur[32], pkb[32];
static unsigned long long allocs=0, frees=0;
static int inited=0;
static char bootbuf[1<<20];
static size_t bootoff=0;
static void init(void){ if(inited) return; inited=1; real_malloc=dlsym(RTLD_NEXT,"malloc"); real_calloc=dlsym(RTLD_NEXT,"calloc"); real_realloc=dlsym(RTLD_NEXT,"realloc"); real_free=dlsym(RTLD_NEXT,"free"); }
static void* boot(size_t n){ if(bootoff+n>sizeof(bootbuf)) return NULL; void*p=bootbuf+bootoff; bootoff+=n; return p; }
static int is_boot(void*p){ return (char*)p>=bootbuf && (char*)p<bootbuf+sizeof(bootbuf); }
static int idx(size_t n){ int i=0; while((1ULL<<i)<n && i<31) i++; return i; }
static void add(void*p,size_t n){ if(!p||is_boot(p)) return; size_t u=malloc_usable_size(p); int i=idx(u); live+=u; cur[i]+=u; if(cur[i]>pkb[i])pkb[i]=cur[i]; if(live>peak)peak=live; allocs++; }
static void sub(void*p){ if(!p||is_boot(p)) return; size_t u=malloc_usable_size(p); int i=idx(u); live-=u; cur[i]-=u; frees++; }
void* malloc(size_t n){ if(!inited){ if(!real_malloc){ void*p=boot(n); if(p) return p; } init(); } void*p=real_malloc(n); add(p,n); return p; }
void* calloc(size_t a,size_t b){ if(!inited) init(); void*p=real_calloc(a,b); add(p,a*b); return p; }
void* realloc(void*p,size_t n){ if(!inited) init(); if(p&&is_boot(p)){ void*q=real_malloc(n); return q; } size_t old=(p&&!is_boot(p))?malloc_usable_size(p):0; void*q=real_realloc(p,n); if(q){ size_t u=malloc_usable_size(q); if(!is_boot(q)){ if(old){int oi=idx(old); cur[oi]-=old; live-=old;} int ni=idx(u); live+=u; cur[ni]+=u; if(cur[ni]>pkb[ni])pkb[ni]=cur[ni]; if(live>peak)peak=live; allocs++; } } else if(n==0 && old){ sub(p); } return q; }
void free(void*p){ if(!inited) init(); if(!p||is_boot(p)) return; sub(p); real_free(p); }
__attribute__((destructor)) static void report(void){ fprintf(stderr,"MALLOC live=%zu peak=%zu allocs=%llu frees=%llu live_buckets:",live,peak,allocs,frees); for(int i=0;i<32;i++) if(cur[i]) fprintf(stderr," %d:%zu",i,cur[i]); fprintf(stderr," peak_buckets:"); for(int i=0;i<32;i++) if(pkb[i]) fprintf(stderr," %d:%zu",i,pkb[i]); fprintf(stderr,"\n"); }
