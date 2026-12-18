#ifndef SRT_PID1_PROXY_H
#define SRT_PID1_PROXY_H

#include <sys/types.h>

/* The reaper owns these listeners. Never pass them to the workload. */
struct pid1_proxy {
    int listeners[4];
    const char *paths[4];
    unsigned int count;
};

int pid1_proxy_open(struct pid1_proxy *proxy, const char *http, const char *socks);
void pid1_proxy_close_listeners(const struct pid1_proxy *proxy);
int pid1_proxy_reap(const struct pid1_proxy *proxy, pid_t worker);

#endif
