/*
 * The sandbox PID 1 relays loopback TCP streams to the host policy proxies.
 * No relay child shares the workload's PID namespace. The reaper launches
 * only the filtered workload and does not interpret network traffic.
 */
#define _GNU_SOURCE
#include "pid1-proxy.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CONNECTIONS 64
#define BUFFER_SIZE 16384
/* SIGCHLD wakes the loop; this only bounds the wait if no event arrives. */
#define REAP_INTERVAL_MS 1000
#define CONNECT_RETRY_INTERVAL_MS 25
#define CONNECT_TIMEOUT_MS 1000
/* With the table full, a connection idle this long is closed for a new client. */
#define IDLE_EVICT_MS 5000
/* Pause accepting after a resource failure instead of spinning on the backlog. */
#define ACCEPT_BACKOFF_MS 100

struct stream {
    unsigned char data[BUFFER_SIZE];
    size_t start;
    size_t end;
    bool eof;
    bool shutdown_sent;
};

struct connection {
    int fd[2]; /* accepted TCP client, host UNIX proxy */
    struct stream from[2];
    const char *path;
    int64_t next_connect_ms;
    int64_t connect_deadline_ms;
    int64_t last_active_ms;
};

static int open_listener(int family, unsigned short port) {
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int result;
    if (family == AF_INET6) {
        struct sockaddr_in6 addr = {
            .sin6_family = AF_INET6, .sin6_port = htons(port),
            .sin6_addr = IN6ADDR_LOOPBACK_INIT,
        };
        result = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    } else {
        struct sockaddr_in addr = {
            .sin_family = AF_INET, .sin_port = htons(port),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        result = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    }
    if (result == 0 && listen(fd, 128) == 0) return fd;
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

int pid1_proxy_open(struct pid1_proxy *proxy, const char *http, const char *socks) {
    const char *paths[] = {http, socks};
    const unsigned short ports[] = {3128, 1080};
    for (unsigned int i = 0; i < 2; i++) {
        struct sockaddr_un addr;
        if (paths[i][0] != '/' || strlen(paths[i]) >= sizeof(addr.sun_path)) {
            errno = EINVAL;
            return -1;
        }
        int fd = open_listener(AF_INET, ports[i]);
        if (fd < 0) return -1;
        proxy->paths[proxy->count] = paths[i];
        proxy->listeners[proxy->count++] = fd;

        fd = open_listener(AF_INET6, ports[i]);
        if (fd >= 0) {
            proxy->paths[proxy->count] = paths[i];
            proxy->listeners[proxy->count++] = fd;
        } else if (errno != EAFNOSUPPORT && errno != EPROTONOSUPPORT
                   && errno != EADDRNOTAVAIL) {
            return -1;
        }
    }
    return 0;
}

void pid1_proxy_close_listeners(const struct pid1_proxy *proxy) {
    for (unsigned int i = 0; i < proxy->count; i++) close(proxy->listeners[i]);
}

static void close_connection(struct connection *conn) {
    close(conn->fd[0]);
    if (conn->fd[1] >= 0) close(conn->fd[1]);
    conn->fd[0] = -1;
    conn->fd[1] = -1;
}

/* Returns 0, or the errno that kept the client from being accepted. */
static int accept_connection(int listener, const char *path,
                             struct connection *conn, int64_t now_ms) {
    int client = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client < 0) return errno;

    *conn = (struct connection){
        .fd = {client, -1}, .path = path, .last_active_ms = now_ms,
    };
    return 0;
}

static bool monotonic_ms(int64_t *out) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
        perror("apply-seccomp: clock_gettime(CLOCK_MONOTONIC)");
        return false;
    }
    *out = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    return true;
}

static void on_sigchld(int sig) {
    (void)sig;
}

static bool connect_upstream(struct connection *conn, int64_t now_ms) {
    int upstream = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (upstream < 0) return false;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    memcpy(addr.sun_path, conn->path, strlen(conn->path) + 1);
    if (connect(upstream, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        conn->fd[1] = upstream;
        return true;
    }

    int error = errno;
    close(upstream);
    /* A full UNIX listen queue yields EAGAIN. Keep the TCP client pending
     * and make a fresh attempt without blocking the other streams. */
    if (error != EAGAIN && error != EINTR) return false;
    conn->next_connect_ms = now_ms + CONNECT_RETRY_INTERVAL_MS;
    return true;
}

static bool advance_connection(struct connection *conn, int64_t now_ms, int *timeout) {
    if (!conn->connect_deadline_ms) {
        conn->connect_deadline_ms = now_ms + CONNECT_TIMEOUT_MS;
    }
    if (now_ms >= conn->connect_deadline_ms) return false;
    if (now_ms >= conn->next_connect_ms && !connect_upstream(conn, now_ms)) return false;
    if (conn->fd[1] >= 0) return true;

    int64_t wake_ms = conn->next_connect_ms < conn->connect_deadline_ms
        ? conn->next_connect_ms : conn->connect_deadline_ms;
    int64_t wait_ms = wake_ms - now_ms;
    if (wait_ms < *timeout) *timeout = (int)wait_ms;
    return true;
}

static bool transient_io(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static short interests(const struct connection *conn, unsigned int side) {
    const struct stream *incoming = &conn->from[side];
    const struct stream *outgoing = &conn->from[1 - side];
    short events = 0;
    if (!incoming->eof && incoming->start == incoming->end) events |= POLLIN;
    if (outgoing->start != outgoing->end) events |= POLLOUT;
    return events;
}

/* Return false once this connection must be closed. Preserve EOF in either
 * direction until its buffered bytes have been written to the peer. */
static bool transfer(struct connection *conn, unsigned int side, short events) {
    if (events & (POLLERR | POLLNVAL)) return false;
    struct stream *incoming = &conn->from[side];
    struct stream *outgoing = &conn->from[1 - side];
    if ((events & (POLLIN | POLLHUP)) && !incoming->eof
        && incoming->start == incoming->end) {
        ssize_t size = recv(conn->fd[side], incoming->data, sizeof(incoming->data), 0);
        if (size > 0) {
            incoming->start = 0;
            incoming->end = (size_t)size;
        } else if (size == 0) {
            incoming->eof = true;
        } else if (!transient_io()) {
            return false;
        }
    }
    if (events & POLLHUP) {
        /* The peer cannot receive, but its final response can still be
         * buffered here. Drain that direction before closing the relay. */
        outgoing->start = outgoing->end;
        outgoing->eof = true;
        outgoing->shutdown_sent = true;
    } else if ((events & POLLOUT) && outgoing->start != outgoing->end) {
        ssize_t size = send(conn->fd[side], outgoing->data + outgoing->start,
                            outgoing->end - outgoing->start, MSG_NOSIGNAL);
        if (size > 0) outgoing->start += (size_t)size;
        else if (size < 0 && !transient_io()) return false;
    }
    for (unsigned int i = 0; i < 2; i++) {
        struct stream *dir = &conn->from[i];
        if (dir->eof && dir->start == dir->end && !dir->shutdown_sent) {
            (void)shutdown(conn->fd[1 - i], SHUT_WR);
            dir->shutdown_sent = true;
        }
    }
    return !conn->from[0].shutdown_sent || !conn->from[1].shutdown_sent;
}

int pid1_proxy_reap(const struct pid1_proxy *proxy, pid_t worker) {
    static struct connection connections[MAX_CONNECTIONS];
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) < 0) {
        perror("apply-seccomp: getrlimit(RLIMIT_NOFILE)");
        return 1;
    }
    /* Each relay needs two descriptors in addition to listeners and stdio. */
    unsigned int reserved_fds = proxy->count + 3;
    if (limit.rlim_cur < reserved_fds + 2) {
        fputs("apply-seccomp: PID 1 proxy requires two available connection descriptors\n",
              stderr);
        return 1;
    }
    rlim_t available_connections = (limit.rlim_cur - reserved_fds) / 2;
    unsigned int capacity = available_connections < MAX_CONNECTIONS
        ? (unsigned int)available_connections : MAX_CONNECTIONS;
    unsigned int next_listener = 0;
    int64_t accept_resume_ms = 0;
    for (unsigned int i = 0; i < capacity; i++) connections[i].fd[0] = -1;

    /* The caller forked the worker before this point, so the blocked signal is
     * not inherited by the workload. ppoll unblocks it atomically, which means
     * a worker exit is never missed between waitpid and the wait. */
    sigset_t chld, orig;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    struct sigaction sa = {.sa_handler = on_sigchld};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGCHLD, &sa, NULL) < 0
        || sigprocmask(SIG_BLOCK, &chld, &orig) < 0) {
        perror("apply-seccomp: SIGCHLD setup");
        return 1;
    }

    for (;;) {
        int status;
        pid_t child;
        do {
            child = waitpid(-1, &status, WNOHANG);
            if (child == worker) {
                if (WIFEXITED(status)) return WEXITSTATUS(status);
                return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
            }
        } while (child > 0 || (child < 0 && errno == EINTR));
        if (child < 0) return 1;

        int64_t now_ms;
        if (!monotonic_ms(&now_ms)) return 1;
        int timeout = REAP_INTERVAL_MS;
        int free_slot = -1;
        int evict_slot = -1;
        struct pollfd fds[4 + 2 * MAX_CONNECTIONS];
        struct endpoint {
            struct connection *conn;
            unsigned int side;
        } endpoints[2 * MAX_CONNECTIONS];
        unsigned int fd_count = 0;
        for (unsigned int i = 0; i < capacity; i++) {
            struct connection *conn = &connections[i];
            if (conn->fd[0] < 0) {
                free_slot = (int)i;
                continue;
            }
            if (conn->fd[1] < 0) {
                if (!advance_connection(conn, now_ms, &timeout)) {
                    close_connection(conn);
                    free_slot = (int)i;
                    continue;
                }
            }
            if (evict_slot < 0
                || conn->last_active_ms < connections[evict_slot].last_active_ms) {
                evict_slot = (int)i;
            }
            if (conn->fd[1] < 0) continue;
            for (unsigned int side = 0; side < 2; side++) {
                short events = interests(conn, side);
                if (!events) continue;
                endpoints[fd_count] = (struct endpoint){.conn = conn, .side = side};
                fds[fd_count++] = (struct pollfd){
                    .fd = conn->fd[side], .events = events,
                };
            }
        }
        unsigned int connection_fd_count = fd_count;

        /* A full table admits a new client by closing its longest-idle
         * connection, once that one has been idle long enough. */
        int64_t evict_stamp = 0;
        if (free_slot >= 0) {
            evict_slot = -1;
        } else if (evict_slot >= 0) {
            evict_stamp = connections[evict_slot].last_active_ms;
            int64_t idle_ms = now_ms - evict_stamp;
            if (idle_ms < IDLE_EVICT_MS) {
                int64_t wait_ms = IDLE_EVICT_MS - idle_ms;
                if (wait_ms < timeout) timeout = (int)wait_ms;
                evict_slot = -1;
            }
        }
        bool accepting = free_slot >= 0 || evict_slot >= 0;
        if (accepting && now_ms < accept_resume_ms) {
            int64_t wait_ms = accept_resume_ms - now_ms;
            if (wait_ms < timeout) timeout = (int)wait_ms;
            accepting = false;
        }
        if (accepting) {
            for (unsigned int i = 0; i < proxy->count; i++) {
                fds[fd_count++] = (struct pollfd){.fd = proxy->listeners[i], .events = POLLIN};
            }
        }

        /* SIGCHLD ends the wait at once; the timeout is only a fallback. */
        if (timeout < 0) timeout = 0;
        struct timespec wait = {
            .tv_sec = timeout / 1000, .tv_nsec = (long)(timeout % 1000) * 1000000L,
        };
        if (ppoll(fds, fd_count, &wait, &orig) < 0) {
            if (errno == EINTR) continue;
            return 1;
        }

        int64_t ready_ms = now_ms;
        if (!monotonic_ms(&ready_ms)) return 1;
        for (unsigned int i = 0; i < connection_fd_count; i++) {
            struct connection *conn = endpoints[i].conn;
            short ready = fds[i].revents;
            if (conn->fd[0] < 0 || !ready) continue;
            conn->last_active_ms = ready_ms;
            if (!transfer(conn, endpoints[i].side, ready)) close_connection(conn);
        }
        if (!accepting) continue;
        for (unsigned int i = 0; i < proxy->count; i++) {
            unsigned int index = (next_listener + i) % proxy->count;
            if (!(fds[connection_fd_count + index].revents & POLLIN)) continue;
            int slot = free_slot;
            if (slot < 0) {
                /* Skip it if the idle one moved data in this round. */
                struct connection *victim = &connections[evict_slot];
                if (victim->fd[0] >= 0 && victim->last_active_ms != evict_stamp) break;
                if (victim->fd[0] >= 0) close_connection(victim);
                slot = evict_slot;
            }
            int error = accept_connection(proxy->listeners[index], proxy->paths[index],
                                          &connections[slot], ready_ms);
            if (error == EMFILE || error == ENFILE || error == ENOBUFS
                || error == ENOMEM) {
                accept_resume_ms = ready_ms + ACCEPT_BACKOFF_MS;
            }
            next_listener = (index + 1) % proxy->count;
            break;
        }
    }
}
