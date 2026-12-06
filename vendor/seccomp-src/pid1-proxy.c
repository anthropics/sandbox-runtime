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
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_CONNECTIONS 64
#define BUFFER_SIZE 16384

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
    bool connecting;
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
    close(conn->fd[1]);
    conn->fd[0] = -1;
}

static void accept_connection(int listener, const char *path,
                              struct connection *conn) {
    int client = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client < 0) return;

    int upstream = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (upstream < 0) {
        close(client);
        return;
    }
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int status = connect(upstream, (struct sockaddr *)&addr, sizeof(addr));
    if (status < 0 && errno != EINPROGRESS) {
        close(client);
        close(upstream);
        return;
    }
    *conn = (struct connection){.fd = {client, upstream}, .connecting = status < 0};
}

static bool transient_io(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static short interests(const struct connection *conn, unsigned int side) {
    if (conn->connecting) return side == 1 ? POLLOUT : 0;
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
    if (conn->connecting) {
        if (side == 0 || !events) return true;
        int error;
        socklen_t len = sizeof(error);
        if (getsockopt(conn->fd[1], SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error)
            return false;
        conn->connecting = false;
    }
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
    unsigned int next_listener = 0;
    for (unsigned int i = 0; i < MAX_CONNECTIONS; i++) connections[i].fd[0] = -1;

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

        int free_slot = -1;
        struct pollfd fds[4 + 2 * MAX_CONNECTIONS];
        for (unsigned int i = 0; i < MAX_CONNECTIONS; i++) {
            struct connection *conn = &connections[i];
            if (conn->fd[0] < 0) free_slot = (int)i;
            for (unsigned int side = 0; side < 2; side++) {
                short events = conn->fd[0] < 0 ? 0 : interests(conn, side);
                fds[proxy->count + 2 * i + side] = (struct pollfd){
                    .fd = events ? conn->fd[side] : -1, .events = events,
                };
            }
        }
        for (unsigned int i = 0; i < proxy->count; i++) {
            fds[i] = (struct pollfd){
                .fd = free_slot >= 0 ? proxy->listeners[i] : -1, .events = POLLIN,
            };
        }

        /* Bound the exit-status delay even when there is no socket activity. */
        if (poll(fds, proxy->count + 2 * MAX_CONNECTIONS, 100) < 0) {
            if (errno == EINTR) continue;
            return 1;
        }

        for (unsigned int i = 0; i < MAX_CONNECTIONS; i++) {
            struct connection *conn = &connections[i];
            for (unsigned int side = 0; conn->fd[0] >= 0 && side < 2; side++) {
                short ready = fds[proxy->count + 2 * i + side].revents;
                if (ready && !transfer(conn, side, ready)) close_connection(conn);
            }
        }
        if (free_slot >= 0) {
            for (unsigned int i = 0; i < proxy->count; i++) {
                unsigned int index = (next_listener + i) % proxy->count;
                if (fds[index].revents & POLLIN) {
                    accept_connection(proxy->listeners[index], proxy->paths[index],
                                      &connections[free_slot]);
                    next_listener = (index + 1) % proxy->count;
                    break;
                }
            }
        }
    }
}
