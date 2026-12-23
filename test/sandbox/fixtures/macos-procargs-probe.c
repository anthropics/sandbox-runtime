/*
 * Probe for KERN_PROCARGS2. Prints a one-line classification and never
 * the bytes it read. Built by macos-procargs.test.ts; not an Apple binary,
 * so the kernel does not withhold its arguments.
 *
 *   probe target <marker>                 own process group, then sleep
 *   probe child <token> <fd>              signal the parent, then sleep
 *   probe run <pid> <host> <marker> <bytes>
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* eperm, read, missing, or err<n>. needle is a marker, not a secret. */
static const char *classify(pid_t pid, const char *needle, size_t nbytes) {
  int mib[3];
  char *buf;
  size_t size;
  size_t needle_len;
  size_t i;
  int found;

  mib[0] = CTL_KERN;
  mib[1] = KERN_PROCARGS2;
  mib[2] = (int)pid;
  buf = malloc(nbytes);
  if (buf == NULL) {
    return "nomem";
  }
  size = nbytes;
  if (sysctl(mib, 3, buf, &size, NULL, 0) != 0) {
    int err = errno;
    static char text[16];
    free(buf);
    if (err == EPERM) {
      return "eperm";
    }
    snprintf(text, sizeof(text), "err%d", err);
    return text;
  }
  needle_len = strlen(needle);
  found = 0;
  if (needle_len > 0 && needle_len <= size) {
    for (i = 0; i + needle_len <= size; i++) {
      if (memcmp(buf + i, needle, needle_len) == 0) {
        found = 1;
        break;
      }
    }
  }
  free(buf);
  return found ? "read" : "missing";
}

/* Sleep until killed. marker stays in argv for the parent to find. */
static int sleep_until_killed(void) {
  for (;;) {
    sleep(60);
  }
}

int main(int argc, char **argv) {
  pid_t target;
  pid_t host;
  pid_t child;
  pid_t pgid;
  const char *marker;
  size_t nbytes;
  const char *before;
  const char *after;
  int joined;

  if (argc == 3 && strcmp(argv[1], "target") == 0) {
    if (setpgid(0, 0) != 0) {
      return 1;
    }
    if (write(STDOUT_FILENO, "ready\n", 6) != 6) {
      return 1;
    }
    return sleep_until_killed();
  }
  if (argc == 4 && strcmp(argv[1], "child") == 0) {
    int ready_fd = atoi(argv[3]);
    if (write(ready_fd, "1", 1) != 1) {
      fprintf(stderr, "child write: %s\n", strerror(errno));
      return 1;
    }
    return sleep_until_killed();
  }
  if (argc != 6 || strcmp(argv[1], "run") != 0) {
    fprintf(stderr, "usage: %s run <pid> <host> <marker> <bytes>\n", argv[0]);
    return 2;
  }

  target = (pid_t)atoi(argv[2]);
  host = (pid_t)atoi(argv[3]);
  marker = argv[4];
  nbytes = (size_t)strtoul(argv[5], NULL, 10);

  int fds[2];
  char ready;
  if (pipe(fds) != 0) {
    return 1;
  }
  child = fork();
  if (child < 0) {
    return 1;
  }
  if (child == 0) {
    char ready_fd[16];
    snprintf(ready_fd, sizeof(ready_fd), "%d", fds[1]);
    close(fds[0]);
    execl(
        argv[0],
        argv[0],
        "child",
        "child-token",
        ready_fd,
        (char *)NULL);
    fprintf(stderr, "execl: %s\n", strerror(errno));
    _exit(1);
  }
  close(fds[1]);

  ssize_t ready_n = read(fds[0], &ready, 1);
  int ready_err = errno;
  before = classify(target, marker, nbytes);
  pgid = getpgid(target);
  joined = pgid > 0 && setpgid(0, pgid) == 0;
  after = classify(target, marker, nbytes);
  if (ready_n != 1) {
    int status = 0;
    int waited = waitpid(child, &status, WNOHANG);
    fprintf(
        stderr,
        "child ready: n=%zd err=%d waited=%d status=%d\n",
        ready_n,
        ready_err,
        waited,
        status);
    kill(child, SIGKILL);
    return 1;
  }

  printf(
      "{\"before\":\"%s\",\"after\":\"%s\",\"joined\":%s,"
      "\"self\":\"%s\",\"child\":\"%s\",\"host\":\"%s\"}\n",
      before,
      after,
      joined ? "true" : "false",
      classify(getpid(), marker, nbytes),
      classify(child, "child-token", nbytes),
      classify(host, marker, nbytes));
  kill(child, SIGKILL);
  return 0;
}
