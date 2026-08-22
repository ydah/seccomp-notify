#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#endif

static void send_fd(int socket, int fd) {
  char byte = 0, control[CMSG_SPACE(sizeof(fd))];
  struct iovec iov = {.iov_base = &byte, .iov_len = 1};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS; cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
  *(int *)CMSG_DATA(cmsg) = fd;
  if (sendmsg(socket, &msg, 0) < 0) perror("sendmsg"), exit(1);
}

static int recv_fd(int socket) {
  char byte, control[CMSG_SPACE(sizeof(int))];
  struct iovec iov = {.iov_base = &byte, .iov_len = 1};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
  if (recvmsg(socket, &msg, 0) < 0) perror("recvmsg"), exit(1);
  return *(int *)CMSG_DATA(CMSG_FIRSTHDR(&msg));
}

int main(int argc, char **argv) {
  int sockets[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
  pid_t pid = fork();
  if (pid == 0) {
    struct sock_filter ins[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {.len = sizeof(ins) / sizeof(ins[0]), .filter = ins};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int listener = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    send_fd(sockets[1], listener);
    int fd = syscall(SYS_openat, AT_FDCWD, "/dev/null", 0);
    return (argc > 1 && argv[1][0] == 'c') ? (fd < 0) : !(fd < 0 && errno == EPERM);
  }
  int listener = recv_fd(sockets[0]);
  struct seccomp_notif req = {0}; struct seccomp_notif_resp resp = {0};
  ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &req); resp.id = req.id;
  if (argc > 1 && argv[1][0] == 'c') resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE; else resp.error = -EPERM;
  ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
  int status; waitpid(pid, &status, 0); return WEXITSTATUS(status);
}
