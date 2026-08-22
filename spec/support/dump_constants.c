#define _GNU_SOURCE
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

int main(void) {
  printf("NOTIF_RECV=%lu\n", (unsigned long)SECCOMP_IOCTL_NOTIF_RECV);
  printf("NOTIF_SEND=%lu\n", (unsigned long)SECCOMP_IOCTL_NOTIF_SEND);
  printf("ID_VALID=%lu\n", (unsigned long)SECCOMP_IOCTL_NOTIF_ID_VALID);
  printf("ADDFD=%lu\n", (unsigned long)SECCOMP_IOCTL_NOTIF_ADDFD);
  printf("sizeof_notif=%zu\n", sizeof(struct seccomp_notif));
  printf("sizeof_resp=%zu\n", sizeof(struct seccomp_notif_resp));
  printf("sizeof_addfd=%zu\n", sizeof(struct seccomp_notif_addfd));
  printf("off_notif_pid=%zu\n", offsetof(struct seccomp_notif, pid));
  printf("off_notif_data=%zu\n", offsetof(struct seccomp_notif, data));
  printf("off_data_args=%zu\n", offsetof(struct seccomp_data, args));
  printf("SYS_seccomp=%d\n", SYS_seccomp);
}
