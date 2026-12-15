#ifndef NSJAIL_UNOTIFY_SYSCALL_H
#define NSJAIL_UNOTIFY_SYSCALL_H

#include <linux/seccomp.h>

#include "unotify/record.h"

namespace unotify {

/*
 * Decode a notification into rec. tracee_pidfd (>= 0) pins the traced task so
 * that no read of /proc/<pid>/... or tracee memory can hit a recycled PID; -1
 * disables the pin (callers then rely on SECCOMP_IOCTL_NOTIF_ID_VALID before
 * and after the decode).
 */
void parseSyscall(struct seccomp_notif* req, SyscallRecord* rec, int tracee_pidfd = -1);

/*
 * Report the type of 'path' as resolved inside the jail root referenced by
 * root_fd (an O_PATH descriptor for /proc/<pid>/root). Symlinks are followed
 * but clamped to root_fd (RESOLVE_IN_ROOT), so an intermediate symlink inside
 * the jail cannot resolve outside it. Exposed for unit tests.
 */
Stat_Path_Type getStatInfoInJail(int root_fd, const std::string& path);

}  // namespace unotify

#endif /* NSJAIL_UNOTIFY_SYSCALL_H */
