// One native owner decision per invocation. Public arguments mirror the Rust
// authority's WASM commands. Only its public reply can reach the daemon.
#import "owner-panel.h"
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <sys/acl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef BUNKER_AUTHORITY_SHA256
#error "A pinned sibling authority is required"
#endif

enum { PhraseLimit = 1024, ReplyLimit = 2 * 8192 };

static bool lowerHex(const char *s, size_t n) {
    return n && !(n % 2) && strspn(s, "0123456789abcdef") == n;
}

// The recovery kit is shown and typed at the person's own terminal, by the
// authority itself. No window takes part and nothing of it passes through here.
static bool kitRequest(const char *command) {
    return !strcmp(command, "kit-make") || !strcmp(command, "kit-check") || !strcmp(command, "kit-restore");
}

static bool validRequest(int argc, char **argv) {
    if (argc != 3 && argc != 7) return false;
    NSString *vault = [NSString stringWithUTF8String:argv[2]];
    if (![vault isAbsolutePath] || strlen(argv[2]) >= PATH_MAX ||
        [vault rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound ||
        [vault rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location != NSNotFound)
        return false;
    if (argc == 3)
        return !strcmp(argv[1], "init") || !strcmp(argv[1], "public-key") || kitRequest(argv[1]);
    bool release = !strcmp(argv[1], "approve-wasm");
    if (!release && strcmp(argv[1], "activate-wasm")) return false;
    for (int i = 3; i <= 5; i++)
        if (strlen(argv[i]) != 64 || !lowerHex(argv[i], 64)) return false;
    size_t n = strlen(argv[6]);
    return n <= 2 * (release ? 8192 : 12288) && lowerHex(argv[6], n);
}

static bool emptyACL(int fd) {
    errno = 0;
    acl_t list = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!list) return errno == ENOENT;
    acl_t empty = acl_init(0);
    bool ok = empty && acl_size(empty) > 0 && acl_size(list) == acl_size(empty);
    if (empty) acl_free(empty);
    acl_free(list);
    return ok;
}

static bool privateDirectory(NSString *dir) {
    int fd = open(dir.fileSystemRepresentation, O_DIRECTORY | O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat s;
    bool ok = !fstat(fd, &s) && s.st_uid == geteuid() && (s.st_mode & 07777) == 0700 && emptyACL(fd);
    close(fd);
    while (ok && ![dir isEqualToString:@"/"]) {
        dir = dir.stringByDeletingLastPathComponent;
        ok = !lstat(dir.fileSystemRepresentation, &s) && S_ISDIR(s.st_mode) &&
             (s.st_uid == geteuid() || s.st_uid == 0) &&
             (!(s.st_mode & 0022) || (s.st_uid == 0 && (s.st_mode & S_ISVTX)));
    }
    return ok;
}

// The signed Mac build supplies the SHA-256 after signing the authority.
// The same local account and administrator are trusted during launch.
static bool verifiedSibling(const char *path) {
    struct stat before, after;
    int fd = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return false;
    bool ok = !fstat(fd, &before) && S_ISREG(before.st_mode) && before.st_nlink == 1 &&
              before.st_uid == geteuid() && (before.st_mode & 07777) == 0700 &&
              before.st_size > 0 && before.st_size <= (128 << 20) && emptyACL(fd);
    CC_SHA256_CTX hash;
    CC_SHA256_Init(&hash);
    unsigned char chunk[65536], digest[CC_SHA256_DIGEST_LENGTH];
    off_t readCount = 0;
    while (ok && readCount < before.st_size) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        ok = n > 0;
        if (ok) {
            CC_SHA256_Update(&hash, chunk, (CC_LONG)n);
            readCount += n;
        }
    }
    CC_SHA256_Final(digest, &hash);
    char hex[2 * CC_SHA256_DIGEST_LENGTH + 1];
    for (size_t i = 0; i < sizeof digest; ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    ok = ok && readCount == before.st_size && !strcmp(hex, BUNKER_AUTHORITY_SHA256) &&
         !lstat(path, &after) && before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
         before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec &&
         before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec;
    close(fd);
    return ok;
}

// A new folder is an explicit part of the native decision. Never adopt a
// folder that appeared while the prompt was open, or follow a replaced path.
static bool createOwnerDirectory(const char *file) {
    NSString *vault = [NSString stringWithUTF8String:file];
    if (![vault.lastPathComponent isEqualToString:@"owner.vault"]) return false;
    NSString *dir = vault.stringByDeletingLastPathComponent;
    NSString *parent = dir.stringByDeletingLastPathComponent;
    NSString *leaf = dir.lastPathComponent;
    if (!leaf.length || [leaf isEqualToString:@"."] || [leaf isEqualToString:@".."]) return false;
    int fd = open(parent.fileSystemRepresentation, O_DIRECTORY | O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat s;
    bool ok = !fstat(fd, &s) && s.st_uid == geteuid() && !(s.st_mode & 07022) &&
              !mkdirat(fd, leaf.fileSystemRepresentation, 0700) && privateDirectory(dir);
    close(fd);
    return ok;
}

static size_t readPhrase(NSSecureTextField *field, unsigned char *dst) {
    NSString *value = field.stringValue;
    NSUInteger n = 0;
    if (![value getBytes:dst maxLength:PhraseLimit usedLength:&n encoding:NSUTF8StringEncoding
                 options:0 range:NSMakeRange(0, value.length) remainingRange:NULL] ||
        n != [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding] ||
        n < 16 || memchr(dst, '\n', n) || memchr(dst, '\r', n) || memchr(dst, 0, n) ||
        ![value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].length)
        return 0;
    return n;
}

static size_t prompt(char **argv, unsigned char *bytes) {
    bool create = !strcmp(argv[1], "init");
    OwnerPanel *panel = [[OwnerPanel alloc] initWithRequest:argv];
    if (!panel) return 0;
    NSSecureTextField *phrase = panel.phrase;
    NSSecureTextField *repeat = panel.repeat;

    pid_t parent = getppid();
    uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 90 * NSEC_PER_SEC;
    NSTimer *timer = [NSTimer timerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *t) {
        if (getppid() != parent || clock_gettime_nsec_np(CLOCK_MONOTONIC) >= end) {
            [t invalidate];
            [NSApp abortModal];
        }
    }];
    [NSRunLoop.currentRunLoop addTimer:timer forMode:NSModalPanelRunLoopMode];
    size_t n = 0;
    while (getppid() == parent && clock_gettime_nsec_np(CLOCK_MONOTONIC) < end) {
        NSModalResponse choice = [NSApp runModalForWindow:panel];
        [panel makeFirstResponder:nil];
        bool confirm = choice == NSModalResponseOK && getppid() == parent &&
                       clock_gettime_nsec_np(CLOCK_MONOTONIC) < end;
        if (confirm) {
            n = readPhrase(phrase, bytes);
            if (n && create) {
                unsigned char other[PhraseLimit];
                if (readPhrase(repeat, other) != n || memcmp(bytes, other, n)) n = 0;
                memset_s(other, sizeof other, 0, sizeof other);
            }
        }
        phrase.stringValue = @"";
        repeat.stringValue = @"";
        if (!confirm || n) break;
        memset_s(bytes, PhraseLimit, 0, PhraseLimit);
        [panel showInvalidPhrase];
    }
    [timer invalidate];
    [panel orderOut:nil];
    return n;
}

// Never pass a password through the process environment, arguments, or
// Foundation process buffers. The Rust side requires one anonymous pipe
// containing a single LF-terminated phrase followed immediately by EOF.
static pid_t startAuthority(const char *path, char **argv, int input, int output) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    if (posix_spawnattr_init(&attrs)) return -1;
    if (posix_spawn_file_actions_init(&actions)) {
        posix_spawnattr_destroy(&attrs);
        return -1;
    }
    pid_t child = -1;
    char *env[] = { NULL };
    argv[0] = (char *)path;
    if (!posix_spawnattr_setflags(&attrs, POSIX_SPAWN_CLOEXEC_DEFAULT) &&
        !posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) &&
        !posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) &&
        !posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) &&
        posix_spawn(&child, path, &actions, &attrs, argv, env))
        child = -1;
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attrs);
    return child;
}

static int invoke(const char *path, char **argv, unsigned char *phrase, size_t n) {
    int input[2], output[2];
    if (pipe(input)) return 1;
    if (pipe(output)) {
        close(input[0]);
        close(input[1]);
        return 1;
    }
    pid_t child = startAuthority(path, argv, input[0], output[1]);
    close(input[0]);
    close(output[1]);
    phrase[n++] = '\n';
    bool ok = child > 0 && write(input[1], phrase, n) == (ssize_t)n;
    memset_s(phrase, PhraseLimit + 1, 0, PhraseLimit + 1);
    close(input[1]);
    char reply[ReplyLimit + 2] = {0};
    size_t used = 0;
    bool exited = false, eof = false;
    uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 15 * NSEC_PER_SEC;
    if (fcntl(output[0], F_SETFL, O_NONBLOCK)) ok = false;
    while (ok && (!exited || !eof) && clock_gettime_nsec_np(CLOCK_MONOTONIC) < end) {
        ssize_t got = read(output[0], reply + used, sizeof reply - used);
        if (got > 0) used += (size_t)got;
        if (used == sizeof reply || (got < 0 && errno != EAGAIN && errno != EINTR)) break;
        eof = got == 0;
        if (!exited) {
            int status;
            pid_t done = waitpid(child, &status, WNOHANG);
            if (done == child) {
                exited = true;
                ok = WIFEXITED(status) && !WEXITSTATUS(status);
            } else if (done < 0 && errno != EINTR) break;
        }
        if (!exited || !eof) usleep(10000);
    }
    close(output[0]);
    if (child > 0 && !exited) {
        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    if (!ok || !exited || !eof || used < 3 || used > ReplyLimit + 1 ||
        reply[used - 1] != '\n' || !lowerHex(reply, used - 1)) return 1;
    if ((!strcmp(argv[1], "init") || !strcmp(argv[1], "public-key")) && used != 65) return 1;
    if (!strcmp(argv[1], "activate-wasm") && used > 2049) return 1;
    return write(STDOUT_FILENO, reply, used) == (ssize_t)used ? 0 : 1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        struct rlimit zero = {0, 0};
        bool fresh = argc == 3 && !strcmp(argv[1], "init-new");
        if (fresh) argv[1] = "init";
        if (setrlimit(RLIMIT_CORE, &zero) || !geteuid() || !validRequest(argc, argv)) return 1;
        signal(SIGPIPE, SIG_IGN);
        umask(0077);
        char exe[PATH_MAX];
        uint32_t size = sizeof exe;
        if (_NSGetExecutablePath(exe, &size) || exe[0] != '/') return 1;
        NSString *dir = [NSString stringWithUTF8String:exe].stringByDeletingLastPathComponent;
        NSString *path = [dir stringByAppendingPathComponent:@"bunker-authority"];
        if (!dir || !privateDirectory(dir) || !verifiedSibling(path.fileSystemRepresentation)) return 1;
        if (kitRequest(argv[1])) {
            if (!isatty(STDIN_FILENO)) return 1;
            char *const args[] = {(char *)path.fileSystemRepresentation, argv[1], argv[2], NULL};
            char *const env[] = {NULL};
            execve(args[0], args, env);
            return 1;
        }
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [NSApp finishLaunching];
        [NSApp activate];
        unsigned char bytes[PhraseLimit + 1] = {0};
        size_t n = 0;
        @autoreleasepool { n = prompt(argv, bytes); }
        int result = n ? 1 : 2;
        if (n && privateDirectory(dir) && verifiedSibling(path.fileSystemRepresentation) &&
            (!fresh || createOwnerDirectory(argv[2])))
            result = invoke(path.fileSystemRepresentation, argv, bytes, n);
        memset_s(bytes, sizeof bytes, 0, sizeof bytes);
        return result;
    }
}
