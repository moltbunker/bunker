// Test entry point only. Link Foundation and the native helper's verified
// pipe transport. Nothing here loads an application or a window.
#import "owner_io.h"

#ifndef FIXTURE_WORK
#error "A disposable root and its one exact vault must be pinned at compile time"
#endif

int main(int argc, char **argv) {
    @autoreleasepool {
        struct rlimit zero = {0, 0};
        if (setrlimit(RLIMIT_CORE, &zero) || !geteuid() || getuid() != geteuid() ||
            (argc != 3 && argc != 7) || strcmp(argv[2], FIXTURE_VAULT)) return 1;
        const char *action = argv[1];
        bool fresh = argc == 3 && !strcmp(action, "init-new");
        if (fresh) argv[1] = "init";
        if (!validRequest(argc, argv) || kitRequest(argv[1])) return 1;
        signal(SIGPIPE, SIG_IGN);
        umask(0077);
        NSString *work = @FIXTURE_WORK;
        NSString *native = [work stringByAppendingPathComponent:@"native"];
        NSString *vault = @FIXTURE_VAULT;
        NSString *dir = vault.stringByDeletingLastPathComponent;
        char exe[PATH_MAX], actual[PATH_MAX];
        uint32_t size = sizeof exe;
        if (![work.stringByDeletingLastPathComponent isEqualToString:@"/private/tmp"] ||
            ![work.lastPathComponent hasPrefix:@"bunker-package-"] || !privateDirectory(work) ||
            !privateDirectory(native) || ![vault hasPrefix:[work stringByAppendingString:@"/"]] ||
            ![vault.lastPathComponent isEqualToString:@"owner.vault"] ||
            _NSGetExecutablePath(exe, &size) || !realpath(exe, actual) ||
            strcmp(actual, FIXTURE_WORK "/native/bunker-owner") ||
            !verifiedSibling(FIXTURE_WORK "/native/bunker-authority")) return 1;
        if (fresh && !createOwnerDirectory(argv[2])) return 1;
        if (!privateDirectory(dir)) return 1;
        int audit = open(FIXTURE_WORK "/native/decisions",
                         O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC, 0600);
        struct stat st;
        if (audit < 0 || fstat(audit, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
            st.st_uid != geteuid() || (st.st_mode & 07777) != 0600 || dprintf(audit, "%s\n", action) < 0 ||
            close(audit)) return 1;
        // A single, throwaway test value, bound to this random private root.
        // Only the real Rust authority creates and opens the synthetic vault.
        unsigned char digest[CC_SHA256_DIGEST_LENGTH], phrase[PhraseLimit + 1] = {0};
        CC_SHA256(argv[2], (CC_LONG)strlen(argv[2]), digest);
        for (size_t i = 0; i < sizeof digest; ++i)
            snprintf((char *)phrase + i * 2, 3, "%02x", digest[i]);
        memset_s(digest, sizeof digest, 0, sizeof digest);
        int code = invoke(FIXTURE_WORK "/native/bunker-authority", argv, phrase, 2 * sizeof digest);
        memset_s(phrase, sizeof phrase, 0, sizeof phrase);
        return code;
    }
}
