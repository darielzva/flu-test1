// bypass.m — v9
// Busca DobbyHook en cada imagen (dlopen RTLD_NOLOAD + dlsym).
// Hookea verify_signature (0x15068) → devuelve 0xF8AA5D6120F40DB5.
// Logs a Documents/bypass.log (Filza).

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>
#import <stdarg.h>
#import <dispatch/dispatch.h>
#import <unistd.h>

typedef int (*DobbyHook_t)(void *address, void *replace, void **origin);

static id (*orig_JSON)(id, SEL, NSData *, NSJSONReadingOptions, NSError **);
static long long (*orig_verify)(void *, void *, void *, void *);
static int g_hooks_applied = 0;

static void BLOG_write(NSString *msg) {
    static NSLock *lock = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [[NSLock alloc] init]; });
    [lock lock];
    @try {
        NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (!dir) return;
        NSString *path = [dir stringByAppendingPathComponent:@"bypass.log"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!fh) {
            [[NSFileManager defaultManager] createFileAtPath:path contents:nil attributes:nil];
            fh = [NSFileHandle fileHandleForWritingAtPath:path];
        }
        if (!fh) return;
        [fh seekToEndOfFile];
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        [df setDateFormat:@"HH:mm:ss.SSS"];
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [df stringFromDate:[NSDate date]], msg];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } @catch (NSException *e) {}
    [lock unlock];
}
#define BLOG(fmt, ...) BLOG_write([NSString stringWithFormat:fmt, ##__VA_ARGS__])

static id hook_JSON(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id r = orig_JSON(self, _cmd, data, opt, err);
    if ([r isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *d = [r mutableCopy];
        id exp = d[@"exp_i"];
        if (exp) {
            long long v = [exp longLongValue];
            if (v > 0) {
                long long now = (long long)[[NSDate date] timeIntervalSince1970];
                long long ext = 30LL * 24 * 3600;
                long long nv = v + ext;
                if (nv < now + ext) nv = now + ext;
                d[@"exp_i"] = @(nv);
                BLOG(@"exp_i extended %lld -> %lld", v, nv);
            }
        }
        return d;
    }
    return r;
}

static long long hook_verify(void *a, void *b, void *c, void *d) {
    BLOG(@"hook_verify called");
    return 0xF8AA5D6120F40DB5LL;
}

static void try_hook_verify(void) {
    if (g_hooks_applied) return;

    DobbyHook_t dobby = (DobbyHook_t)dlsym(RTLD_DEFAULT, "DobbyHook");
    BLOG(@"try_hook_verify: image count=%u dlsym=%p", _dyld_image_count(), dobby);

    if (dobby) {
        intptr_t base = (intptr_t)dobby - 0x856c;
        void *verify_addr = (void *)(base + 0x15068);
        unsigned char *p = (unsigned char *)verify_addr;
        BLOG(@"dlsym DobbyHook=%p base=%p verify=%p bytes=%02x %02x %02x %02x",
             dobby, (void *)base, verify_addr, p[0], p[1], p[2], p[3]);
        int res = dobby(verify_addr, (void *)hook_verify, (void **)&orig_verify);
        BLOG(@"DobbyHook(verify) = %d orig=%p", res, orig_verify);
        if (res == 0) g_hooks_applied = 1;
        return;
    }

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (!strstr(name, "Fluorite") && !strstr(name, "Unity") && !strstr(name, "FreeFire")) continue;
        void *h = dlopen(name, RTLD_NOLOAD | RTLD_GLOBAL);
        if (!h) continue;
        void *sym = dlsym(h, "DobbyHook");
        BLOG(@"img[%u] %s: handle=%p DobbyHook=%p", i, name, h, sym);
        if (sym) {
            intptr_t base = (intptr_t)sym - 0x856c;
            void *verify_addr = (void *)(base + 0x15068);
            unsigned char *p = (unsigned char *)verify_addr;
            BLOG(@"found DobbyHook in %s: base=%p verify=%p bytes=%02x %02x %02x %02x",
                 name, (void *)base, verify_addr, p[0], p[1], p[2], p[3]);
            int res = ((DobbyHook_t)sym)(verify_addr, (void *)hook_verify, (void **)&orig_verify);
            BLOG(@"DobbyHook(verify) = %d orig=%p", res, orig_verify);
            if (res == 0) g_hooks_applied = 1;
            dlclose(h);
            return;
        }
        dlclose(h);
    }
    BLOG(@"try_hook_verify: DobbyHook not found anywhere");
}

__attribute__((constructor))
static void init_bypass(void) {
    BLOG(@"init_bypass start (pid=%d)", getpid());

    if (!orig_JSON) {
        Method mj = class_getClassMethod([NSJSONSerialization class],
                                         @selector(JSONObjectWithData:options:error:));
        if (mj) {
            orig_JSON = (id (*)(id, SEL, NSData *, NSJSONReadingOptions, NSError **))
                method_setImplementation(mj, (IMP)hook_JSON);
            BLOG(@"NSJSONSerialization hooked");
        }
    }

    try_hook_verify();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        try_hook_verify();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        try_hook_verify();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        try_hook_verify();
    });
}
