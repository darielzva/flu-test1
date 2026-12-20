// bypass.m — v7
// try_hook_verify: dlsym(RTLD_DEFAULT, "DobbyHook") + fallback por imagen.
// Resto igual que v6.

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
static id (*orig_strWF_class)(id, SEL, NSString *, ...);
static id (*orig_strWF_inst)(id, SEL, NSString *, ...);
static id (*orig_initWFA)(id, SEL, NSString *, va_list);
static int g_hooks_applied = 0;

#define FMT_PATTERN @"%@%@|%@|%lld|%@|%lld|%@|%@"

// ---------- log a archivo ----------

static void BLOG_write(NSString *msg) {
    static NSLock *lock = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [[NSLock alloc] init]; });
    [lock lock];
    @try {
        NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                             NSUserDomainMask, YES) firstObject];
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
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n",
                          [df stringFromDate:[NSDate date]], msg];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } @catch (NSException *e) {}
    [lock unlock];
}

#define BLOG(fmt, ...) BLOG_write([NSString stringWithFormat:fmt, ##__VA_ARGS__])

// ---------- 1. NSJSONSerialization ----------

static id hook_JSON(id self, SEL _cmd, NSData *data,
                    NSJSONReadingOptions opt, NSError **err) {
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

// ---------- 2. verify_signature ----------

static long long hook_verify(void *a, void *b, void *c, void *d) {
    BLOG(@"hook_verify called");
    return 0xF8AA5D6120F40DB5LL;
}

// ---------- 3. logs del mensaje firmado ----------

static id hook_strWF_class(id self, SEL _cmd, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *result = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        BLOG(@"SIG_MSG(class)=[%@]", result);
    return result;
}

static id hook_strWF_inst(id self, SEL _cmd, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *result = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        BLOG(@"SIG_MSG(inst)=[%@]", result);
    return result;
}

static id hook_initWFA(id self, SEL _cmd, NSString *fmt, va_list args) {
    NSString *result = orig_initWFA(self, _cmd, fmt, args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        BLOG(@"SIG_MSG(init)=[%@]", result);
    return result;
}

// ---------- buscar Fluorite y hookear ----------

static void try_hook_verify(void) {
    if (g_hooks_applied) return;

    // 1. dlsym(RTLD_DEFAULT) — funciona si Fluorite cargó con RTLD_GLOBAL
    DobbyHook_t dobby = (DobbyHook_t)dlsym(RTLD_DEFAULT, "DobbyHook");
    BLOG(@"dlsym(RTLD_DEFAULT, DobbyHook) = %p", dobby);

    intptr_t fluorite_base = 0;

    if (dobby) {
        fluorite_base = (intptr_t)dobby - 0x856c;
        BLOG(@"computed base = %p", (void *)fluorite_base);
    } else {
        // 2. Fallback: recorrer imágenes
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char *name = _dyld_get_image_name(i);
            if (name) {
                if (strstr(name, "Fluorite") || strstr(name, "FreeFire")) {
                    BLOG(@"img[%u] = %s", i, name);
                }
                if (strstr(name, "Fluorite")) {
                    fluorite_base = (intptr_t)_dyld_get_image_header(i);
                    dobby = (DobbyHook_t)(fluorite_base + 0x856c);
                    BLOG(@"fallback base = %p (%s)", (void *)fluorite_base, name);
                    break;
                }
            }
        }
    }

    if (!fluorite_base || !dobby) {
        BLOG(@"base=%p dobby=%p — giving up", (void *)fluorite_base, dobby);
        return;
    }

    void *verify_addr = (void *)(fluorite_base + 0x15068);
    unsigned char *p = (unsigned char *)verify_addr;
    BLOG(@"verify bytes: %02x %02x %02x %02x", p[0], p[1], p[2], p[3]);

    int res = dobby(verify_addr, (void *)hook_verify, (void **)&orig_verify);
    BLOG(@"DobbyHook(verify) = %d orig=%p", res, orig_verify);
    if (res == 0) g_hooks_applied = 1;
}

// ---------- init ----------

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

    if (!orig_strWF_class) {
        Method mC = class_getClassMethod([NSString class], @selector(stringWithFormat:));
        if (mC) {
            orig_strWF_class = (id (*)(id, SEL, NSString *, ...))
                method_setImplementation(mC, (IMP)hook_strWF_class);
            BLOG(@"+stringWithFormat hooked");
        }
    }
    if (!orig_strWF_inst) {
        Method mI = class_getInstanceMethod([NSString class], @selector(stringWithFormat:));
        if (mI) {
            orig_strWF_inst = (id (*)(id, SEL, NSString *, ...))
                method_setImplementation(mI, (IMP)hook_strWF_inst);
            BLOG(@"-stringWithFormat hooked");
        }
    }
    if (!orig_initWFA) {
        Method mA = class_getInstanceMethod([NSString class], @selector(initWithFormat:arguments:));
        if (mA) {
            orig_initWFA = (id (*)(id, SEL, NSString *, va_list))
                method_setImplementation(mA, (IMP)hook_initWFA);
            BLOG(@"-initWithFormat:arguments: hooked");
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
