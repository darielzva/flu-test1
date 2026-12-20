// bypass.m — v3
// Hooks:
//   1. +[NSJSONSerialization JSONObjectWithData:options:error:] → extiende exp_i en respuestas JSON
//   2. DobbyHook sobre Fluorite+0x15068 (verify_signature) → devuelve el retorno esperado
//   3. Log del mensaje firmado (stringWithFormat: / initWithFormat:arguments:)
//      para capturar el SIG_MSG exacto que se firma con HMAC.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>
#import <stdarg.h>

typedef int (*DobbyHook_t)(void *address, void *replace, void **origin);

static id (*orig_JSON)(id, SEL, NSData *, NSJSONReadingOptions, NSError **);
static long long (*orig_verify)(void *, void *, void *, void *);
static id (*orig_strWF_class)(id, SEL, NSString *, ...);
static id (*orig_strWF_inst)(id, SEL, NSString *, ...);
static id (*orig_initWFA)(id, SEL, NSString *, va_list);

#define FMT_PATTERN @"%@%@|%@|%lld|%@|%lld|%@|%@"

// --- 1. NSJSONSerialization: extiende exp_i ---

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
                NSLog(@"[bypass] exp_i extended %lld -> %lld", v, nv);
            }
        }
        return d;
    }
    return r;
}

// --- 2. verify_signature (0x15068): siempre devuelve el valor esperado ---

static long long hook_verify(void *a, void *b, void *c, void *d) {
    NSLog(@"[bypass] hook_verify called");
    return 0xF8AA5D6120F40DB5LL;
}

// --- 3. Log del mensaje firmado ---

static id hook_strWF_class(id self, SEL _cmd, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *result = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        NSLog(@"[bypass] SIG_MSG(class)=[%@]", result);
    return result;
}

static id hook_strWF_inst(id self, SEL _cmd, NSString *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    NSString *result = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        NSLog(@"[bypass] SIG_MSG(inst)=[%@]", result);
    return result;
}

static id hook_initWFA(id self, SEL _cmd, NSString *fmt, va_list args) {
    NSString *result = orig_initWFA(self, _cmd, fmt, args);
    if (fmt && [fmt isEqualToString:FMT_PATTERN])
        NSLog(@"[bypass] SIG_MSG(init)=[%@]", result);
    return result;
}

// --- init ---

__attribute__((constructor))
static void init_bypass(void) {
    NSLog(@"[bypass] init_bypass start");

    // 1. NSJSONSerialization
    Method mj = class_getClassMethod([NSJSONSerialization class],
                                     @selector(JSONObjectWithData:options:error:));
    if (mj) {
        orig_JSON = (id (*)(id, SEL, NSData *, NSJSONReadingOptions, NSError **))
            method_setImplementation(mj, (IMP)hook_JSON);
        NSLog(@"[bypass] NSJSONSerialization hooked");
    }

    // 2. stringWithFormat (clase e instancia) + initWithFormat:arguments:
    Method mC = class_getClassMethod([NSString class], @selector(stringWithFormat:));
    if (mC) {
        orig_strWF_class = (id (*)(id, SEL, NSString *, ...))
            method_setImplementation(mC, (IMP)hook_strWF_class);
        NSLog(@"[bypass] +stringWithFormat hooked");
    }
    Method mI = class_getInstanceMethod([NSString class], @selector(stringWithFormat:));
    if (mI) {
        orig_strWF_inst = (id (*)(id, SEL, NSString *, ...))
            method_setImplementation(mI, (IMP)hook_strWF_inst);
        NSLog(@"[bypass] -stringWithFormat hooked");
    }
    Method mA = class_getInstanceMethod([NSString class], @selector(initWithFormat:arguments:));
    if (mA) {
        orig_initWFA = (id (*)(id, SEL, NSString *, va_list))
            method_setImplementation(mA, (IMP)hook_initWFA);
        NSLog(@"[bypass] -initWithFormat:arguments: hooked");
    }

    // 3. DobbyHook sobre verify_signature (Fluorite+0x15068)
    DobbyHook_t dobby = (DobbyHook_t)dlsym(RTLD_DEFAULT, "DobbyHook");
    NSLog(@"[bypass] dlsym DobbyHook = %p", dobby);

    intptr_t base = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "Fluorite")) {
            base = (intptr_t)_dyld_get_image_header(i);
            NSLog(@"[bypass] Fluorite base = %p (%s)", (void *)base, name);
            break;
        }
    }
    if (!base) {
        NSLog(@"[bypass] ERROR: Fluorite not found");
        return;
    }
    if (!dobby) dobby = (DobbyHook_t)(base + 0x856c);

    void *target = (void *)(base + 0x15068);
    unsigned char *p = (unsigned char *)target;
    NSLog(@"[bypass] verify bytes: %02x %02x %02x %02x",
          p[0], p[1], p[2], p[3]);
    int res = dobby(target, (void *)hook_verify, (void **)&orig_verify);
    NSLog(@"[bypass] DobbyHook(0x15068) = %d orig=%p", res, orig_verify);
}
