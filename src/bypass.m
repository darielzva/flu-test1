// bypass.m — v2
// 1. Hook +[NSJSONSerialization JSONObjectWithData:options:error:] → extiende exp_i
// 2. Hook verify_signature (Fluorite+0x15068) vía DobbyHook (exportado en Fluorite)
//    → devuelve el retorno esperado 0xF8AA5D6120F40DB5

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>

typedef int (*DobbyHook_t)(void *address, void *replace, void **origin);

static id (*orig_JSON)(id, SEL, NSData *, NSJSONReadingOptions, NSError **);
static long long (*orig_verify)(void *, void *, void *, void *);

static long long hook_verify(void *a, void *b, void *c, void *d) {
    // Retorno esperado de la verificación de firma (constante del parser @0x102d8)
    return 0xF8AA5D6120F40DB5LL;
}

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
                d[@"exp_i"] = @(now + 30LL * 24 * 3600);
            }
        }
        return d;
    }
    return r;
}

__attribute__((constructor))
static void init_bypass(void) {
    // 1. Hook NSJSONSerialization
    Method m = class_getClassMethod([NSJSONSerialization class],
                                    @selector(JSONObjectWithData:options:error:));
    if (m) {
        orig_JSON = (id (*)(id, SEL, NSData *, NSJSONReadingOptions, NSError **))
            method_setImplementation(m, (IMP)hook_JSON);
    }

    // 2. Resolver DobbyHook (exportado por Fluorite)
    DobbyHook_t dobby_hook = (DobbyHook_t)dlsym(RTLD_DEFAULT, "DobbyHook");
    if (!dobby_hook) {
        // Fallback: buscar por imagen (por si RTLD_DEFAULT no lo ve)
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char *name = _dyld_get_image_name(i);
            if (name && strstr(name, "Fluorite")) {
                intptr_t base = (intptr_t)_dyld_get_image_header(i);
                dobby_hook = (DobbyHook_t)(base + 0x856c);
                break;
            }
        }
    }

    // 3. Hook verify_signature (Fluorite + 0x15068)
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "Fluorite")) {
            intptr_t base = (intptr_t)_dyld_get_image_header(i);
            void *target = (void *)(base + 0x15068);
            if (dobby_hook) {
                dobby_hook(target, (void *)hook_verify, (void **)&orig_verify);
            }
            break;
        }
    }
}
