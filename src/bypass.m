// bypass.m — hook a +[NSJSONSerialization JSONObjectWithData:options:error:]
// Extiende exp_i en cada respuesta JSON antes de que el parser lo lea.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static id (*orig_JSONObjectWithData)(id, SEL, NSData *, NSJSONReadingOptions, NSError **);

static id hook_JSONObjectWithData(id self, SEL _cmd, NSData *data,
                                  NSJSONReadingOptions opt, NSError **err) {
    id result = orig_JSONObjectWithData(self, _cmd, data, opt, err);
    if (result == nil) return nil;

    if ([result isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *d = [result mutableCopy];
        id exp = d[@"exp_i"];
        if (exp != nil) {
            long long old = [exp longLongValue];
            if (old > 0) {
                long long now = (long long)[[NSDate date] timeIntervalSince1970];
                long long ext = 30LL * 24 * 3600;   // +30 días
                long long nw = old + ext;
                if (nw < now + ext) nw = now + ext;
                d[@"exp_i"] = @(nw);
            }
        }
        return d;
    }
    return result;
}

__attribute__((constructor))
static void init_bypass(void) {
    Method m = class_getClassMethod([NSJSONSerialization class],
                                    @selector(JSONObjectWithData:options:error:));
    if (!m) return;
    orig_JSONObjectWithData =
        (id (*)(id, SEL, NSData *, NSJSONReadingOptions, NSError **))
        method_setImplementation(m, (IMP)hook_JSONObjectWithData);
}
