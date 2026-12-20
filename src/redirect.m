// redirect.m — redirige auth.fluorite.info a tu server
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kYourEndpoint = @"https://productions-shot-improve-encounter.trycloudflare.com";

static id (*orig_URLWithString)(id, SEL, NSString *);

static id hook_URLWithString(id self, SEL _cmd, NSString *urlString) {
    if (urlString && [urlString containsString:@"fluorite.info"]) {
        NSURLComponents *c = [NSURLComponents componentsWithString:urlString];
        NSURLComponents *t = [NSURLComponents componentsWithString:kYourEndpoint];
        if (c && t) {
            c.scheme = t.scheme;
            c.host = t.host;
            c.port = t.port;
            urlString = c.string;
        }
    }
    return orig_URLWithString(self, _cmd, urlString);
}

__attribute__((constructor))
static void init_redirect(void) {
    Method m = class_getClassMethod([NSURL class], @selector(URLWithString:));
    if (!m) return;
    orig_URLWithString = (id (*)(id, SEL, NSString *))
        method_setImplementation(m, (IMP)hook_URLWithString);
}
