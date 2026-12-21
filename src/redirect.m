// redirect.m — redirige auth.fluorite.info a tu server
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kYourEndpoint = @"https://productions-shot-improve-encounter.trycloudflare.com";

static id (*orig_URLWithString)(id, SEL, NSString *);
static id (*orig_URLWithString_rel)(id, SEL, NSString *, NSURL *);

static void rlog(NSString *msg) {
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!dir) return;
    NSString *path = [dir stringByAppendingPathComponent:@"redirect.log"];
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
}

static id hook_URLWithString(id self, SEL _cmd, NSString *urlString) {
    if (urlString) {
        if ([urlString containsString:@"fluorite.info"]) {
            rlog([NSString stringWithFormat:@"INTERCEPT: %@", urlString]);
            NSURLComponents *c = [NSURLComponents componentsWithString:urlString];
            NSURLComponents *t = [NSURLComponents componentsWithString:kYourEndpoint];
            if (c && t) {
                c.scheme = t.scheme;
                c.host = t.host;
                c.port = t.port;
                urlString = c.string;
                rlog([NSString stringWithFormat:@"REDIRECTED TO: %@", urlString]);
            }
        }
    }
    return orig_URLWithString(self, _cmd, urlString);
}

static id hook_URLWithString_rel(id self, SEL _cmd, NSString *urlString, NSURL *baseURL) {
    if (urlString && [urlString containsString:@"fluorite.info"]) {
        rlog([NSString stringWithFormat:@"INTERCEPT(rel): %@", urlString]);
        NSURLComponents *c = [NSURLComponents componentsWithString:urlString];
        NSURLComponents *t = [NSURLComponents componentsWithString:kYourEndpoint];
        if (c && t) {
            c.scheme = t.scheme;
            c.host = t.host;
            c.port = t.port;
            urlString = c.string;
            rlog([NSString stringWithFormat:@"REDIRECTED TO(rel): %@", urlString]);
        }
    }
    return orig_URLWithString_rel(self, _cmd, urlString, baseURL);
}

__attribute__((constructor))
static void init_redirect(void) {
    rlog(@"redirect init");
    Method m1 = class_getClassMethod([NSURL class], @selector(URLWithString:));
    if (m1) {
        orig_URLWithString = (id (*)(id, SEL, NSString *))
            method_setImplementation(m1, (IMP)hook_URLWithString);
        rlog(@"URLWithString hooked");
    }
    Method m2 = class_getClassMethod([NSURL class], @selector(URLWithString:relativeToURL:));
    if (m2) {
        orig_URLWithString_rel = (id (*)(id, SEL, NSString *, NSURL *))
            method_setImplementation(m2, (IMP)hook_URLWithString_rel);
        rlog(@"URLWithString:relativeToURL: hooked");
    }
}
