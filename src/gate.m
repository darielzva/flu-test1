// gate.m — v7: estilo visual de Fluorite (modal oscuro redondeado centrado),
// sin campo de texto, lee el portapapeles, valida contra tu server, cierra si inválida.
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <stdlib.h>

static NSString *const kServerURL = @"https://productions-shot-improve-encounter.trycloudflare.com";

static void glog(NSString *msg) {
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!dir) return;
    NSString *path = [dir stringByAppendingPathComponent:@"gate.log"];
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

@interface GateController : NSObject
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UIView *card;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, assign) BOOL passed;
@property (nonatomic, assign) BOOL validating;
@end

@implementation GateController

- (UIWindowScene *)activeScene {
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (scene.activationState == UISceneActivationStateForegroundActive &&
            [scene isKindOfClass:[UIWindowScene class]]) {
            return (UIWindowScene *)scene;
        }
    }
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            return (UIWindowScene *)scene;
        }
    }
    return nil;
}

- (void)buildCardInView:(UIView *)rootView bounds:(CGRect)bounds {
    CGFloat cardW = MIN(bounds.size.width - 60, 360);
    CGFloat cardH = 140;
    CGFloat x = (bounds.size.width - cardW) / 2;
    CGFloat y = (bounds.size.height - cardH) / 2;

    UIView *card = [[UIView alloc] initWithFrame:CGRectMake(x, y, cardW, cardH)];
    card.backgroundColor = [UIColor colorWithRed:0.18 green:0.18 blue:0.20 alpha:0.98];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithWhite:0.35 alpha:1.0].CGColor;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(20, 18, cardW - 40, 28)];
    title.text = @"Error";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:20];
    [card addSubview:title];

    UILabel *detail = [[UILabel alloc] initWithFrame:CGRectMake(20, 54, cardW - 40, 70)];
    detail.numberOfLines = 0;
    detail.textColor = [UIColor colorWithWhite:0.85 alpha:1.0];
    detail.font = [UIFont systemFontOfSize:16];
    detail.text = @"Please Copy Key To Your Clipboard";
    [card addSubview:detail];

    [rootView addSubview:card];
    self.card = card;
    self.titleLabel = title;
    self.detailLabel = detail;
}

- (void)show {
    if (self.passed) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.passed) return;
        if (self.window && !self.window.hidden) return;

        UIWindowScene *scene = [self activeScene];
        UIWindow *w;
        if (scene) {
            w = [[UIWindow alloc] initWithWindowScene:scene];
            w.frame = scene.coordinateSpace.bounds;
        } else {
            w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        }
        w.windowLevel = CGFLOAT_MAX;
        w.backgroundColor = [UIColor blackColor];
        w.opaque = YES;

        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor blackColor];

        [self buildCardInView:vc.view bounds:w.bounds];

        w.rootViewController = vc;
        [w makeKeyAndVisible];
        self.window = w;
        glog(@"gate shown (Fluorite-style card, CGFLOAT_MAX)");
    });
}

- (void)validateClipboard {
    if (self.passed || self.validating) return;
    NSString *key = [UIPasteboard generalPasteboard].string;
    if (!key) key = @"";
    key = [key stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (key.length == 0) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self.detailLabel.text = @"Please Copy Key To Your Clipboard";
        });
        return;
    }
    glog([NSString stringWithFormat:@"clipboard key = %@", key]);
    [self validateKey:key];
}

- (void)validateKey:(NSString *)key {
    self.validating = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.detailLabel.text = @"Validating...";
    });

    NSURL *url = [NSURL URLWithString:[kServerURL stringByAppendingString:@"/api/software/auth"]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{@"key": key, @"nonce": @"0000000000000000"};
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSURLSession *session = [NSURLSession sharedSession];
    [[session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        self.validating = NO;
        if (err) {
            glog([NSString stringWithFormat:@"request error: %@", err]);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.detailLabel.text = @"Connection failed. Check internet.";
            });
            return;
        }
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        glog([NSString stringWithFormat:@"response: %@", json]);
        if ([json[@"valid"] boolValue]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.passed = YES;
                [self.window setHidden:YES];
                self.window = nil;
                glog(@"gate passed");
            });
        } else {
            NSString *detail = json[@"detail"] ?: @"Invalid key";
            glog([NSString stringWithFormat:@"invalid: %@", detail]);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.titleLabel.text = @"Error";
                self.detailLabel.text = detail;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    exit(0);
                });
            });
        }
    }] resume];
}
@end

static GateController *g_gate;

static void reassert_gate(void) {
    if (!g_gate || g_gate.passed) return;
    if (g_gate.window && !g_gate.window.hidden) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (g_gate.window && !g_gate.window.hidden) {
                [g_gate.window makeKeyAndVisible];
            }
        });
    } else {
        [g_gate show];
    }
}

__attribute__((constructor))
static void init_gate(void) {
    glog(@"gate init");
    g_gate = [[GateController alloc] init];
    [g_gate show];

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        reassert_gate();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [g_gate validateClipboard];
        });
    }];

    [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *timer) {
        reassert_gate();
        [g_gate validateClipboard];
    }];
}
