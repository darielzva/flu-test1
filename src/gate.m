// gate.m — pide key, valida contra tu server, cierra si es inválida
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
@property (nonatomic, strong) UITextField *keyField;
@end

@implementation GateController

- (void)show {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        w.windowLevel = UIWindowLevelAlert + 1;
        w.backgroundColor = [UIColor blackColor];

        UIViewController *vc = [[UIViewController alloc] init];
        vc.view.backgroundColor = [UIColor blackColor];

        UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(40, 220, 320-80, 44)];
        tf.placeholder = @"Enter key";
        tf.borderStyle = UITextBorderStyleRoundedRect;
        tf.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        tf.autocorrectionType = UITextAutocorrectionTypeNo;
        [vc.view addSubview:tf];

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(40, 280, 320-80, 44);
        [btn setTitle:@"Validate" forState:UIControlStateNormal];
        [btn addTarget:self action:@selector(onValidate:) forControlEvents:UIControlEventTouchUpInside];
        [vc.view addSubview:btn];

        w.rootViewController = vc;
        [w makeKeyAndVisible];
        self.window = w;
        self.keyField = tf;
        glog(@"gate shown");
    });
}

- (void)onValidate:(UIButton *)sender {
    NSString *key = self.keyField.text ?: @"";
    glog([NSString stringWithFormat:@"validating key %@", key]);

    NSURL *url = [NSURL URLWithString:[kServerURL stringByAppendingString:@"/api/software/auth"]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSDictionary *body = @{@"key": key, @"nonce": @"0000000000000000"};
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSURLSession *session = [NSURLSession sharedSession];
    [[session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err) {
            glog([NSString stringWithFormat:@"request error: %@", err]);
            [self showFail:@"Connection failed - check internet"];
            return;
        }
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        glog([NSString stringWithFormat:@"response: %@", json]);
        if ([json[@"valid"] boolValue]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self.window setHidden:YES];
                self.window = nil;
                glog(@"gate passed");
            });
        } else {
            [self showFail:json[@"detail"] ?: @"Invalid key"];
        }
    }] resume];
}

- (void)showFail:(NSString *)detail {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Invalid Key"
                                                                       message:detail
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"Exit" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) { exit(0); }]];
        [self.window.rootViewController presentViewController:alert animated:YES completion:nil];
    });
}
@end

static GateController *g_gate;

__attribute__((constructor))
static void init_gate(void) {
    glog(@"gate init");
    g_gate = [[GateController alloc] init];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [g_gate show];
    });
}
