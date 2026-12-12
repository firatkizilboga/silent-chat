#import "SCAppDelegate.h"
#import "SCUnlockViewController.h"
#import "SCChatListViewController.h"
#import <CoreFoundation/CoreFoundation.h>
#import <unistd.h>

NSString *const SCClientDidUpdateNotification = @"SCClientDidUpdateNotification";
NSString *const SCClientPinMismatchNotification = @"SCClientPinMismatchNotification";

static NSString *const kDefaultServerURL = @"https://silentchat-api.firatkizilboga.com";
static NSString *const kServerURLPrefKey = @"SCServerURL";
static NSString *const kPollIntervalPrefKey = @"SCPollIntervalSec";
static const NSInteger kDefaultPollIntervalSec = 60;

static void onDaemonNewMessage(CFNotificationCenterRef center,
                               void *observer,
                               CFStringRef name,
                               const void *object,
                               CFDictionaryRef userInfo) {
    (void)center; (void)name; (void)object; (void)userInfo;
    SCAppDelegate *app = (__bridge SCAppDelegate *)observer;
    dispatch_async(dispatch_get_main_queue(), ^{
        if ([UIApplication sharedApplication].applicationState != UIApplicationStateActive) {
            UILocalNotification *notif = [[UILocalNotification alloc] init];
            notif.alertBody = @"New encrypted message";
            notif.soundName = UILocalNotificationDefaultSoundName;
            notif.applicationIconBadgeNumber = [UIApplication sharedApplication].applicationIconBadgeNumber + 1;
            [[UIApplication sharedApplication] presentLocalNotificationNow:notif];
        } else {
            dispatch_async(app.workerQueue, ^{
                if (app.bridge) {
                    sc_ios_bridge_sync_and_pump(app.bridge);
                    [app drainEventsAndNotify];
                }
            });
        }
    });
}

@interface SCAppDelegate ()
@property (nonatomic, assign, readwrite) sc_ios_bridge *bridge;
@property (nonatomic, strong, readwrite) dispatch_queue_t workerQueue;
@end

@implementation SCAppDelegate

+ (SCAppDelegate *)shared {
    return (SCAppDelegate *)[UIApplication sharedApplication].delegate;
}

- (NSString *)serverURL {
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:kServerURLPrefKey];
    return saved.length > 0 ? saved : kDefaultServerURL;
}

- (void)setServerURL:(NSString *)url {
    NSString *trimmed = [url stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length > 0) {
        [[NSUserDefaults standardUserDefaults] setObject:trimmed forKey:kServerURLPrefKey];
        [[NSUserDefaults standardUserDefaults] synchronize];
        [self recreateBridge];
    }
}

- (NSInteger)pollIntervalSeconds {
    NSInteger v = [[NSUserDefaults standardUserDefaults] integerForKey:kPollIntervalPrefKey];
    if (v < 1) return kDefaultPollIntervalSec;
    if (v > 3600) return 3600;
    return v;
}

- (void)setPollIntervalSeconds:(NSInteger)seconds {
    if (seconds < 1) seconds = 1;
    if (seconds > 3600) seconds = 3600;
    [[NSUserDefaults standardUserDefaults] setInteger:seconds forKey:kPollIntervalPrefKey];
    [[NSUserDefaults standardUserDefaults] synchronize];
    dispatch_async(self.workerQueue, ^{
        if (self.bridge) {
            sc_ios_bridge_set_poll_interval(self.bridge, (int)seconds);
        }
    });
}

- (NSString *)vaultDirectory {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.count > 0 ? paths[0] : @"/var/mobile/Documents";
    NSString *dir = [docs stringByAppendingPathComponent:@"silentchat"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:@{ NSFilePosixPermissions: @(0700) }
                                                    error:nil];
    /* Never allow iTunes / iCloud backup of SilentChat vault or media blobs */
    NSURL *dirURL = [NSURL fileURLWithPath:dir isDirectory:YES];
    [dirURL setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    return dir;
}

- (void)recreateBridge {
    NSString *caPath = [[NSBundle mainBundle] pathForResource:@"cacert" ofType:@"pem"];
    NSString *dataDir = [self vaultDirectory];
    NSString *url = [self serverURL];
    dispatch_sync(self.workerQueue, ^{
        if (self.bridge) {
            sc_ios_bridge_destroy(self.bridge);
            self.bridge = NULL;
        }
        sc_ios_bridge *b = NULL;
        sc_ios_bridge_create([url UTF8String],
                             [dataDir UTF8String],
                             caPath ? [caPath UTF8String] : NULL,
                             &b);
        if (b) {
            sc_ios_bridge_set_poll_interval(b, (int)[self pollIntervalSeconds]);
        }
        self.bridge = b;
    });
}

- (NSDictionary *)currentStatus {
    if (!self.bridge) return nil;
    char *raw = NULL;
    if (sc_ios_bridge_status_json(self.bridge, &raw) != SC_OK || !raw) return nil;
    NSData *d = [NSData dataWithBytes:raw length:strlen(raw)];
    id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    sc_free(raw);
    return [parsed isKindOfClass:[NSDictionary class]] ? parsed : nil;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)launchOptions;
    application.applicationIconBadgeNumber = 0;

    self.workerQueue = dispatch_queue_create("com.silentchat.worker", DISPATCH_QUEUE_SERIAL);
    [self recreateBridge];

    /* Listen for zero-knowledge wakeup notifications posted by silentchatd */
    CFNotificationCenterAddObserver(
        CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)(self),
        onDaemonNewMessage,
        CFSTR("com.silentchat.newmessage"),
        NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately);

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.backgroundColor = [UIColor colorWithRed:0.09f green:0.09f blue:0.11f alpha:1.0f];

    [self showUnlockScreen];
    [self.window makeKeyAndVisible];
    return YES;
}

- (void)showUnlockScreen {
    SCUnlockViewController *vc = [[SCUnlockViewController alloc] init];
    self.navController = [[UINavigationController alloc] initWithRootViewController:vc];
    self.navController.navigationBar.barStyle = UIBarStyleBlack;
    self.window.rootViewController = self.navController;
}

- (void)showChatList {
    SCChatListViewController *vc = [[SCChatListViewController alloc] init];
    self.navController = [[UINavigationController alloc] initWithRootViewController:vc];
    self.navController.navigationBar.barStyle = UIBarStyleBlack;
    self.window.rootViewController = self.navController;
}

- (NSArray *)drainEventsAndNotify {
    if (!self.bridge) return @[];
    NSMutableArray *events = [NSMutableArray array];
    char *raw = NULL;
    while (sc_ios_bridge_poll_event(self.bridge, &raw) == SC_OK && raw) {
        NSData *d = [NSData dataWithBytes:raw length:strlen(raw)];
        id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            [events addObject:obj];
        }
        sc_free(raw);
        raw = NULL;
    }
    NSArray *snapshot = [events copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        for (NSDictionary *ev in snapshot) {
            if ([ev[@"type"] isKindOfClass:[NSString class]] &&
                [ev[@"type"] isEqualToString:@"PIN_MISMATCH"]) {
                [[NSNotificationCenter defaultCenter] postNotificationName:SCClientPinMismatchNotification
                                                                    object:nil
                                                                  userInfo:ev];
            }
        }
        [[NSNotificationCenter defaultCenter] postNotificationName:SCClientDidUpdateNotification
                                                            object:nil
                                                          userInfo:@{ @"events": snapshot }];
    });
    return snapshot;
}

- (void)setAppActiveFlag:(BOOL)active {
    NSString *flagPath = [[self vaultDirectory] stringByAppendingPathComponent:@"app_active"];
    if (active) {
        NSString *pidStr = [NSString stringWithFormat:@"%d\n", (int)getpid()];
        [pidStr writeToFile:flagPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } else {
        [[NSFileManager defaultManager] removeItemAtPath:flagPath error:nil];
    }
}

- (void)applicationDidBecomeActive:(UIApplication *)application {
    application.applicationIconBadgeNumber = 0;
    [self setAppActiveFlag:YES];
    dispatch_async(self.workerQueue, ^{
        NSDictionary *st = [self currentStatus];
        if ([st[@"unlocked"] boolValue]) {
            sc_ios_bridge_sync_and_pump(self.bridge);
            [self drainEventsAndNotify];
        }
    });
}

- (void)applicationWillResignActive:(UIApplication *)application {
    (void)application;
    [self setAppActiveFlag:NO];
    dispatch_async(self.workerQueue, ^{
        if (self.bridge) {
            sc_ios_bridge_write_daemon_state(self.bridge);
        }
    });
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    (void)application;
    [self setAppActiveFlag:NO];
    dispatch_async(self.workerQueue, ^{
        if (self.bridge) {
            sc_ios_bridge_write_daemon_state(self.bridge);
        }
    });
}

- (void)applicationWillTerminate:(UIApplication *)application {
    (void)application;
    [self setAppActiveFlag:NO];
    CFNotificationCenterRemoveEveryObserver(CFNotificationCenterGetDarwinNotifyCenter(),
                                            (__bridge const void *)(self));
    if (self.bridge) {
        sc_ios_bridge_write_daemon_state(self.bridge);
        sc_ios_bridge_destroy(self.bridge);
        self.bridge = NULL;
    }
}

@end
