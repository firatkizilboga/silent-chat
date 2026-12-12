#import <UIKit/UIKit.h>
#import "sc_ios_bridge.h"

extern NSString *const SCClientDidUpdateNotification;
extern NSString *const SCClientPinMismatchNotification;

@interface SCAppDelegate : UIResponder <UIApplicationDelegate>

@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UINavigationController *navController;
@property (nonatomic, assign, readonly) sc_ios_bridge *bridge;
@property (nonatomic, strong, readonly) dispatch_queue_t workerQueue;

+ (SCAppDelegate *)shared;
- (NSString *)serverURL;
- (void)setServerURL:(NSString *)url;
- (NSInteger)pollIntervalSeconds;
- (void)setPollIntervalSeconds:(NSInteger)seconds;
- (void)recreateBridge;
- (NSDictionary *)currentStatus;
- (NSArray *)drainEventsAndNotify;
- (void)showChatList;
- (void)showUnlockScreen;

@end
