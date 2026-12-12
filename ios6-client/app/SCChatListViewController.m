#import "SCChatListViewController.h"
#import "SCChatViewController.h"
#import "SCAppDelegate.h"
#import "sc_ios_bridge.h"

static const NSInteger kNewChatAlertTag = 201;
static const NSInteger kWipeConfirmTag  = 202;
static const NSInteger kPinResetAlertTag = 203;
static const NSInteger kPollIntervalAlertTag = 204;

static NSString *safeString(id obj) {
    return [obj isKindOfClass:[NSString class]] ? obj : @"";
}

static NSDictionary *safeDict(id obj) {
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

@interface SCChatListViewController ()
@property (nonatomic, strong) NSArray *chats;
@property (nonatomic, strong) NSTimer *pollTimer;
@property (nonatomic, copy) NSString *myAlias;
@property (nonatomic, copy) NSString *pendingPinPeer;
@end

@implementation SCChatListViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Chats";
    self.chats = @[];

    self.tableView.backgroundColor = [UIColor colorWithRed:0.09f green:0.09f blue:0.11f alpha:1.0f];
    self.tableView.separatorColor = [UIColor colorWithWhite:0.22f alpha:1.0f];

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Menu"
                style:UIBarButtonItemStyleBordered
               target:self
               action:@selector(showMenu)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemAdd
                             target:self
                             action:@selector(promptNewChat)];

    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(triggerSync) forControlEvents:UIControlEventValueChanged];
    self.refreshControl = rc;

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(reloadFromBridge)
                                                 name:SCClientDidUpdateNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onPinMismatch:)
                                                 name:SCClientPinMismatchNotification
                                               object:nil];
    [self reloadFromBridge];
}

- (void)restartPollTimer {
    [self.pollTimer invalidate];
    self.pollTimer = [NSTimer scheduledTimerWithTimeInterval:3.0
                                                      target:self
                                                    selector:@selector(triggerSync)
                                                    userInfo:nil
                                                     repeats:YES];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reloadFromBridge];
    [self triggerSync];
    [self restartPollTimer];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.pollTimer invalidate];
    self.pollTimer = nil;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self.pollTimer invalidate];
}

- (void)reloadFromBridge {
    SCAppDelegate *app = [SCAppDelegate shared];
    if (!app.bridge) return;
    char *raw = NULL;
    if (sc_ios_bridge_chats_json(app.bridge, &raw) == SC_OK && raw) {
        NSData *d = [NSData dataWithBytes:raw length:strlen(raw)];
        id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        sc_free(raw);
        if ([parsed isKindOfClass:[NSArray class]]) {
            self.chats = parsed;
            [self.tableView reloadData];
        }
    }
    NSDictionary *st = [app currentStatus];
    NSString *alias = safeString(st[@"alias"]);
    if (alias.length > 0) {
        self.myAlias = alias;
        self.title = [@"@" stringByAppendingString:alias];
    }
}

- (void)triggerSync {
    SCAppDelegate *app = [SCAppDelegate shared];
    dispatch_async(app.workerQueue, ^{
        if (!app.bridge) return;
        sc_ios_bridge_sync_and_pump(app.bridge);
        [app drainEventsAndNotify];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.refreshControl endRefreshing];
        });
    });
}

- (void)promptNewChat {
    UIAlertView *av = [[UIAlertView alloc]
        initWithTitle:@"New Chat"
              message:@"Enter recipient username:"
             delegate:self
    cancelButtonTitle:@"Cancel"
    otherButtonTitles:@"Start", nil];
    av.alertViewStyle = UIAlertViewStylePlainTextInput;
    av.tag = kNewChatAlertTag;
    UITextField *tf = [av textFieldAtIndex:0];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.placeholder = @"e.g. firat";
    [av show];
}

- (void)showMenu {
    NSInteger pollSec = [[SCAppDelegate shared] pollIntervalSeconds];
    NSString *pollTitle = [NSString stringWithFormat:@"Poll Interval (%lds)", (long)pollSec];
    UIActionSheet *sheet = [[UIActionSheet alloc]
        initWithTitle:@"SilentChat"
             delegate:self
    cancelButtonTitle:@"Cancel"
destructiveButtonTitle:@"Wipe & Sign Out"
    otherButtonTitles:pollTitle, @"Copy Identity Backup", @"Lock Vault", nil];
    [sheet showInView:self.view];
}

- (void)actionSheet:(UIActionSheet *)actionSheet clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == actionSheet.cancelButtonIndex) return;
    SCAppDelegate *app = [SCAppDelegate shared];

    if (buttonIndex == actionSheet.destructiveButtonIndex) {
        UIAlertView *av = [[UIAlertView alloc]
            initWithTitle:@"Wipe All Local Data?"
                  message:@"Erases your local identity, messages, and contact pins from this iPod."
                 delegate:self
        cancelButtonTitle:@"Cancel"
        otherButtonTitles:@"Wipe", nil];
        av.tag = kWipeConfirmTag;
        [av show];
        return;
    }

    NSString *title = [actionSheet buttonTitleAtIndex:buttonIndex];
    if ([title hasPrefix:@"Poll Interval"]) {
        UIAlertView *av = [[UIAlertView alloc]
            initWithTitle:@"Background Poll Interval"
                  message:@"Seconds between background notification checks (1–3600). While open, app polls every 3s:"
                 delegate:self
        cancelButtonTitle:@"Cancel"
        otherButtonTitles:@"Save", nil];
        av.alertViewStyle = UIAlertViewStylePlainTextInput;
        av.tag = kPollIntervalAlertTag;
        UITextField *tf = [av textFieldAtIndex:0];
        tf.keyboardType = UIKeyboardTypeNumberPad;
        tf.placeholder = @"e.g. 5 or 60";
        tf.text = [NSString stringWithFormat:@"%ld", (long)[app pollIntervalSeconds]];
        [av show];
    } else if ([title isEqualToString:@"Copy Identity Backup"]) {
        char *backup = NULL;
        if (sc_ios_bridge_export_identity(app.bridge, &backup) == SC_OK && backup) {
            [UIPasteboard generalPasteboard].string = [NSString stringWithUTF8String:backup];
            sc_free(backup);
            [[[UIAlertView alloc] initWithTitle:@"Copied"
                                        message:@"Identity backup copied to clipboard. Store it safely — it is NOT encrypted by your passphrase."
                                       delegate:nil
                              cancelButtonTitle:@"OK"
                              otherButtonTitles:nil] show];
        }
    } else if ([title isEqualToString:@"Lock Vault"]) {
        dispatch_async(app.workerQueue, ^{
            sc_ios_bridge_write_daemon_state(app.bridge);
            sc_ios_bridge_lock(app.bridge);
            dispatch_async(dispatch_get_main_queue(), ^{
                [app showUnlockScreen];
            });
        });
    }
}

- (void)onPinMismatch:(NSNotification *)note {
    NSDictionary *ev = safeDict(note.userInfo);
    self.pendingPinPeer = safeString(ev[@"peer"]);
    NSString *msg = safeString(ev[@"message"]);
    UIAlertView *av = [[UIAlertView alloc]
        initWithTitle:@"Key Fingerprint Changed!"
              message:(msg.length > 0 ? msg : @"Contact public key changed. Messages blocked.")
             delegate:self
    cancelButtonTitle:@"Keep Blocked"
    otherButtonTitles:@"Trust New Key", nil];
    av.tag = kPinResetAlertTag;
    [av show];
}

- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == alertView.cancelButtonIndex) return;
    SCAppDelegate *app = [SCAppDelegate shared];

    if (alertView.tag == kNewChatAlertTag) {
        NSString *peer = [[[alertView textFieldAtIndex:0].text ?: @""
                           stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                          lowercaseString];
        if (peer.length == 0 || [peer isEqualToString:self.myAlias]) return;
        dispatch_async(app.workerQueue, ^{
            sc_status rc = sc_ios_bridge_start_chat_and_pump(app.bridge, [peer UTF8String]);
            NSArray *events = [app drainEventsAndNotify];
            NSString *keyErr = nil;
            for (NSDictionary *ev in events) {
                if ([safeString(ev[@"type"]) isEqualToString:@"ERROR"] &&
                    [safeString(ev[@"scope"]) isEqualToString:@"keys"] &&
                    [safeString(ev[@"peer"]) isEqualToString:peer]) {
                    keyErr = safeString(ev[@"message"]);
                    break;
                }
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                if (rc != SC_OK || keyErr.length > 0) {
                    NSString *msg = keyErr.length > 0 ? keyErr : [NSString stringWithUTF8String:sc_status_string(rc)];
                    [[[UIAlertView alloc] initWithTitle:@"Could Not Start Chat"
                                                message:msg
                                               delegate:nil
                                      cancelButtonTitle:@"OK"
                                      otherButtonTitles:nil] show];
                    return;
                }
                SCChatViewController *chat = [[SCChatViewController alloc] initWithPeer:peer];
                [self.navigationController pushViewController:chat animated:YES];
            });
        });
    } else if (alertView.tag == kPollIntervalAlertTag) {
        NSInteger sec = [[alertView textFieldAtIndex:0].text integerValue];
        if (sec < 1) sec = 1;
        if (sec > 3600) sec = 3600;
        [app setPollIntervalSeconds:sec];
        [self restartPollTimer];
    } else if (alertView.tag == kWipeConfirmTag) {
        dispatch_async(app.workerQueue, ^{
            sc_ios_bridge_wipe(app.bridge);
            dispatch_async(dispatch_get_main_queue(), ^{
                [app showUnlockScreen];
            });
        });
    } else if (alertView.tag == kPinResetAlertTag && self.pendingPinPeer.length > 0) {
        NSString *peer = self.pendingPinPeer;
        self.pendingPinPeer = nil;
        dispatch_async(app.workerQueue, ^{
            sc_ios_bridge_reset_pin(app.bridge, [peer UTF8String]);
            sc_ios_bridge_sync_and_pump(app.bridge);
            [app drainEventsAndNotify];
        });
    }
}

#pragma mark - UITableViewDataSource & Delegate

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView; (void)section;
    return (NSInteger)self.chats.count;
}

- (void)tableView:(UITableView *)tableView willDisplayCell:(UITableViewCell *)cell forRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView; (void)indexPath;
    cell.backgroundColor = [UIColor colorWithRed:0.11f green:0.11f blue:0.14f alpha:1.0f];
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *kCellId = @"SCChatCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kCellId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:kCellId];
        cell.textLabel.backgroundColor = [UIColor clearColor];
        cell.detailTextLabel.backgroundColor = [UIColor clearColor];
        cell.textLabel.textColor = [UIColor whiteColor];
        cell.textLabel.font = [UIFont boldSystemFontOfSize:16.0f];
        cell.detailTextLabel.textColor = [UIColor lightGrayColor];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:13.0f];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    }

    NSDictionary *chat = safeDict(self.chats[(NSUInteger)indexPath.row]);
    NSString *peer = safeString(chat[@"peer"]);
    BOOL unread = [chat[@"unread"] boolValue];
    cell.textLabel.text = [NSString stringWithFormat:@"%@@%@", unread ? @"● " : @"", peer];
    cell.textLabel.textColor = unread
        ? [UIColor colorWithRed:0.45f green:0.75f blue:1.0f alpha:1.0f]
        : [UIColor whiteColor];

    NSDictionary *last = safeDict(chat[@"lastMessage"]);
    NSDictionary *att = safeDict(last[@"attachment"]);
    NSString *txt = safeString(last[@"text"]);
    if (att) {
        NSString *name = safeString(att[@"name"]);
        cell.detailTextLabel.text = [NSString stringWithFormat:@"[File: %@]", name.length > 0 ? name : @"attachment"];
    } else if (txt.length > 0) {
        cell.detailTextLabel.text = txt;
    } else {
        cell.detailTextLabel.text = @"No messages yet";
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSDictionary *chat = safeDict(self.chats[(NSUInteger)indexPath.row]);
    NSString *peer = safeString(chat[@"peer"]);
    if (peer.length > 0) {
        SCChatViewController *vc = [[SCChatViewController alloc] initWithPeer:peer];
        [self.navigationController pushViewController:vc animated:YES];
    }
}

@end
