#import "SCUnlockViewController.h"
#import "SCAppDelegate.h"
#import "sc_ios_bridge.h"
#import <QuartzCore/QuartzCore.h>

static const NSInteger kWipeAlertTag = 101;
static const NSInteger kServerAlertTag = 102;

static NSString *firstErrorMessage(NSArray *events, NSString *fallback) {
    for (NSDictionary *ev in events) {
        if ([ev[@"type"] isKindOfClass:[NSString class]] &&
            [ev[@"type"] isEqualToString:@"ERROR"] &&
            [ev[@"message"] isKindOfClass:[NSString class]] &&
            [ev[@"message"] length] > 0) {
            return ev[@"message"];
        }
    }
    return fallback;
}

@interface SCUnlockViewController ()
@property (nonatomic, assign) BOOL hasVault;
@property (nonatomic, assign) BOOL importMode;
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UITextField *aliasField;
@property (nonatomic, strong) UITextView *importBox;
@property (nonatomic, strong) UITextField *passField;
@property (nonatomic, strong) UITextField *confirmField;
@property (nonatomic, strong) UIButton *primaryButton;
@property (nonatomic, strong) UIButton *secondaryButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@end

@implementation SCUnlockViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"silentchat";
    self.view.backgroundColor = [UIColor colorWithRed:0.09f green:0.09f blue:0.11f alpha:1.0f];

    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Server"
                style:UIBarButtonItemStyleBordered
               target:self
               action:@selector(editServerURL)];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onKeyboardChange:)
                                                 name:UIKeyboardWillShowNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onKeyboardChange:)
                                                 name:UIKeyboardWillHideNotification
                                               object:nil];

    self.hasVault = sc_ios_bridge_has_vault([SCAppDelegate shared].bridge) != 0;
    [self buildUI];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onKeyboardChange:(NSNotification *)note {
    BOOL hiding = [note.name isEqualToString:UIKeyboardWillHideNotification];
    CGRect kbFrame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect localKb = [self.view convertRect:kbFrame fromView:nil];
    CGFloat kbH = hiding ? 0.0f : MAX(0.0f, self.view.bounds.size.height - localKb.origin.y);
    UIEdgeInsets insets = UIEdgeInsetsMake(0.0f, 0.0f, kbH + 12.0f, 0.0f);
    self.scrollView.contentInset = insets;
    self.scrollView.scrollIndicatorInsets = insets;
}

- (void)dismissKeyboard {
    [self.view endEditing:YES];
}

- (UITextField *)styledField:(NSString *)placeholder secure:(BOOL)secure frame:(CGRect)frame {
    UITextField *tf = [[UITextField alloc] initWithFrame:frame];
    tf.placeholder = placeholder;
    tf.secureTextEntry = secure;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.borderStyle = UITextBorderStyleNone;
    tf.backgroundColor = [UIColor whiteColor];
    tf.layer.cornerRadius = 6.0f;
    tf.layer.masksToBounds = YES;
    tf.contentVerticalAlignment = UIControlContentVerticalAlignmentCenter;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 10.0f, 1.0f)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    tf.rightView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 8.0f, 1.0f)];
    tf.rightViewMode = UITextFieldViewModeAlways;
    tf.textColor = [UIColor blackColor];
    tf.font = [UIFont systemFontOfSize:15.0f];
    tf.delegate = self;
    tf.returnKeyType = UIReturnKeyDone;
    return tf;
}

- (void)buildUI {
    for (UIView *v in [self.view.subviews copy]) [v removeFromSuperview];
    self.aliasField = nil;
    self.importBox = nil;
    self.passField = nil;
    self.confirmField = nil;

    CGFloat w = self.view.bounds.size.width;
    self.scrollView = [[UIScrollView alloc] initWithFrame:self.view.bounds];
    self.scrollView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.scrollView addGestureRecognizer:tap];
    [self.view addSubview:self.scrollView];

    CGFloat pad = 20.0f;
    CGFloat fw = w - pad * 2.0f;
    CGFloat y = 20.0f;

    UILabel *hdr = [[UILabel alloc] initWithFrame:CGRectMake(pad, y, fw, 26.0f)];
    hdr.backgroundColor = [UIColor clearColor];
    hdr.textColor = [UIColor whiteColor];
    hdr.font = [UIFont boldSystemFontOfSize:20.0f];
    hdr.textAlignment = NSTextAlignmentCenter;
    hdr.text = self.hasVault ? @"Unlock Vault" : (self.importMode ? @"Import Identity" : @"Create Identity");
    [self.scrollView addSubview:hdr];
    y += 30.0f;

    UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(pad, y, fw, 32.0f)];
    sub.backgroundColor = [UIColor clearColor];
    sub.textColor = [UIColor lightGrayColor];
    sub.font = [UIFont systemFontOfSize:12.0f];
    sub.textAlignment = NSTextAlignmentCenter;
    sub.numberOfLines = 2;
    sub.text = @"ML-KEM-768 + X25519 + SLH-DSA-128f\nPassphrase-encrypted (zero iOS Keychain)";
    [self.scrollView addSubview:sub];
    y += 40.0f;

    if (!self.hasVault && !self.importMode) {
        self.aliasField = [self styledField:@"username (lowercase)" secure:NO frame:CGRectMake(pad, y, fw, 36.0f)];
        [self.scrollView addSubview:self.aliasField];
        y += 46.0f;
    } else if (!self.hasVault && self.importMode) {
        UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeRoundedRect];
        pasteBtn.frame = CGRectMake(pad, y, fw, 32.0f);
        [pasteBtn setTitle:@"Paste Backup from Clipboard" forState:UIControlStateNormal];
        [pasteBtn addTarget:self action:@selector(pasteFromClipboard) forControlEvents:UIControlEventTouchUpInside];
        [self.scrollView addSubview:pasteBtn];
        y += 38.0f;

        self.importBox = [[UITextView alloc] initWithFrame:CGRectMake(pad, y, fw, 82.0f)];
        self.importBox.font = [UIFont fontWithName:@"Courier" size:12.0f];
        self.importBox.backgroundColor = [UIColor whiteColor];
        self.importBox.layer.cornerRadius = 6.0f;
        self.importBox.layer.masksToBounds = YES;
        self.importBox.textColor = [UIColor blackColor];
        self.importBox.autocorrectionType = UITextAutocorrectionTypeNo;
        self.importBox.autocapitalizationType = UITextAutocapitalizationTypeNone;
        NSString *clip = [UIPasteboard generalPasteboard].string;
        if (clip && [clip rangeOfString:@"sc2:"].location != NSNotFound) {
            self.importBox.text = clip;
        }
        [self.scrollView addSubview:self.importBox];
        y += 92.0f;
    }

    self.passField = [self styledField:@"passphrase" secure:YES frame:CGRectMake(pad, y, fw, 36.0f)];
    [self.scrollView addSubview:self.passField];
    y += 46.0f;

    if (!self.hasVault) {
        self.confirmField = [self styledField:@"confirm passphrase" secure:YES frame:CGRectMake(pad, y, fw, 36.0f)];
        [self.scrollView addSubview:self.confirmField];
        y += 46.0f;
    }

    self.primaryButton = [UIButton buttonWithType:UIButtonTypeRoundedRect];
    self.primaryButton.frame = CGRectMake(pad, y, fw, 42.0f);
    [self.primaryButton setTitle:(self.hasVault ? @"Unlock" : (self.importMode ? @"Import & Login" : @"Register & Login"))
                        forState:UIControlStateNormal];
    [self.primaryButton addTarget:self action:@selector(onPrimaryTap) forControlEvents:UIControlEventTouchUpInside];
    [self.scrollView addSubview:self.primaryButton];
    y += 50.0f;

    self.secondaryButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.secondaryButton.frame = CGRectMake(pad, y, fw, 32.0f);
    self.secondaryButton.titleLabel.font = [UIFont systemFontOfSize:13.0f];
    [self.secondaryButton setTitleColor:[UIColor colorWithRed:0.6f green:0.75f blue:1.0f alpha:1.0f]
                               forState:UIControlStateNormal];
    if (self.hasVault) {
        [self.secondaryButton setTitle:@"Wipe Local Vault..." forState:UIControlStateNormal];
        [self.secondaryButton addTarget:self action:@selector(confirmWipe) forControlEvents:UIControlEventTouchUpInside];
    } else {
        [self.secondaryButton setTitle:(self.importMode ? @"Create New Identity Instead" : @"Import Identity Backup")
                              forState:UIControlStateNormal];
        [self.secondaryButton addTarget:self action:@selector(toggleImportMode) forControlEvents:UIControlEventTouchUpInside];
    }
    [self.scrollView addSubview:self.secondaryButton];
    y += 38.0f;

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    self.spinner.center = CGPointMake(w * 0.5f, y + 10.0f);
    self.spinner.hidesWhenStopped = YES;
    [self.scrollView addSubview:self.spinner];
    y += 26.0f;

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(pad, y, fw, 52.0f)];
    self.statusLabel.backgroundColor = [UIColor clearColor];
    self.statusLabel.textColor = [UIColor colorWithRed:1.0f green:0.55f blue:0.55f alpha:1.0f];
    self.statusLabel.font = [UIFont systemFontOfSize:13.0f];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.numberOfLines = 3;
    [self.scrollView addSubview:self.statusLabel];

    self.scrollView.contentSize = CGSizeMake(w, y + 68.0f);
}

- (void)pasteFromClipboard {
    NSString *clip = [UIPasteboard generalPasteboard].string;
    if (clip.length > 0) {
        self.importBox.text = clip;
    } else {
        [self setBusy:NO message:@"Clipboard is empty."];
    }
}

- (void)toggleImportMode {
    self.importMode = !self.importMode;
    [self buildUI];
}

- (void)setBusy:(BOOL)busy message:(NSString *)msg {
    self.primaryButton.enabled = !busy;
    self.secondaryButton.enabled = !busy;
    self.statusLabel.text = msg ?: @"";
    self.statusLabel.textColor = busy
        ? [UIColor lightGrayColor]
        : [UIColor colorWithRed:1.0f green:0.55f blue:0.55f alpha:1.0f];
    if (busy) [self.spinner startAnimating];
    else [self.spinner stopAnimating];
}

- (void)onPrimaryTap {
    [self.view endEditing:YES];
    NSString *pass = self.passField.text ?: @"";
    if (pass.length == 0) {
        [self setBusy:NO message:@"Enter your passphrase."];
        return;
    }

    SCAppDelegate *app = [SCAppDelegate shared];
    if (self.hasVault) {
        [self setBusy:YES message:@"Deriving Argon2id key & unlocking..."];
        dispatch_async(app.workerQueue, ^{
            sc_status rc = sc_ios_bridge_unlock(app.bridge, [pass UTF8String]);
            if (rc == SC_OK) {
                NSDictionary *st = [app currentStatus];
                if (![st[@"hasToken"] boolValue]) {
                    sc_ios_bridge_authenticate_and_pump(app.bridge);
                }
                sc_ios_bridge_sync_and_pump(app.bridge);
                [app drainEventsAndNotify];
            }
            dispatch_async(dispatch_get_main_queue(), ^{
                if (rc == SC_OK) {
                    [app showChatList];
                } else {
                    [self setBusy:NO message:[NSString stringWithUTF8String:sc_status_string(rc)]];
                }
            });
        });
        return;
    }

    NSString *confirm = self.confirmField.text ?: @"";
    if (![pass isEqualToString:confirm]) {
        [self setBusy:NO message:@"Passphrases do not match."];
        return;
    }

    if (self.importMode) {
        NSString *backup = self.importBox.text ?: @"";
        if ([backup rangeOfString:@"sc2:"].location == NSNotFound) {
            [self setBusy:NO message:@"Paste your # SilentChat identity + sc2: backup."];
            return;
        }
        [self setBusy:YES message:@"Importing identity & authenticating..."];
        dispatch_async(app.workerQueue, ^{
            sc_status rc = sc_ios_bridge_import_identity(app.bridge, [backup UTF8String], [pass UTF8String]);
            NSArray *events = @[];
            BOOL authed = NO;
            if (rc == SC_OK) {
                rc = sc_ios_bridge_authenticate_and_pump(app.bridge);
                events = [app drainEventsAndNotify];
                authed = [[app currentStatus][@"hasToken"] boolValue];
            }
            if (rc == SC_OK && authed) {
                sc_ios_bridge_sync_and_pump(app.bridge);
                [app drainEventsAndNotify];
            } else {
                sc_ios_bridge_wipe(app.bridge);
            }
            NSString *errText = (rc != SC_OK)
                ? [NSString stringWithUTF8String:sc_status_string(rc)]
                : firstErrorMessage(events, @"Login failed. Check server URL and network.");
            dispatch_async(dispatch_get_main_queue(), ^{
                if (rc == SC_OK && authed) {
                    [app showChatList];
                } else {
                    [self setBusy:NO message:errText];
                }
            });
        });
    } else {
        NSString *alias = [[self.aliasField.text ?: @"" stringByTrimmingCharactersInSet:
                            [NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
        if (alias.length == 0) {
            [self setBusy:NO message:@"Enter a username."];
            return;
        }
        [self setBusy:YES message:@"Generating post-quantum identity & registering..."];
        dispatch_async(app.workerQueue, ^{
            sc_status rc = sc_ios_bridge_create_identity(app.bridge, [alias UTF8String], [pass UTF8String]);
            NSArray *events = @[];
            BOOL authed = NO;
            if (rc == SC_OK) {
                rc = sc_ios_bridge_authenticate_and_pump(app.bridge);
                events = [app drainEventsAndNotify];
                authed = [[app currentStatus][@"hasToken"] boolValue];
            }
            if (rc == SC_OK && authed) {
                sc_ios_bridge_sync_and_pump(app.bridge);
                [app drainEventsAndNotify];
            } else {
                /* Do not leave an unregistered fresh vault stranded on disk */
                sc_ios_bridge_wipe(app.bridge);
            }
            NSString *errText = (rc != SC_OK)
                ? [NSString stringWithUTF8String:sc_status_string(rc)]
                : firstErrorMessage(events, @"Registration failed. Check server URL and network.");
            dispatch_async(dispatch_get_main_queue(), ^{
                if (rc == SC_OK && authed) {
                    [app showChatList];
                } else {
                    [self setBusy:NO message:errText];
                }
            });
        });
    }
}

- (void)confirmWipe {
    UIAlertView *av = [[UIAlertView alloc]
        initWithTitle:@"Wipe Local Vault?"
              message:@"Deletes all local keys, messages, and contact pins on this iPod. Make sure you have an identity backup!"
             delegate:self
    cancelButtonTitle:@"Cancel"
    otherButtonTitles:@"Wipe Everything", nil];
    av.tag = kWipeAlertTag;
    [av show];
}

- (void)editServerURL {
    UIAlertView *av = [[UIAlertView alloc]
        initWithTitle:@"SilentChat Server"
              message:@"Enter API base URL:"
             delegate:self
    cancelButtonTitle:@"Cancel"
    otherButtonTitles:@"Save", nil];
    av.alertViewStyle = UIAlertViewStylePlainTextInput;
    av.tag = kServerAlertTag;
    [av textFieldAtIndex:0].text = [[SCAppDelegate shared] serverURL];
    [av show];
}

- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == alertView.cancelButtonIndex) return;
    if (alertView.tag == kWipeAlertTag) {
        SCAppDelegate *app = [SCAppDelegate shared];
        dispatch_async(app.workerQueue, ^{
            sc_ios_bridge_wipe(app.bridge);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.hasVault = NO;
                self.importMode = NO;
                [self buildUI];
            });
        });
    } else if (alertView.tag == kServerAlertTag) {
        NSString *url = [alertView textFieldAtIndex:0].text;
        [[SCAppDelegate shared] setServerURL:url];
        self.hasVault = sc_ios_bridge_has_vault([SCAppDelegate shared].bridge) != 0;
        [self buildUI];
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

@end
