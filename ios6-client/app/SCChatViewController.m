#import "SCChatViewController.h"
#import "SCAppDelegate.h"
#import "sc_ios_bridge.h"
#import <AVFoundation/AVFoundation.h>
#import <MediaPlayer/MediaPlayer.h>
#import <MobileCoreServices/MobileCoreServices.h>
#import <QuartzCore/QuartzCore.h>

static const CGFloat kComposerHeight = 44.0f;
static const uint32_t kInitialPageLimit = 30u;
static const NSUInteger kMaxVideoBytes = 14u * 1024u * 1024u;

static NSString *sanitizeFilename(NSString *name, NSString *fallback) {
    NSString *base = [name lastPathComponent];
    if (base.length == 0 || [base isEqualToString:@"."] || [base isEqualToString:@".."]) {
        return fallback;
    }
    return base;
}

static NSString *safeString(id obj) {
    return [obj isKindOfClass:[NSString class]] ? obj : @"";
}

static NSDictionary *safeDict(id obj) {
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

static UIImage *downscaleImage(UIImage *src, CGFloat maxDimension) {
    if (!src) return nil;
    CGSize sz = src.size;
    CGFloat maxSide = MAX(sz.width, sz.height);
    if (maxSide <= maxDimension || maxSide <= 0.0f) return src;
    CGFloat scale = maxDimension / maxSide;
    CGSize target = CGSizeMake(floorf(sz.width * scale), floorf(sz.height * scale));
    UIGraphicsBeginImageContextWithOptions(target, YES, 1.0f);
    [src drawInRect:CGRectMake(0.0f, 0.0f, target.width, target.height)];
    UIImage *resized = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return resized ?: src;
}

@interface SCChatViewController ()
@property (nonatomic, copy) NSString *peer;
@property (nonatomic, strong) NSArray *messages;
@property (nonatomic, assign) uint32_t pageLimit;
@property (nonatomic, strong) NSMutableDictionary *imageCache;
@property (nonatomic, strong) NSMutableSet *loadingBlobs;
@property (nonatomic, strong) NSDateFormatter *timeFormatter;
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) UIButton *loadOlderButton;
@property (nonatomic, strong) UIView *composerBar;
@property (nonatomic, strong) UITextField *inputField;
@property (nonatomic, strong) UIButton *sendButton;
@property (nonatomic, strong) NSTimer *pollTimer;
@property (nonatomic, assign) CGFloat keyboardHeight;
@property (nonatomic, copy) NSString *tempMediaPath;
@property (nonatomic, strong) UIDocumentInteractionController *docController;
@property (nonatomic, strong) UIImage *previewImage;
@end

@implementation SCChatViewController

- (instancetype)initWithPeer:(NSString *)peer {
    self = [super init];
    if (self) {
        _peer = [peer copy];
        _messages = @[];
        _pageLimit = kInitialPageLimit;
        _imageCache = [NSMutableDictionary dictionary];
        _loadingBlobs = [NSMutableSet set];
        _timeFormatter = [[NSDateFormatter alloc] init];
        [_timeFormatter setDateFormat:@"HH:mm"];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = [@"@" stringByAppendingString:self.peer];
    self.view.backgroundColor = [UIColor colorWithRed:0.09f green:0.09f blue:0.11f alpha:1.0f];

    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.backgroundColor = self.view.backgroundColor;
    self.tableView.separatorStyle = UITableViewCellSeparatorStyleNone;
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.tableView addGestureRecognizer:tap];
    [self.view addSubview:self.tableView];

    self.loadOlderButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.loadOlderButton.frame = CGRectMake(0.0f, 0.0f, 320.0f, 36.0f);
    self.loadOlderButton.titleLabel.font = [UIFont systemFontOfSize:13.0f];
    [self.loadOlderButton setTitleColor:[UIColor colorWithRed:0.55f green:0.75f blue:1.0f alpha:1.0f]
                               forState:UIControlStateNormal];
    [self.loadOlderButton setTitle:@"Load Older Messages" forState:UIControlStateNormal];
    [self.loadOlderButton addTarget:self action:@selector(loadOlderMessages) forControlEvents:UIControlEventTouchUpInside];

    self.composerBar = [[UIView alloc] initWithFrame:CGRectZero];
    self.composerBar.backgroundColor = [UIColor colorWithRed:0.14f green:0.14f blue:0.17f alpha:1.0f];
    [self.view addSubview:self.composerBar];

    UIButton *camBtn = [UIButton buttonWithType:UIButtonTypeRoundedRect];
    camBtn.frame = CGRectMake(6.0f, 7.0f, 38.0f, 30.0f);
    [camBtn setTitle:@"+" forState:UIControlStateNormal];
    [camBtn addTarget:self action:@selector(pickAttachment) forControlEvents:UIControlEventTouchUpInside];
    [self.composerBar addSubview:camBtn];

    self.inputField = [[UITextField alloc] initWithFrame:CGRectZero];
    self.inputField.borderStyle = UITextBorderStyleNone;
    self.inputField.backgroundColor = [UIColor whiteColor];
    self.inputField.layer.cornerRadius = 6.0f;
    self.inputField.layer.masksToBounds = YES;
    self.inputField.contentVerticalAlignment = UIControlContentVerticalAlignmentCenter;
    self.inputField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 10.0f, 1.0f)];
    self.inputField.leftViewMode = UITextFieldViewModeAlways;
    self.inputField.rightView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 8.0f, 1.0f)];
    self.inputField.rightViewMode = UITextFieldViewModeAlways;
    self.inputField.textColor = [UIColor blackColor];
    self.inputField.placeholder = @"Message...";
    self.inputField.font = [UIFont systemFontOfSize:15.0f];
    self.inputField.returnKeyType = UIReturnKeySend;
    self.inputField.delegate = self;
    [self.composerBar addSubview:self.inputField];

    self.sendButton = [UIButton buttonWithType:UIButtonTypeRoundedRect];
    [self.sendButton setTitle:@"Send" forState:UIControlStateNormal];
    [self.sendButton addTarget:self action:@selector(sendCurrentText) forControlEvents:UIControlEventTouchUpInside];
    [self.composerBar addSubview:self.sendButton];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(reloadMessages)
                                                 name:SCClientDidUpdateNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onKeyboardChange:)
                                                 name:UIKeyboardWillShowNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onKeyboardChange:)
                                                 name:UIKeyboardWillHideNotification
                                               object:nil];

    [self layoutSubviews];
    [self reloadMessages];
}

- (void)didReceiveMemoryWarning {
    [super didReceiveMemoryWarning];
    [self.imageCache removeAllObjects];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self markRead];
    [self.pollTimer invalidate];
    self.pollTimer = [NSTimer scheduledTimerWithTimeInterval:3.0
                                                      target:self
                                                    selector:@selector(syncNow)
                                                    userInfo:nil
                                                     repeats:YES];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.pollTimer invalidate];
    self.pollTimer = nil;
}

- (void)cleanupTempMedia {
    if (self.tempMediaPath.length > 0) {
        [[NSFileManager defaultManager] removeItemAtPath:self.tempMediaPath error:nil];
        self.tempMediaPath = nil;
    }
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self.pollTimer invalidate];
    [self cleanupTempMedia];
}

- (void)dismissKeyboard {
    [self.inputField resignFirstResponder];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self layoutSubviews];
}

- (void)layoutSubviews {
    CGRect b = self.view.bounds;
    CGFloat barY = b.size.height - kComposerHeight - self.keyboardHeight;
    self.tableView.frame = CGRectMake(0.0f, 0.0f, b.size.width, MAX(0.0f, barY));
    self.composerBar.frame = CGRectMake(0.0f, barY, b.size.width, kComposerHeight);
    self.sendButton.frame = CGRectMake(b.size.width - 62.0f, 7.0f, 56.0f, 30.0f);
    self.inputField.frame = CGRectMake(50.0f, 7.0f, b.size.width - 118.0f, 30.0f);
}

- (void)onKeyboardChange:(NSNotification *)note {
    BOOL hiding = [note.name isEqualToString:UIKeyboardWillHideNotification];
    CGRect kbFrame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect localKb = [self.view convertRect:kbFrame fromView:nil];
    self.keyboardHeight = hiding ? 0.0f : MAX(0.0f, self.view.bounds.size.height - localKb.origin.y);
    double dur = [note.userInfo[UIKeyboardAnimationDurationUserInfoKey] doubleValue];
    [UIView animateWithDuration:dur animations:^{
        [self layoutSubviews];
    } completion:^(BOOL finished) {
        (void)finished;
        if (!hiding) [self scrollToBottomAnimated:NO];
    }];
}

- (void)markRead {
    SCAppDelegate *app = [SCAppDelegate shared];
    if (app.bridge) {
        sc_ios_bridge_mark_read(app.bridge, [self.peer UTF8String]);
    }
}

- (void)syncNow {
    SCAppDelegate *app = [SCAppDelegate shared];
    dispatch_async(app.workerQueue, ^{
        if (!app.bridge) return;
        sc_ios_bridge_sync_and_pump(app.bridge);
        [app drainEventsAndNotify];
    });
}

- (void)loadOlderMessages {
    self.pageLimit += kInitialPageLimit;
    [self reloadMessages];
}

- (void)reloadMessages {
    SCAppDelegate *app = [SCAppDelegate shared];
    if (!app.bridge) return;
    BOOL wasAtBottom = (self.tableView.contentOffset.y + self.tableView.bounds.size.height >=
                        self.tableView.contentSize.height - 40.0f) || self.messages.count == 0;

    char *raw = NULL;
    if (sc_ios_bridge_messages_json(app.bridge, [self.peer UTF8String], 0, 0, self.pageLimit + 1u, &raw) == SC_OK && raw) {
        NSData *d = [NSData dataWithBytes:raw length:strlen(raw)];
        id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        sc_free(raw);
        if ([parsed isKindOfClass:[NSArray class]]) {
            NSArray *arr = (NSArray *)parsed;
            BOOL hasMore = arr.count > self.pageLimit;
            self.messages = hasMore
                ? [arr subarrayWithRange:NSMakeRange(arr.count - self.pageLimit, self.pageLimit)]
                : arr;
            self.tableView.tableHeaderView = hasMore ? self.loadOlderButton : nil;
            [self.tableView reloadData];
            if (wasAtBottom) [self scrollToBottomAnimated:NO];
        }
    }
    [self markRead];
}

- (void)scrollToBottomAnimated:(BOOL)animated {
    if (self.messages.count == 0) return;
    NSIndexPath *last = [NSIndexPath indexPathForRow:(NSInteger)self.messages.count - 1 inSection:0];
    [self.tableView scrollToRowAtIndexPath:last atScrollPosition:UITableViewScrollPositionBottom animated:animated];
}

- (void)sendCurrentText {
    NSString *text = [self.inputField.text stringByTrimmingCharactersInSet:
                      [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (text.length == 0) return;
    self.inputField.text = @"";

    SCAppDelegate *app = [SCAppDelegate shared];
    NSString *peer = self.peer;
    /* Queue immediately so optimistic "Sending..." bubble appears before network I/O */
    sc_ios_bridge_queue_send_text(app.bridge, [peer UTF8String], [text UTF8String], NULL);
    [app drainEventsAndNotify];
    [self reloadMessages];
    [self scrollToBottomAnimated:YES];

    dispatch_async(app.workerQueue, ^{
        sc_ios_bridge_pump_http(app.bridge);
        [app drainEventsAndNotify];
    });
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    (void)textField;
    [self sendCurrentText];
    return NO;
}

- (void)pickAttachment {
    [self.inputField resignFirstResponder];
    UIActionSheet *sheet = [[UIActionSheet alloc]
        initWithTitle:@"Send Photo or Video"
             delegate:self
    cancelButtonTitle:@"Cancel"
destructiveButtonTitle:nil
    otherButtonTitles:@"Camera (Photo / Video)", @"Choose Existing", nil];
    [sheet showInView:self.view];
}

- (void)actionSheet:(UIActionSheet *)actionSheet clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == actionSheet.cancelButtonIndex) return;
    NSString *title = [actionSheet buttonTitleAtIndex:buttonIndex];
    UIImagePickerControllerSourceType src = [title hasPrefix:@"Camera"]
        ? UIImagePickerControllerSourceTypeCamera
        : UIImagePickerControllerSourceTypePhotoLibrary;
    if (![UIImagePickerController isSourceTypeAvailable:src]) return;

    UIImagePickerController *picker = [[UIImagePickerController alloc] init];
    picker.sourceType = src;
    NSArray *avail = [UIImagePickerController availableMediaTypesForSourceType:src];
    NSMutableArray *wanted = [NSMutableArray array];
    if ([avail containsObject:(NSString *)kUTTypeImage]) [wanted addObject:(NSString *)kUTTypeImage];
    if ([avail containsObject:(NSString *)kUTTypeMovie]) [wanted addObject:(NSString *)kUTTypeMovie];
    if (wanted.count > 0) picker.mediaTypes = wanted;
    picker.videoQuality = UIImagePickerControllerQualityTypeMedium;
    picker.videoMaximumDuration = 60.0;
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)sendVideoAtURL:(NSURL *)videoURL {
    if (!videoURL) return;
    SCAppDelegate *app = [SCAppDelegate shared];
    NSString *peer = self.peer;

    AVURLAsset *asset = [AVURLAsset URLAssetWithURL:videoURL options:nil];
    NSString *outPath = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"sc_out_%lld.mp4", (long long)([[NSDate date] timeIntervalSince1970] * 1000.0)]];
    [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
    NSURL *outURL = [NSURL fileURLWithPath:outPath];

    AVAssetExportSession *exporter = [[AVAssetExportSession alloc] initWithAsset:asset
                                                                      presetName:AVAssetExportPresetMediumQuality];
    if (!exporter || ![exporter.supportedFileTypes containsObject:AVFileTypeMPEG4]) {
        /* Fallback: send raw picked movie if MP4 export is unavailable */
        dispatch_async(app.workerQueue, ^{
            @autoreleasepool {
                NSData *raw = [NSData dataWithContentsOfURL:videoURL];
                if (!raw || raw.length == 0 || raw.length > kMaxVideoBytes) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [[[UIAlertView alloc] initWithTitle:@"Video Too Large"
                                                    message:@"Keep videos under 14 MB for the iPod's 256 MB RAM."
                                                   delegate:nil
                                          cancelButtonTitle:@"OK"
                                          otherButtonTitles:nil] show];
                    });
                    return;
                }
                sc_ios_bridge_queue_send_file(app.bridge, [peer UTF8String], "video.mov", "video/quicktime",
                                              (const uint8_t *)raw.bytes, raw.length, NULL);
                [app drainEventsAndNotify];
                sc_ios_bridge_pump_http(app.bridge);
                [app drainEventsAndNotify];
            }
        });
        return;
    }

    exporter.outputURL = outURL;
    exporter.outputFileType = AVFileTypeMPEG4;
    exporter.shouldOptimizeForNetworkUse = YES;
    [exporter exportAsynchronouslyWithCompletionHandler:^{
        if (exporter.status != AVAssetExportSessionStatusCompleted) {
            [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{
                [[[UIAlertView alloc] initWithTitle:@"Video Export Failed"
                                            message:(exporter.error.localizedDescription ?: @"Could not prepare video.")
                                           delegate:nil
                                  cancelButtonTitle:@"OK"
                                  otherButtonTitles:nil] show];
            });
            return;
        }
        dispatch_async(app.workerQueue, ^{
            @autoreleasepool {
                NSData *mp4 = [NSData dataWithContentsOfFile:outPath];
                [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
                if (!mp4 || mp4.length == 0) return;
                if (mp4.length > kMaxVideoBytes) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [[[UIAlertView alloc] initWithTitle:@"Video Too Large"
                                                    message:@"Keep videos under 14 MB (short clip) for the iPod's 256 MB RAM."
                                                   delegate:nil
                                          cancelButtonTitle:@"OK"
                                          otherButtonTitles:nil] show];
                    });
                    return;
                }
                sc_ios_bridge_queue_send_file(app.bridge, [peer UTF8String], "video.mp4", "video/mp4",
                                              (const uint8_t *)mp4.bytes, mp4.length, NULL);
                [app drainEventsAndNotify];
                sc_ios_bridge_pump_http(app.bridge);
                [app drainEventsAndNotify];
            }
        });
    }];
}

- (void)imagePickerController:(UIImagePickerController *)picker didFinishPickingMediaWithInfo:(NSDictionary *)info {
    NSString *mediaType = info[UIImagePickerControllerMediaType];
    UIImage *rawImg = info[UIImagePickerControllerOriginalImage];
    NSURL *videoURL = info[UIImagePickerControllerMediaURL];
    [picker dismissViewControllerAnimated:YES completion:nil];

    if ([mediaType isEqualToString:(NSString *)kUTTypeMovie] && videoURL) {
        [self sendVideoAtURL:videoURL];
        return;
    }
    if (!rawImg) return;

    SCAppDelegate *app = [SCAppDelegate shared];
    NSString *peer = self.peer;
    dispatch_async(app.workerQueue, ^{
        @autoreleasepool {
            UIImage *scaled = downscaleImage(rawImg, 1280.0f);
            NSData *jpeg = UIImageJPEGRepresentation(scaled, 0.75f);
            if (!jpeg) return;
            sc_ios_bridge_queue_send_file(
                app.bridge,
                [peer UTF8String],
                "photo.jpg",
                "image/jpeg",
                (const uint8_t *)jpeg.bytes,
                jpeg.length,
                NULL);
            [app drainEventsAndNotify];
            sc_ios_bridge_pump_http(app.bridge);
            [app drainEventsAndNotify];
        }
    });
}

- (void)imagePickerControllerDidCancel:(UIImagePickerController *)picker {
    [picker dismissViewControllerAnimated:YES completion:nil];
}

- (UIImage *)cachedOrLoadImageForBlob:(NSString *)blobId {
    if (blobId.length == 0) return nil;
    UIImage *cached = self.imageCache[blobId];
    if (cached) return cached;
    if ([self.loadingBlobs containsObject:blobId]) return nil;

    [self.loadingBlobs addObject:blobId];
    SCAppDelegate *app = [SCAppDelegate shared];
    dispatch_async(app.workerQueue, ^{
        uint8_t *raw = NULL;
        size_t len = 0;
        UIImage *img = nil;
        if (sc_ios_bridge_read_media(app.bridge, [blobId UTF8String], &raw, &len) == SC_OK && raw) {
            NSData *d = [NSData dataWithBytes:raw length:len];
            sc_free(raw);
            img = [UIImage imageWithData:d];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.loadingBlobs removeObject:blobId];
            if (img) {
                if (self.imageCache.count > 24) [self.imageCache removeAllObjects];
                self.imageCache[blobId] = img;
                [self.tableView reloadData];
            }
        });
    });
    return nil;
}

#pragma mark - UITableViewDataSource & Delegate

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView; (void)section;
    return (NSInteger)self.messages.count;
}

- (NSString *)displayTextForMessage:(NSDictionary *)msg {
    NSString *body = safeString(msg[@"text"]);
    NSDictionary *att = safeDict(msg[@"attachment"]);
    if (att && body.length == 0) {
        NSString *name = safeString(att[@"name"]);
        NSString *mime = safeString(att[@"type"]);
        if ([mime hasPrefix:@"video/"]) {
            body = [NSString stringWithFormat:@"▶ %@\nTap to play video", name.length > 0 ? name : @"video.mp4"];
        } else if ([mime hasPrefix:@"image/"]) {
            body = name.length > 0 ? name : @"Photo";
        } else {
            body = [NSString stringWithFormat:@"[%@]\nTap to open", name.length > 0 ? name : @"Attachment"];
        }
    }
    NSString *status = safeString(msg[@"status"]);
    if ([status isEqualToString:@"sending"]) {
        return [body stringByAppendingString:@"\nSending..."];
    }
    if ([status isEqualToString:@"failed"]) {
        return [body stringByAppendingString:@"\nFailed — tap to retry"];
    }
    return body;
}

- (NSString *)timeStringForMessage:(NSDictionary *)msg {
    id tsObj = msg[@"timestamp"];
    if (![tsObj isKindOfClass:[NSNumber class]]) return @"";
    double ms = [tsObj doubleValue];
    if (ms <= 0.0) return @"";
    return [self.timeFormatter stringFromDate:[NSDate dateWithTimeIntervalSince1970:ms / 1000.0]];
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    NSDictionary *msg = safeDict(self.messages[(NSUInteger)indexPath.row]);
    NSDictionary *att = safeDict(msg[@"attachment"]);
    BOOL isImg = [safeString(att[@"type"]) hasPrefix:@"image/"];
    NSString *txt = [self displayTextForMessage:msg];
    CGFloat maxW = tableView.bounds.size.width * 0.72f - 20.0f;
    CGSize sz = [txt sizeWithFont:[UIFont systemFontOfSize:15.0f]
                constrainedToSize:CGSizeMake(maxW, 2000.0f)
                    lineBreakMode:NSLineBreakByWordWrapping];
    return MAX(48.0f, sz.height + 38.0f + (isImg ? 150.0f : 0.0f));
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *kBubbleId = @"SCBubbleCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:kBubbleId];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:kBubbleId];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.backgroundColor = [UIColor clearColor];

        UIView *bubble = [[UIView alloc] initWithFrame:CGRectZero];
        bubble.tag = 10;
        bubble.layer.cornerRadius = 10.0f;
        bubble.clipsToBounds = YES;
        [cell.contentView addSubview:bubble];

        UIImageView *iv = [[UIImageView alloc] initWithFrame:CGRectZero];
        iv.tag = 11;
        iv.contentMode = UIViewContentModeScaleAspectFill;
        iv.backgroundColor = [UIColor colorWithWhite:0.12f alpha:1.0f];
        iv.clipsToBounds = YES;
        [bubble addSubview:iv];

        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectZero];
        lbl.tag = 12;
        lbl.backgroundColor = [UIColor clearColor];
        lbl.font = [UIFont systemFontOfSize:15.0f];
        lbl.numberOfLines = 0;
        lbl.lineBreakMode = NSLineBreakByWordWrapping;
        [bubble addSubview:lbl];

        UILabel *timeLbl = [[UILabel alloc] initWithFrame:CGRectZero];
        timeLbl.tag = 13;
        timeLbl.backgroundColor = [UIColor clearColor];
        timeLbl.font = [UIFont systemFontOfSize:10.0f];
        timeLbl.textColor = [UIColor colorWithWhite:1.0f alpha:0.65f];
        timeLbl.textAlignment = NSTextAlignmentRight;
        [bubble addSubview:timeLbl];
    }

    NSDictionary *msg = safeDict(self.messages[(NSUInteger)indexPath.row]);
    BOOL isSent = [safeString(msg[@"sender"]) isEqualToString:@"Me"];
    BOOL isFailed = [safeString(msg[@"status"]) isEqualToString:@"failed"];
    NSDictionary *att = safeDict(msg[@"attachment"]);
    BOOL isImg = [safeString(att[@"type"]) hasPrefix:@"image/"];

    UIView *bubble = [cell.contentView viewWithTag:10];
    UIImageView *iv = (UIImageView *)[bubble viewWithTag:11];
    UILabel *lbl = (UILabel *)[bubble viewWithTag:12];
    UILabel *timeLbl = (UILabel *)[bubble viewWithTag:13];

    NSString *txt = [self displayTextForMessage:msg];
    CGFloat maxW = tableView.bounds.size.width * 0.72f - 20.0f;
    CGSize sz = [txt sizeWithFont:lbl.font
                constrainedToSize:CGSizeMake(maxW, 2000.0f)
                    lineBreakMode:NSLineBreakByWordWrapping];

    CGFloat bw = MAX(sz.width + 20.0f, isImg ? 180.0f : 64.0f);
    CGFloat imgH = isImg ? 140.0f : 0.0f;
    CGFloat bh = sz.height + 30.0f + imgH + (isImg ? 6.0f : 0.0f);
    CGFloat bx = isSent ? (tableView.bounds.size.width - bw - 10.0f) : 10.0f;

    bubble.frame = CGRectMake(bx, 4.0f, bw, bh);
    bubble.backgroundColor = isFailed
        ? [UIColor colorWithRed:0.55f green:0.16f blue:0.16f alpha:1.0f]
        : (isSent
            ? [UIColor colorWithRed:0.16f green:0.45f blue:0.88f alpha:1.0f]
            : [UIColor colorWithRed:0.20f green:0.20f blue:0.24f alpha:1.0f]);

    if (isImg) {
        iv.hidden = NO;
        iv.frame = CGRectMake(0.0f, 0.0f, bw, imgH);
        iv.image = [self cachedOrLoadImageForBlob:safeString(att[@"blobId"])];
    } else {
        iv.hidden = YES;
        iv.image = nil;
    }

    lbl.text = txt;
    lbl.textColor = [UIColor whiteColor];
    lbl.frame = CGRectMake(10.0f, imgH + 8.0f, bw - 20.0f, sz.height + 2.0f);

    timeLbl.text = [self timeStringForMessage:msg];
    timeLbl.frame = CGRectMake(10.0f, bh - 16.0f, bw - 18.0f, 12.0f);
    return cell;
}

- (void)onMovieFinished:(NSNotification *)note {
    [[NSNotificationCenter defaultCenter] removeObserver:self
                                                    name:MPMoviePlayerPlaybackDidFinishNotification
                                                  object:note.object];
    [self cleanupTempMedia];
}

- (void)closeImagePreview {
    self.previewImage = nil;
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)savePreviewImage {
    if (!self.previewImage) return;
    UIImageWriteToSavedPhotosAlbum(self.previewImage, nil, NULL, NULL);
    [[[UIAlertView alloc] initWithTitle:@"Saved"
                                message:@"Photo saved to Camera Roll."
                               delegate:nil
                      cancelButtonTitle:@"OK"
                      otherButtonTitles:nil] show];
}

- (void)openAttachment:(NSDictionary *)att {
    NSString *blobId = safeString(att[@"blobId"]);
    if (blobId.length == 0) return;
    NSString *mime = safeString(att[@"type"]);
    NSString *name = safeString(att[@"name"]);
    SCAppDelegate *app = [SCAppDelegate shared];

    dispatch_async(app.workerQueue, ^{
        @autoreleasepool {
            uint8_t *raw = NULL;
            size_t len = 0;
            if (sc_ios_bridge_read_media(app.bridge, [blobId UTF8String], &raw, &len) != SC_OK || !raw || len == 0) {
                if (raw) sc_free(raw);
                dispatch_async(dispatch_get_main_queue(), ^{
                    [[[UIAlertView alloc] initWithTitle:@"Unavailable"
                                                message:@"Could not decrypt attachment from local vault."
                                               delegate:nil
                                      cancelButtonTitle:@"OK"
                                      otherButtonTitles:nil] show];
                });
                return;
            }
            NSData *data = [NSData dataWithBytes:raw length:len];
            sc_free(raw);

            if ([mime hasPrefix:@"image/"]) {
                UIImage *img = [UIImage imageWithData:data];
                if (!img) return;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.previewImage = img;
                    UIViewController *vc = [[UIViewController alloc] init];
                    vc.view.backgroundColor = [UIColor blackColor];
                    vc.title = name.length > 0 ? name : @"Photo";
                    UIImageView *iv = [[UIImageView alloc] initWithFrame:vc.view.bounds];
                    iv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
                    iv.contentMode = UIViewContentModeScaleAspectFit;
                    iv.image = img;
                    [vc.view addSubview:iv];
                    vc.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
                        initWithTitle:@"Close"
                                style:UIBarButtonItemStyleBordered
                               target:self
                               action:@selector(closeImagePreview)];
                    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
                        initWithTitle:@"Save"
                                style:UIBarButtonItemStyleDone
                               target:self
                               action:@selector(savePreviewImage)];
                    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
                    nav.navigationBar.barStyle = UIBarStyleBlack;
                    [self presentViewController:nav animated:YES completion:nil];
                });
                return;
            }

            NSString *fallbackName = [mime hasPrefix:@"video/"] ? @"video.mp4" : @"file.bin";
            NSString *safeName = sanitizeFilename(name, fallbackName);
            if ([mime hasPrefix:@"video/"] && [safeName pathExtension].length == 0) {
                safeName = [safeName stringByAppendingPathExtension:@"mp4"];
            }
            NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:
                                 [NSString stringWithFormat:@"sc_view_%lld_%@",
                                  (long long)([[NSDate date] timeIntervalSince1970] * 1000.0), safeName]];
            [data writeToFile:tmpPath atomically:YES];

            dispatch_async(dispatch_get_main_queue(), ^{
                [self cleanupTempMedia];
                self.tempMediaPath = tmpPath;
                NSURL *fileURL = [NSURL fileURLWithPath:tmpPath];
                if ([mime hasPrefix:@"video/"]) {
                    MPMoviePlayerViewController *playerVC = [[MPMoviePlayerViewController alloc] initWithContentURL:fileURL];
                    [[NSNotificationCenter defaultCenter] addObserver:self
                                                             selector:@selector(onMovieFinished:)
                                                                 name:MPMoviePlayerPlaybackDidFinishNotification
                                                               object:playerVC.moviePlayer];
                    [self presentMoviePlayerViewControllerAnimated:playerVC];
                } else {
                    self.docController = [UIDocumentInteractionController interactionControllerWithURL:fileURL];
                    self.docController.delegate = self;
                    if (![self.docController presentPreviewAnimated:YES]) {
                        [self.docController presentOptionsMenuFromRect:self.view.bounds inView:self.view animated:YES];
                    }
                }
            });
        }
    });
}

- (UIViewController *)documentInteractionControllerViewControllerForPreview:(UIDocumentInteractionController *)controller {
    (void)controller;
    return self;
}

- (void)documentInteractionControllerDidEndPreview:(UIDocumentInteractionController *)controller {
    (void)controller;
    [self cleanupTempMedia];
}

- (void)documentInteractionControllerDidDismissOptionsMenu:(UIDocumentInteractionController *)controller {
    (void)controller;
    [self cleanupTempMedia];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView;
    NSDictionary *msg = safeDict(self.messages[(NSUInteger)indexPath.row]);
    NSString *cid = safeString(msg[@"clientMsgId"]);
    if ([safeString(msg[@"status"]) isEqualToString:@"failed"] && cid.length > 0) {
        NSString *peer = self.peer;
        SCAppDelegate *app = [SCAppDelegate shared];
        sc_ios_bridge_queue_retry(app.bridge, [peer UTF8String], [cid UTF8String]);
        [app drainEventsAndNotify];
        [self reloadMessages];
        dispatch_async(app.workerQueue, ^{
            sc_ios_bridge_pump_http(app.bridge);
            [app drainEventsAndNotify];
        });
        return;
    }
    NSDictionary *att = safeDict(msg[@"attachment"]);
    if (att) {
        [self openAttachment:att];
    }
}

@end
