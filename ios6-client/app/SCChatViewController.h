#import <UIKit/UIKit.h>

@interface SCChatViewController : UIViewController <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate, UIImagePickerControllerDelegate, UINavigationControllerDelegate, UIActionSheetDelegate, UIDocumentInteractionControllerDelegate>

- (instancetype)initWithPeer:(NSString *)peer;

@end
