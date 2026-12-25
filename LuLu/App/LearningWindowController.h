//
//  file: LearningWindowController.h
//  project: lulu (main app)
//  description: window listing programs in (per-app) learning mode (header)
//

@import Cocoa;

@interface LearningWindowController : NSWindowController <NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate>

//configure (UI)
// (re)loads sessions, and keeps them refreshed until window is closed
-(void)configure;

//format a session's status, e.g. "Learning · 12 min left · 3 rules"
// also used by the rules window
+(NSString*)statusForSession:(NSDictionary*)session;

@end
