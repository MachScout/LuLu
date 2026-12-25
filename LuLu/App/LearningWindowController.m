//
//  file: LearningWindowController.m
//  project: lulu (main app)
//  description: window listing programs in (per-app) learning mode
//               each w/ time left, rules saved so far, and a 'Stop' button
//

@import OSLog;

#import "consts.h"
#import "utilities.h"
#import "AppDelegate.h"
#import "XPCDaemonClient.h"
#import "LearningWindowController.h"

//log handle
extern os_log_t logHandle;

//xpc for daemon comms
extern XPCDaemonClient* xpcDaemonClient;

//column ids
#define COLUMN_APP @"app"
#define COLUMN_STATUS @"status"
#define COLUMN_STOP @"stop"

@interface LearningWindowController ()

//sessions (from extension)
@property(nonatomic, retain)NSArray* sessions;

//table
@property(nonatomic, retain)NSTableView* tableView;

//shown when there are no sessions
@property(nonatomic, retain)NSTextField* emptyLabel;

//refresh timer
@property(nonatomic, retain)NSTimer* timer;

@end

@implementation LearningWindowController

-(id)init
{
    //window
    NSWindow* window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 520, 240)
                                                   styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskResizable
                                                     backing:NSBackingStoreBuffered
                                                       defer:YES];
    window.title = NSLocalizedString(@"Learning Mode", @"Learning Mode");
    window.contentMinSize = NSMakeSize(440, 160);
    window.releasedWhenClosed = NO;

    self = [super initWithWindow:window];
    if(nil != self)
    {
        window.delegate = self;
        [self buildUI];
    }

    return self;
}

//build table, etc.
// program column takes the slack, status & stop columns are fixed
-(void)buildUI
{
    NSView* content = self.window.contentView;

    //table
    self.tableView = [[NSTableView alloc] initWithFrame:content.bounds];
    if(@available(macOS 11, *)) self.tableView.style = NSTableViewStylePlain;
    self.tableView.rowHeight = 44;
    self.tableView.intercellSpacing = NSMakeSize(8, 0);
    self.tableView.gridStyleMask = NSTableViewSolidHorizontalGridLineMask;
    self.tableView.selectionHighlightStyle = NSTableViewSelectionHighlightStyleNone;
    self.tableView.columnAutoresizingStyle = NSTableViewFirstColumnOnlyAutoresizingStyle;
    self.tableView.allowsColumnReordering = NO;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;

    //columns
    NSArray* columns = @[@[COLUMN_APP, NSLocalizedString(@"Program", @"Program"), @260],
                         @[COLUMN_STATUS, NSLocalizedString(@"Status", @"Status"), @110],
                         @[COLUMN_STOP, @"", @80]];
    for(NSArray* info in columns)
    {
        NSTableColumn* column = [[NSTableColumn alloc] initWithIdentifier:info[0]];
        column.title = info[1];
        column.width = [info[2] doubleValue];
        column.minWidth = [info[2] doubleValue];
        
        //only program column resizes
        if(YES == [info[0] isEqualToString:COLUMN_APP])
        {
            column.minWidth = 160;
            column.resizingMask = NSTableColumnAutoresizingMask;
        }
        else
        {
            column.maxWidth = column.width;
            column.resizingMask = NSTableColumnNoResizing;
        }
        [self.tableView addTableColumn:column];
    }

    //scroll view
    NSScrollView* scrollView = [[NSScrollView alloc] initWithFrame:content.bounds];
    scrollView.documentView = self.tableView;
    scrollView.hasVerticalScroller = YES;
    scrollView.autohidesScrollers = YES;
    scrollView.autoresizingMask = NSViewWidthSizable|NSViewHeightSizable;
    [content addSubview:scrollView];
    [self.tableView sizeToFit];

    //'empty' label
    // hidden until we know there are no sessions
    self.emptyLabel = [NSTextField wrappingLabelWithString:NSLocalizedString(@"No programs are learning. Start learning from a program's alert.", @"No programs are learning. Start learning from a program's alert.")];
    self.emptyLabel.hidden = YES;
    self.emptyLabel.textColor = NSColor.secondaryLabelColor;
    self.emptyLabel.alignment = NSTextAlignmentCenter;
    self.emptyLabel.frame = NSMakeRect(20, NSMidY(content.bounds) - 20, NSWidth(content.bounds) - 40, 40);
    self.emptyLabel.autoresizingMask = NSViewWidthSizable|NSViewMinYMargin|NSViewMaxYMargin;
    [content addSubview:self.emptyLabel];

    return;
}

//configure (UI)
// (re)loads sessions, and keeps them refreshed until window is closed
-(void)configure
{
    //(re)opening?
    // clear sessions from when it was last open, as they might have ended since
    if(YES != self.window.isVisible)
    {
        self.sessions = nil;
        self.emptyLabel.hidden = YES;
        [self.tableView reloadData];
    }

    //(re)load
    [self refresh];

    //refresh every second (time left)
    [self.timer invalidate];
    self.timer = [NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(refresh) userInfo:nil repeats:YES];

    return;
}

//(re)load sessions (async)
// if the same programs are (still) learning, only their status is updated
//  so rows (e.g. their 'Stop' buttons) aren't recreated every second
-(void)refresh
{
    [xpcDaemonClient getLearningSessions:^(NSArray* sessions)
    {
        //same programs (in same order)?
        BOOL same = [[self.sessions valueForKey:KEY_LEARN_KEY] isEqualToArray:[sessions valueForKey:KEY_LEARN_KEY]];
        
        //save
        self.sessions = sessions;
        self.emptyLabel.hidden = (0 != self.sessions.count);
        
        //update just status
        if(YES == same)
        {
            [self.tableView reloadDataForRowIndexes:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(0, self.sessions.count)]
                                      columnIndexes:[NSIndexSet indexSetWithIndex:[self.tableView columnWithIdentifier:COLUMN_STATUS]]];
        }
        //reload all
        else
        {
            [self.tableView reloadData];
        }
    }];
}

//on window close
// stop timer & set activation policy
-(void)windowWillClose:(NSNotification*)notification
{
    //stop timer
    [self.timer invalidate];
    self.timer = nil;

    //wait a bit (as window is still visible), then set activation policy
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [((AppDelegate*)[[NSApplication sharedApplication] delegate]) setActivationPolicy];
    });
}

//time left (e.g. '12 min left')
+(NSString*)timeLeftForSession:(NSDictionary*)session
{
    NSTimeInterval left = [session[KEY_LEARN_EXPIRATION] timeIntervalSinceNow];
    return (left < 60) ?
        NSLocalizedString(@"<1 min left", @"<1 min left") :
        [NSString stringWithFormat:NSLocalizedString(@"%ld min left", @"%ld min left"), (long)ceil(left/60)];
}

//rules saved (e.g. '3 rules')
+(NSString*)rulesForSession:(NSDictionary*)session
{
    NSInteger count = [session[KEY_LEARN_RULES] integerValue];
    return (1 == count) ?
        NSLocalizedString(@"1 rule", @"1 rule") :
        [NSString stringWithFormat:NSLocalizedString(@"%ld rules", @"%ld rules"), (long)count];
}

//format status (e.g. 'Learning · 12 min left · 3 rules')
+(NSString*)statusForSession:(NSDictionary*)session
{
    return [NSString stringWithFormat:NSLocalizedString(@"Learning · %@ · %@", @"Learning · %@ · %@"), [self timeLeftForSession:session], [self rulesForSession:session]];
}

#pragma mark table

-(NSInteger)numberOfRowsInTableView:(NSTableView*)tableView
{
    return self.sessions.count;
}

//two-line (title & detail) cell, vertically centered in row
-(NSTableCellView*)cellWithIcon:(NSImage*)image title:(NSString*)title detail:(NSString*)detail width:(CGFloat)width titleColor:(NSColor*)titleColor
{
    CGFloat height = self.tableView.rowHeight;
    NSTableCellView* cell = [[NSTableCellView alloc] initWithFrame:NSMakeRect(0, 0, width, height)];
    CGFloat x = 0;

    //icon
    if(nil != image)
    {
        NSImageView* icon = [NSImageView imageViewWithImage:image];
        icon.frame = NSMakeRect(4, (height - 28)/2, 28, 28);
        [cell addSubview:icon];
        x = 38;
    }

    //title
    NSTextField* titleField = [NSTextField labelWithString:title ?: @""];
    titleField.textColor = titleColor;
    titleField.lineBreakMode = NSLineBreakByTruncatingTail;
    titleField.frame = NSMakeRect(x, height/2, width - x, 17);
    titleField.autoresizingMask = NSViewWidthSizable;
    [cell addSubview:titleField];

    //detail
    NSTextField* detailField = [NSTextField labelWithString:detail ?: @""];
    detailField.font = [NSFont systemFontOfSize:11];
    detailField.textColor = NSColor.secondaryLabelColor;
    detailField.lineBreakMode = NSLineBreakByTruncatingMiddle;
    detailField.frame = NSMakeRect(x, height/2 - 16, width - x, 14);
    detailField.autoresizingMask = NSViewWidthSizable;
    [cell addSubview:detailField];

    return cell;
}

-(NSView*)tableView:(NSTableView*)tableView viewForTableColumn:(NSTableColumn*)tableColumn row:(NSInteger)row
{
    NSDictionary* session = self.sessions[row];
    NSString* path = session[KEY_LEARN_PATH];

    //program: icon, name & path
    if(YES == [tableColumn.identifier isEqualToString:COLUMN_APP])
    {
        return [self cellWithIcon:getIconForProcess(path) title:getProcessName(0, path) detail:path width:tableColumn.width titleColor:NSColor.labelColor];
    }

    //status: time left & rules
    if(YES == [tableColumn.identifier isEqualToString:COLUMN_STATUS])
    {
        return [self cellWithIcon:nil title:[LearningWindowController timeLeftForSession:session] detail:[LearningWindowController rulesForSession:session] width:tableColumn.width titleColor:NSColor.controlAccentColor];
    }

    //stop (in container, so it keeps its own size & is centered)
    CGFloat height = self.tableView.rowHeight;
    NSView* container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, tableColumn.width, height)];
    // note: tied to its session (not row), as rows might change while it's being clicked
    NSButton* stop = [NSButton buttonWithTitle:NSLocalizedString(@"Stop", @"Stop") target:self action:@selector(stop:)];
    stop.cell.representedObject = session[KEY_LEARN_KEY];
    [stop sizeToFit];
    CGFloat width = MAX(NSWidth(stop.frame), 64);
    stop.frame = NSMakeRect(tableColumn.width - width, (height - NSHeight(stop.frame))/2, width, NSHeight(stop.frame));
    stop.autoresizingMask = NSViewMinXMargin|NSViewMinYMargin|NSViewMaxYMargin;
    [container addSubview:stop];
    return container;
}

//stop learning
-(void)stop:(NSButton*)sender
{
    //session's key
    NSString* key = sender.cell.representedObject;

    //dbg msg
    os_log_debug(logHandle, "user stopped learning for %{public}@", key);

    //stop
    [xpcDaemonClient stopLearning:key];
    [self refresh];
}

@end
