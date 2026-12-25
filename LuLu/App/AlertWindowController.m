//
//  file: AlertWindowController.m
//  project: lulu
//  description: window controller for main firewall alert
//
//  created by Patrick Wardle
//  copyright (c) 2017 Objective-See. All rights reserved.
//

@import Foundation;
#import <sys/socket.h>

#import "consts.h"
#import "utilities.h"
#import "AppDelegate.h"
#import "XPCDaemonClient.h"
#import "AlertWindowController.h"

/* GLOBALS */

//log handle
extern os_log_t logHandle;

//xpc for daemon comms
extern XPCDaemonClient* xpcDaemonClient;

//alert (windows)
extern NSMutableDictionary* alerts;

//flipped view, so the learning section lays out top-down
@interface LearnSectionView : NSView
@end

@implementation LearnSectionView
-(BOOL)isFlipped { return YES; }
@end

@implementation AlertWindowController

@synthesize alert;
@synthesize processIcon;
@synthesize processName;
@synthesize ancestryButton;
@synthesize ancestryPopover;
@synthesize processHierarchy;
@synthesize virusTotalButton;
@synthesize signingInfoButton;

#define DEFAULT_WINDOW_HEIGHT 216

//center window
// also, transparency
-(void)awakeFromNib
{
    //center
    [self.window center];
    
    //full size content view for translucency
    // also clear 'resizable': the alert is a fixed two-state size (collapsed/expanded),
    // and its labels are fixed-frame, so user resizing would just truncate content
    self.window.styleMask = (self.window.styleMask | NSWindowStyleMaskFullSizeContentView) & ~NSWindowStyleMaskResizable;
    
    //title bar translucency
    self.window.titlebarAppearsTransparent = YES;
    
    //move via background
    self.window.movableByWindowBackground = YES;
    
    // A long executable name must truncate instead of widening the alert.
    [self.processName setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    //set hour formatter
    NSNumberFormatter *hoursFormatter = [[NSNumberFormatter alloc] init];
    hoursFormatter.minimum = @0;
    hoursFormatter.maximum = @23;
    hoursFormatter.allowsFloats = NO;
    self.ruleDurationHours.formatter = hoursFormatter;

    //set minute formatter
    NSNumberFormatter *minutesFormatter = [[NSNumberFormatter alloc] init];
    minutesFormatter.minimum = @0;
    minutesFormatter.maximum = @59;
    minutesFormatter.allowsFloats = NO;
    self.ruleDurationMinutes.formatter = minutesFormatter;
    
    return;
}

// Use native materials and controls while retaining the existing alert actions.
-(void)configureNativeAppearance
{
    self.processName.font = [NSFont systemFontOfSize:21 weight:NSFontWeightSemibold];
    self.processName.lineBreakMode = NSLineBreakByTruncatingTail;
    self.processName.toolTip = self.processName.stringValue;
    self.alertMessage.font = [NSFont systemFontOfSize:15];
    self.alertMessage.textColor = NSColor.labelColor;
    self.alertMessage.textContainerInset = NSZeroSize;
    self.alertMessage.enclosingScrollView.drawsBackground = NO;

    NSView* content = self.window.contentView;
    for(NSView* view in content.subviews)
    {
        if([view isKindOfClass:NSButton.class] && ((NSButton*)view).action == @selector(handleUserResponse:))
            ((NSButton*)view).font = [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    }

    // Keep older SDKs and the macOS 10.15 deployment target supported.
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 260000
    if(@available(macOS 26.0, *))
    {
        //(liquid) glass
        // wraps content view, and gives the block/allow (push) buttons glass bezels
        // note: the inspection buttons (signing info, ancestry, VirusTotal) are borderless, so stay as plain icons
        applyGlass(self.window);

        // 'expires in' (HH/mm) fields: drop the bezel & draw a flat (control-colored) rounded background
        // ...on glass, the system bezel is always drawn as a dark/opaque box, regardless of
        //    'bezelStyle', 'drawsBackground', or 'backgroundColor' (verified on macOS 26/27)
        for(NSTextField* field in @[self.ruleDurationHours, self.ruleDurationMinutes])
        {
            field.bezeled = NO;
            field.drawsBackground = NO;
            field.alignment = NSTextAlignmentCenter;
            // w/o a bezel, the (scrollable) cell top-aligns its text; single-line mode vertically centers it
            field.usesSingleLineMode = YES;
            field.wantsLayer = YES;
            field.layer.cornerRadius = 6;
            field.layer.backgroundColor = NSColor.controlColor.CGColor;
        }
    }
#endif
}

//delegate method
// populate/configure alert window
-(void)windowDidLoad
{
    //process pid
    pid_t processID = 0;
    
    //process args
    NSMutableString* arguments = nil;

    //timestamp formatter
    NSDateFormatter *timeFormat = nil;
    
    //paragraph style
    NSMutableParagraphStyle* paragraphStyle = nil;
    
    //title attributes (for temporary label)
    NSMutableDictionary* titleAttributes = nil;
    
    //preferences
    NSDictionary* preferences = nil;
    
    //height
    NSUInteger height = 0;
    
    //url
    NSURL* url = nil;
    
    //selected duration
    NSInteger lastRuleDurationTag = 0;
    
    //init paragraph style
    paragraphStyle = [[NSMutableParagraphStyle alloc] init];
    
    //init dictionary for title attributes
    titleAttributes = [NSMutableDictionary dictionary];
    
    //extract process ID
    processID = [self.alert[KEY_PROCESS_ID] intValue];
    
    //get preferences
    preferences = [xpcDaemonClient getPreferences];
    
    //do we have access?
    // build hierarchy here
    if(0 == kill(processID, 0))
    {
        //extract
        self.processHierarchy = generateProcessHierarchy(processID);
        
        //dbg msg
        os_log_debug(logHandle, "(re)generated process hierarchy: %{public}@", self.processHierarchy);
    }
    else
    {
        //extract
        self.processHierarchy = alert[KEY_PROCESS_ANCESTORS];
    }
    
    //disable ancestory button if no ancestors
    if(0 == self.processHierarchy.count) 
    {
        //disable
        self.ancestryButton.enabled = NO;
    }
    
    //disable VirusTotal button if preference is set
    // this is enough, as all VT integration only occurs when user interacts with button
    if(YES == [preferences[PREF_NO_VT_MODE] boolValue])
    {
        //dbg msg
        os_log_debug(logHandle, "user has disabled VirusTotal integrations, so disabling VT button");
        
        //disable
        self.virusTotalButton.enabled = NO;
    }
    
    //default to using url
    // though we trim as we don't want the whole URL
    if(nil != self.alert[KEY_URL])
    {
        //init url
        url = [NSURL URLWithString:self.alert[KEY_URL]];
        
        //extract host
        self.endpoint = url.host;
    }
    //use (remote) host name
    // e.g. DNS name, delivered w/ flow
    else if(nil != self.alert[KEY_HOST_NAME])
    {
        //set
        self.endpoint = self.alert[KEY_HOST_NAME];
    }
    //use IP address
    else
    {
        //set
        self.endpoint = self.alert[KEY_HOST];
    }
    
    //sanity check
    if(nil == self.endpoint)
    {
        //set
        self.endpoint = NSLocalizedString(@"unknown", @"unknown");
    }
    
    /* TOP */
    
    //set process icon
    self.processIcon.image = getIconForProcess(self.alert[KEY_PATH]);
    
    //process signing info
    [self setSigningIcon];
    
    //set name
    self.processName.stringValue = self.alert[KEY_PROCESS_NAME];
    
    //ensure process name clips
    self.processName.wantsLayer = YES;
    self.processName.layer.masksToBounds = YES;
    
    //alert message
    self.alertMessage.string = [NSString stringWithFormat:NSLocalizedString(@"is connecting to %@", @"is connecting to %@"), self.endpoint];
    
    //set tooltip to full URL
    if(nil != url)
    {
        //use (full) URLs
        self.alertMessage.toolTip = [NSString stringWithFormat:NSLocalizedString(@"Full URL: %@", @"Full URL: %@"), url.absoluteString];
    }
    //showing (remote) host name?
    // set tooltip to underlying IP address
    else if(nil != self.alert[KEY_HOST_NAME])
    {
        //use IP
        self.alertMessage.toolTip = [NSString stringWithFormat:NSLocalizedString(@"IP Address: %@", @"IP Address: %@"), self.alert[KEY_HOST]];
    }
    
    /* BOTTOM (DETAILS) */
    
    //process pid
    self.processID.stringValue = [self.alert[KEY_PROCESS_ID] stringValue];

    //process args
    // none? means error
    if(0 == [self.alert[KEY_PROCESS_ARGS] count])
    {
        //unknown
        self.processArgs.stringValue = NSLocalizedString(@"unknown", @"unknown");
    }
    //process args
    // only one? means, argv[0] and none
    else if(1 == [self.alert[KEY_PROCESS_ARGS] count])
    {
        //none
        self.processArgs.stringValue = NSLocalizedString(@"none", @"none");
    }
    
    //process args
    // more than one? create string of all
    else
    {
        //alloc
        arguments = [NSMutableString string];
        
        //add each
        // but skip argv[0]
        for(NSUInteger i=0; i<[self.alert[KEY_PROCESS_ARGS] count]; i++)
        {
            //skip first
            if(0 == i) continue;
            
            //add arg
            [arguments appendFormat:@"%@ ", [self.alert[KEY_PROCESS_ARGS] objectAtIndex:i]];
        }
        
        //add to UI
        self.processArgs.stringValue = arguments;
    }
    
    //set tooltip
    self.processArgs.toolTip = [NSString stringWithFormat:NSLocalizedString(@"Process Arguments: %@", @"Process Arguments: %@"), self.processArgs.stringValue];
    
    //process path for normal processes
    if(YES != [self.alert[KEY_PROCESS_DELETED] boolValue])
    {
        //add as is
        self.processPath.string = self.alert[KEY_PATH];
    }
    //deleted processes
    // strike thru, so user knows
    else
    {
        //strike thru
        [self.processPath.textStorage setAttributedString: [[NSAttributedString alloc] initWithString:self.alert[KEY_PATH] attributes:@{NSStrikethroughStyleAttributeName:@(NSUnderlineStyleSingle)}]];
    }
    
    //set wrapping
    [self setWrapping:self.processPath];
    
    //set tooltip
    self.processPath.toolTip = [NSString stringWithFormat:NSLocalizedString(@"Process Path: %@", @"Process Path: %@"), self.processPath.string];
    
    //ensure process path clips
    self.processPath.wantsLayer = YES;
    self.processPath.layer.masksToBounds = YES;
        
    //ip address
    self.ipAddress.stringValue = (nil != self.alert[KEY_HOST]) ? self.alert[KEY_HOST] : NSLocalizedString(@"unknown", @"unknown");
    
    //port & proto
    self.portProto.stringValue = [NSString stringWithFormat:@"%@ (%@)", self.alert[KEY_ENDPOINT_PORT], [self convertProtocol:self.alert[KEY_PROTOCOL]]];

    //alloc time formatter
    timeFormat = [[NSDateFormatter alloc] init];
    
    //set format
    timeFormat.dateFormat = @"HH:mm:ss";
    
    //add timestamp
    self.timeStamp.stringValue = [NSString stringWithFormat:NSLocalizedString(@"Time stamp: %@", @"Time stamp: %@"), [timeFormat stringFromDate:[[NSDate alloc] init]]];
    
    //set paragraph style to left
    paragraphStyle.alignment = NSTextAlignmentLeft;
    
    //set paragraph attribute for temporary label
    titleAttributes[NSParagraphStyleAttributeName] = paragraphStyle;
    
    //set color to label default
    titleAttributes[NSForegroundColorAttributeName] = [NSColor labelColor];
    
    //set font
    titleAttributes[NSFontAttributeName] = [NSFont fontWithName:@"Menlo-Regular" size:12];
    
    //process deleted?
    // rule scope can only be temporary (as we don't have a path)
    if(YES == [self.alert[KEY_PROCESS_DELETED] boolValue])
    {
        //on
        self.ruleDurationProcess.state = NSControlStateValueOn;
        
        //disable others
        self.ruleDurationAlways.enabled = NO;
        self.ruleDurationCustom.enabled = NO;
    }
    //otherwise make sure others are (always) enabled
    else
    {
        //enable
        self.ruleDurationAlways.enabled = YES;
        self.ruleDurationCustom.enabled = YES;
    }

    //set rule scope
    // ...based on last one
    [self.actionScope selectItemWithTag:[preferences[PREF_ALERT_LAST_RULE_SCOPE] integerValue]];
    
    //grab last rule duration tag
    lastRuleDurationTag = [preferences[PREF_ALERT_LAST_RULE_DURATION] integerValue];
    
    switch (lastRuleDurationTag) {
        case 0:
            self.ruleDurationAlways.state = NSControlStateValueOn;
            break;
            
        case RuleDurationAlways:
            self.ruleDurationAlways.state = NSControlStateValueOn;
            break;
            
        case RuleDurationOnce:
            self.ruleDurationOnce.state = NSControlStateValueOn;
            break;
            
        case RuleDurationProcess:
            self.ruleDurationProcess.state = NSControlStateValueOn;
            break;
            
        case RuleDurationCustom:
            self.ruleDurationCustom.state = NSControlStateValueOn;
            break;
            
        default:
            break;
    }
    
    //show touch bar
    [self initTouchBar];

    // Keep collapsed details out of the accessibility tree as well as off-screen.
    self.options.hidden = YES;

    //default height
    height = DEFAULT_WINDOW_HEIGHT;
    
    //resize to handle size of alert
    [self.window setFrame:NSMakeRect(self.window.frame.origin.x, self.window.frame.origin.y, self.window.frame.size.width, height) display:YES];
    
    //make 'allow' button first responder
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (100 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        
        //set first responder
        [self.window makeFirstResponder:self.allowButton];
        
    });
    
    //show details?
    // if user expanded them on the last alert
    if(NSControlStateValueOn == [preferences[PREF_ALERT_SHOW_OPTIONS] integerValue])
    {
        //set 'options' button state to on
        self.showOptions.state = NSControlStateValueOn;
        
        //toggle, to show options
        [self toggleOptionsView:self.showOptions];
    }
    //otherwise
    // (re)set back to defaults
    else
    {
        //default min
        [self.window setContentMinSize:NSMakeSize(self.window.frame.size.width, DEFAULT_WINDOW_HEIGHT)];
        
        //default max
        [self.window setContentMaxSize:NSMakeSize(self.window.frame.size.width, DEFAULT_WINDOW_HEIGHT)];
        
        //(re)set action scope
        [self.actionScope selectItemWithTag:ACTION_SCOPE_PROCESS];
        
        //(re)set rule scope
        self.ruleDurationAlways.state = NSControlStateValueOn;
    }
    
    //(per-app) learning mode allowed (and not superseded by passive mode)?
    // add its inline controls
    if( (YES != [self.alert[KEY_PROCESS_DELETED] boolValue]) &&
        (YES == [preferences[PREF_LEARNING_MODE] boolValue]) &&
        (YES != [preferences[PREF_PASSIVE_MODE] boolValue]) )
    {
        [self addLearningControls];
        
        //show learning section?
        // if user expanded it on the last alert
        if(YES == [preferences[PREF_ALERT_SHOW_LEARNING] boolValue])
        {
            [self toggleLearningView:nil];
        }
    }
    
    [self configureNativeAppearance];

bail:
    
    return;
}

//covert number protocol to name
-(NSString*)convertProtocol:(NSNumber*)protocol
{
    //protocol
    NSString* name = nil;
    
    //convert
    switch(protocol.intValue)
    {
        //tcp
        case IPPROTO_TCP:
            name = @"TCP";
            break;
            
        //udp
        case IPPROTO_UDP:
            name = @"UDP";
            break;
            
        //??
        default:
            name = [NSString stringWithFormat:NSLocalizedString(@"<unknown (%d)>", @"<unknown (%d)>"), [self.alert[KEY_PROTOCOL] intValue]];
    }
    
    return name;
}

//set signing icon
-(void)setSigningIcon
{
    //signing info
    NSDictionary* signingInfo = nil;
    
    //extract
    signingInfo = self.alert[KEY_CS_INFO];
    
    //dbg msg
    os_log_debug(logHandle, "signing info: %{public}@", signingInfo);
    
    //none?
    // just set to unknown
    if(nil == signingInfo)
    {
        //set icon
        signingInfoButton.image = [NSImage imageNamed:@"SignedUnknown"];
        
        //bail
        goto bail;
    }
    
    //parse signing info
    switch([signingInfo[KEY_CS_STATUS] intValue])
    {
        //happily signed
        case noErr:
            
            //item signed by apple
            if(Apple == [signingInfo[KEY_CS_SIGNER] intValue])
            {
                //set icon
                signingInfoButton.image = [NSImage imageNamed:@"SignedApple"];
            }
            //signed by dev id/ad hoc, etc
            else
            {
                //set icon
                signingInfoButton.image = [NSImage imageNamed:@"Signed"];
            }
            
            break;
            
        //unsigned
        case errSecCSUnsigned:
            
            //set icon
            signingInfoButton.image = [NSImage imageNamed:@"Unsigned"];
            
            break;
            
        default:
            
            //set icon
            signingInfoButton.image = [NSImage imageNamed:@"SignedUnknown"];
    }
    
bail:
    
    return;
}

//automatically invoked when user clicks signing icon
// depending on state, show/populate the popup, or close it
-(IBAction)signingInfoButtonHandler:(id)sender
{
    //not open?
    // show popover
    if(YES != self.signingInfoPopover.isShown)
    {
        //open
        [self openSigningInfoPopover];
    }
    
    //otherwise close it
    else
    {
        //close
        [self.signingInfoPopover close];
    }
    
    return;
}

//open signing info popover
-(void)openSigningInfoPopover
{
    //view controller
    SigningInfoViewController* popoverDelegate = nil;
    
    //set button state
    self.signingInfoButton.state = NSControlStateValueOn;
    
    //grab delegate
    popoverDelegate = (SigningInfoViewController*)self.signingInfoPopover.delegate;
    
    //set icon image
    popoverDelegate.icon.image = self.signingInfoButton.image;
    
    //set alert info
    popoverDelegate.alert = self.alert;
    
    //show popover
    [self.signingInfoPopover showRelativeToRect:[self.signingInfoButton bounds] ofView:self.signingInfoButton preferredEdge:NSMaxYEdge];
    
    return;
}

//VT button handler
// open user's browser w/ VT results
-(IBAction)vtButtonHandler:(id)sender
{
    NSString* path = nil;
    NSString* hash = nil;
    
    //default
    path = self.processPath.string;
    
    //package?
    // get path of binary from bundle
    if ([[NSWorkspace sharedWorkspace] isFilePackageAtPath:self.processPath.string]) {
        
        //get path
        path = getBundleExecutable(self.processPath.string);
    }
    
    //hash
    if(path) {
        hash = hashFile(path);
    }
    if(hash) {
        
        //dbg msg
        os_log_debug(logHandle, "%{public}@ hashed to %{public}@ for VT", path, hash);
        
        //open/show in browser
        [NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://www.virustotal.com/gui/file/%@", hash]]];
    }
    //error
    else {
        
        //show error
        showAlert(NSAlertStyleWarning, [NSString stringWithFormat:NSLocalizedString(@"ERROR: Failed to hash %@", @"ERROR: Failed to hash %@"), self.processName.stringValue], nil, @[NSLocalizedString(@"OK", @"OK")]);
    }
    
    return;
}

//invoked when user clicks process ancestry button
// depending on state, show/populate the popup, or close it
-(IBAction)ancestryButtonHandler:(id)sender
{
    //open popover
    if(NSControlStateValueOn == self.ancestryButton.state)
    {
        //add the index value to each process in the hierarchy
        // used to populate outline/table
        for(NSUInteger i = 0; i<self.processHierarchy.count; i++)
        {
            //set index
            self.processHierarchy[i][@"index"] = [NSNumber numberWithInteger:i];
        }

        //set process hierarchy
        self.ancestryViewController.processHierarchy = processHierarchy;
        
        //dynamically (re)size popover
        [self setPopoverSize];
        
        //reload it
        [self.ancestryOutline reloadData];
        
        //auto-expand
        [self.ancestryOutline expandItem:nil expandChildren:YES];
        
        //show popover
        [self.ancestryPopover showRelativeToRect:[self.ancestryButton bounds] ofView:self.ancestryButton preferredEdge:NSMaxYEdge];
    }
    
    //close popover
    else
    {
        //close
        [self.ancestryPopover close];
    }
    
    return;
}

//set the popover window size
// make it roughly fit to content
-(void)setPopoverSize
{
    //popover's frame
    CGRect popoverFrame = {0};
    
    //required height
    CGFloat popoverHeight = 0.0f;
    
    //text of current row
    NSString* currentRow = nil;
    
    //width of current row
    CGFloat currentRowWidth = 0.0f;
    
    //length of max line
    CGFloat maxRowWidth = 0.0f;
    
    //extra rows
    NSUInteger extraRows = 0;
    
    //when hierarchy is less than 4
    // ->set (some) extra rows
    if(self.ancestryViewController.processHierarchy.count < 4)
    {
        //5 total
        extraRows = 4 - self.ancestryViewController.processHierarchy.count;
    }
    
    //calc total window height
    // ->number of rows + extra rows, * height
    popoverHeight = (self.ancestryViewController.processHierarchy.count + extraRows + 2) * [self.ancestryOutline rowHeight];
    
    //get window's frame
    popoverFrame = self.ancestryView.frame;
    
    //calculate max line width
    for(NSUInteger i=0; i<self.ancestryViewController.processHierarchy.count; i++)
    {
        //generate text of current row
        currentRow = [NSString stringWithFormat:NSLocalizedString(@"%@ (pid: %@)", @"%@ (pid: %@)"), self.ancestryViewController.processHierarchy[i][@"name"], [self.ancestryViewController.processHierarchy lastObject][@"pid"]];
        
        //calculate width
        // ->first w/ indentation
        currentRowWidth = [self.ancestryOutline indentationPerLevel] * (i+1);
        
        //calculate width
        // ->then size of string in row
        currentRowWidth += [currentRow sizeWithAttributes: @{NSFontAttributeName: self.ancestryTextCell.font}].width;
        
        //save it greater than max
        if(maxRowWidth < currentRowWidth)
        {
            //save
            maxRowWidth = currentRowWidth;
        }
    }
    
    //add some padding
    // ->scroll bar, etc
    maxRowWidth += 50;
    
    //set height
    popoverFrame.size.height = popoverHeight;
    
    //set width
    popoverFrame.size.width = maxRowWidth;
    
    //set new frame
    self.ancestryView.frame = popoverFrame;
    
    return;
}

//close any open popups
-(void)closePopups
{
    //process ancestry popup
    if(NSControlStateValueOn == self.ancestryButton.state)
    {
        //close
        [self.ancestryPopover close];
        
        //set button state to off
        self.ancestryButton.state = NSControlStateValueOff;
    }
    
    //signing info popup
    if(NSControlStateValueOn == self.signingInfoButton.state)
    {
        //close
        [self.signingInfoPopover close];
        
        //set button state to off
        self.signingInfoButton.state = NSControlStateValueOff;
    }
    
    return;
}

//button handler
// close popups, grap user response/send to daemon, save 'preferences' (options shown, etc)
-(IBAction)handleUserResponse:(id)sender
{
    //rule expiration
    NSDate* expiration = nil;
    
    //show options state
    NSInteger showOptionsState = 0;
    
    //learning section state (shown?)
    // nil when there's no learning section
    NSNumber* showLearningState = nil;
    
    //rule scope
    NSInteger ruleScope = ACTION_SCOPE_UNSELECTED;
    
    //rule duration
    NSInteger ruleDurationTag = 0;
    
    //response to daemon
    NSMutableDictionary* alertResponse = nil;
    
    //dbg msg
    os_log_debug(logHandle, "handling user response");
    
    //grab state
    showOptionsState = self.showOptions.state;
    
    //grab learning section state
    // only when it's there, so (temporarily) disabling learning mode doesn't reset it
    if(nil != self.learnView)
    {
        showLearningState = @(YES != self.learnContent.hidden);
    }
    
    //grab action scope
    // items are tagged w/ ACTION_SCOPE_* constants
    ruleScope = self.actionScope.selectedTag;
    
    //default to always
    ruleDurationTag = RuleDurationAlways;
    
    if(self.ruleDurationOnce.state == NSControlStateValueOn) {
        ruleDurationTag = RuleDurationOnce;
    }
    else if(self.ruleDurationProcess.state == NSControlStateValueOn) {
        ruleDurationTag = RuleDurationProcess;
    }
    else if(self.ruleDurationCustom.state == NSControlStateValueOn) {
        ruleDurationTag = RuleDurationCustom;
    }

    //init alert response
    // start w/ copy of received alert
    alertResponse = [self.alert mutableCopy];
    
    //set type as user
    alertResponse[KEY_TYPE] = @(RULE_TYPE_USER);
    
    //add current user
    alertResponse[KEY_USER_ID] = @(getuid());
    
    //add user response
    alertResponse[KEY_ACTION] = @(((NSButton*)sender).tag);
    
    //add action scope
    alertResponse[KEY_SCOPE] = @(ruleScope);

    //set duration
    alertResponse[KEY_DURATION] = @(ruleDurationTag);

    //rule duration custom (expiration)
    // parse + validate the entered expiration
    // note: not when learning, as no (user) rule is created
    if( (RuleDurationCustom == ruleDurationTag) &&
        (0 == self.learnSeconds) ) {

        NSInteger hours  = self.ruleDurationHours.integerValue;
        NSInteger minutes = self.ruleDurationMinutes.integerValue;
        NSTimeInterval totalSeconds = (hours * 3600) + (minutes * 60);

        //sanity check
        if(totalSeconds <= 0)
        {
            //lower window level (so alert can show above)
            [self.window setLevel:NSNormalWindowLevel];
            
            //show error
            showAlert(NSAlertStyleWarning, NSLocalizedString(@"ERROR: Enter a non-zero duration", @"ERROR: Enter a non-zero duration"), nil, @[NSLocalizedString(@"OK", @"OK")]);
            
            //(re)set window level
            [self.window setLevel:NSPopUpMenuWindowLevel];
                
            //bail here
            return;
        }
        
        //convert to date
        expiration = [NSDate dateWithTimeIntervalSinceNow:totalSeconds];
        
        //dbg msg
        os_log_debug(logHandle, "rule expiration: %{public}@", expiration);
        
        //add expiration
        alertResponse[KEY_DURATION_EXPIRATION] = expiration;

    }
    
    //set endpoint addr
    alertResponse[KEY_ENDPOINT_ADDR] = self.endpoint;
    
    //(per-app) learning mode duration
    // note: only set (non-zero) via 'Start learning', which (also) allows
    alertResponse[KEY_LEARN_DURATION] = @(self.learnSeconds);
    
    //close popups
    [self closePopups];
    
    //close window
    [self.window close];
    
    //dbg msg
    os_log_debug(logHandle, "replying to alert %{public}@", alertResponse);
    
    //reply
    self.reply(alertResponse);
    
    //remove from alerts dictionary
    @synchronized(alerts)
    {
        [alerts removeObjectForKey:self.alert[KEY_UUID]];
    }
    
    //save preferences
    // includes options shown/last action scope, etc.
    NSMutableDictionary* alertPreferences = [@{PREF_ALERT_SHOW_OPTIONS: @(showOptionsState),
                                               PREF_ALERT_LAST_RULE_SCOPE: @(ruleScope),
                                               PREF_ALERT_LAST_RULE_DURATION: @(ruleDurationTag)} mutableCopy];
    
    //learning section shown?
    // note: grabbed above, as (once removed from the alerts dictionary) self might be gone
    if(nil != showLearningState)
    {
        alertPreferences[PREF_ALERT_SHOW_LEARNING] = showLearningState;
    }
    
    [xpcDaemonClient updatePreferences:alertPreferences];
    
    //set app's background/foreground state
    [((AppDelegate*)[[NSApplication sharedApplication] delegate]) setActivationPolicy];
    
    return;
}

//init/show touch bar
-(void)initTouchBar
{
    //touch bar items
    NSArray *touchBarItems = nil;
    
    //alloc/init
    self.touchBar = [[NSTouchBar alloc] init];
    if(nil == self.touchBar)
    {
        //no touch bar?
        goto bail;
    }
    
    //set delegate
    self.touchBar.delegate = self;
    
    //set id
    self.touchBar.customizationIdentifier = @BUNDLE_ID;
    
    //init items
    touchBarItems = @[@".icon", @".label", @".block", @".allow"];
    
    //set items
    self.touchBar.defaultItemIdentifiers = touchBarItems;
    
    //set customization items
    self.touchBar.customizationAllowedItemIdentifiers = touchBarItems;
    
bail:
    
    return;
}

//delegate method
// init item for touch bar
-(NSTouchBarItem *)touchBar:(NSTouchBar *)touchBar makeItemForIdentifier:(NSTouchBarItemIdentifier)identifier
{
    //icon view
    NSImageView *iconView = nil;
    
    //icon
    NSImage* icon = nil;
    
    //item
    NSCustomTouchBarItem *touchBarItem = nil;
    
    //init item
    touchBarItem = [[NSCustomTouchBarItem alloc] initWithIdentifier:identifier];
    
    //icon
    if(YES == [identifier isEqualToString: @".icon" ])
    {
        //init icon view
        iconView = [[NSImageView alloc] initWithFrame:NSMakeRect(0, 0, 30.0, 30.0)];
        
        //enable layer
        [iconView setWantsLayer:YES];
        
        //set color
        [iconView.layer setBackgroundColor:[[NSColor windowBackgroundColor] CGColor]];
        
        //mask
        iconView.layer.masksToBounds = YES;
        
        //round corners
        iconView.layer.cornerRadius = 3.0;
        
        //load icon image
        icon = [NSImage imageNamed:@"Icon"];
        
        //set size
        icon.size = CGSizeMake(30, 30);
        
        //add image
        iconView.image = icon;
        
        //set view
        touchBarItem.view = iconView;
    }
    
    //label
    else if(YES == [identifier isEqualToString:@".label"])
    {
        //item label
        touchBarItem.view = [NSTextField labelWithString:[NSString stringWithFormat:@"%@ %@", self.processName.stringValue,self.alertMessage.string]];
    }
    
    //block button
    else if(YES == [identifier isEqualToString:@".block"])
    {
        //init button
        touchBarItem.view = [NSButton buttonWithTitle: @"Block" target:self action: @selector(handleUserResponse:)];
        
        //set tag
        // 0: block
        ((NSButton*)touchBarItem.view).tag = 0;
    }
    
    //allow button
    else if(YES == [identifier isEqualToString:@".allow"])
    {
        //init button
        touchBarItem.view = [NSButton buttonWithTitle: @"Allow" target:self action: @selector(handleUserResponse:)];
        
        //set tag
        // 1: allow
        ((NSButton*)touchBarItem.view).tag = 1;
    }
    
    return touchBarItem;
}

//groups radio buttons
-(IBAction)ruleDurationHandler:(id)sender {
   
    //need this method so radio buttons are mutually exclusive
}

//show / hide option view
-(IBAction)toggleOptionsView:(id)sender {
    
    //frame
    NSRect origin = {0};
    
    //dbg msg
    os_log_debug(logHandle, "toggling option's view, state: %ld", (long)self.showOptions.state);

    //frame
    NSRect windowFrame = self.window.frame;

    //on
    if(NSControlStateValueOn == self.showOptions.state)
    {
        origin = self.window.contentView.frame;
        origin.origin.y = self.window.contentView.frame.size.height;
        
        windowFrame.size.height += NSHeight(self.options.frame); //NSHeight(self.options.frame);
        windowFrame.origin.y -= NSHeight(self.options.frame);
        
        [self.window setContentMinSize:NSMakeSize(self.window.frame.size.width, (DEFAULT_WINDOW_HEIGHT + [self learningViewHeight]) + NSHeight(self.options.frame))];
        [self.window setContentMaxSize:NSMakeSize(self.window.frame.size.width, (DEFAULT_WINDOW_HEIGHT + [self learningViewHeight]) + NSHeight(self.options.frame))];
        
        [self.options setHidden:NO];
        
        [self.window layoutIfNeeded];
        [self.window displayIfNeeded];
        
        //dbg msg
        os_log_debug(logHandle, "added option view to window");
    }
    //off
    else
    {
        [self.options setHidden:YES];
        
        //dbg msg
        os_log_debug(logHandle, "removed option view from window");
        
        windowFrame.size.height -= NSHeight(self.options.frame);
        windowFrame.origin.y += NSHeight(self.options.frame);
        
        [self.window setContentMinSize:NSMakeSize(self.window.frame.size.width, (DEFAULT_WINDOW_HEIGHT + [self learningViewHeight]))];
        [self.window setContentMaxSize:NSMakeSize(self.window.frame.size.width, (DEFAULT_WINDOW_HEIGHT + [self learningViewHeight]))];
    }
        
    //resize
    [self.window setFrame:windowFrame display:YES animate:!NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion];
    
    return;
}

//(per-app) learning mode: add inline section
// a full-width 'Learn new connections…' disclosure at the bottom of the alert (below 'Details & Options')
//  that reveals an explanation, a duration and a 'Start learning' button
// note: section is anchored to the window's bottom, so the options view (top-anchored) opens above it
-(void)addLearningControls
{
    //content view
    NSView* content = self.window.contentView;
    
    //width (from alert's left margin, to 'Allow' button's right edge)
    CGFloat width = NSMaxX(self.allowButton.frame) - 29;
    
    //section
    // note: laid out top-down (flipped), its heights come from its controls
    self.learnView = [[LearnSectionView alloc] initWithFrame:NSMakeRect(29, 0, width, 0)];
    self.learnView.autoresizingMask = NSViewMaxYMargin;
    
    //separator
    NSBox* separator = [[NSBox alloc] initWithFrame:NSMakeRect(0, 0, width, 1)];
    separator.boxType = NSBoxSeparator;
    [self.learnView addSubview:separator];
    
    //disclosure triangle
    self.learnDisclosure = [[NSButton alloc] initWithFrame:NSMakeRect(0, 12, 13, 13)];
    self.learnDisclosure.bezelStyle = NSBezelStyleDisclosure;
    [self.learnDisclosure setButtonType:NSButtonTypePushOnPushOff];
    self.learnDisclosure.title = @"";
    self.learnDisclosure.target = self;
    self.learnDisclosure.action = @selector(toggleLearningView:);
    [self.learnView addSubview:self.learnDisclosure];
    
    //title (also toggles)
    NSButton* title = [NSButton buttonWithTitle:NSLocalizedString(@"Learn new connections…", @"Learn new connections…") target:self action:@selector(toggleLearningView:)];
    title.bordered = NO;
    title.font = [NSFont systemFontOfSize:13];
    title.contentTintColor = NSColor.controlAccentColor;
    [title sizeToFit];
    title.frame = NSMakeRect(16, 10, NSWidth(title.frame), 17);
    [self.learnView addSubview:title];
    
    //content (shown when expanded)
    // below the title row
    self.learnContent = [[LearnSectionView alloc] initWithFrame:NSMakeRect(0, NSMaxY(title.frame) + 9, width, 0)];
    self.learnContent.hidden = YES;
    
    //explanation
    NSTextField* info = [NSTextField wrappingLabelWithString:[NSString stringWithFormat:NSLocalizedString(@"Allow new connections from %@ and save an allow rule for each host and port. Connections that a rule blocks aren't learned. When the time is up, alerts are shown again.", @"Allow new connections from %@ and save an allow rule for each host and port. Connections that a rule blocks aren't learned. When the time is up, alerts are shown again."), self.alert[KEY_PROCESS_NAME]]];
    info.font = [NSFont systemFontOfSize:12];
    info.textColor = NSColor.secondaryLabelColor;
    //sized to fit its (localized) text
    info.preferredMaxLayoutWidth = width - 16;
    info.frame = NSMakeRect(16, 0, width - 16, ceil(info.fittingSize.height));
    [self.learnContent addSubview:info];
    
    //row of duration & 'start learning', below explanation
    // tall enough for its tallest control, the (allow-sized) button
    CGFloat rowHeight = NSHeight(self.allowButton.frame);
    CGFloat rowMidY = NSMaxY(info.frame) + 6 + rowHeight/2;
    
    //duration label
    NSTextField* label = [NSTextField labelWithString:NSLocalizedString(@"Duration:", @"Duration:")];
    label.font = [NSFont systemFontOfSize:13];
    [label sizeToFit];
    label.frame = NSMakeRect(16, rowMidY - NSHeight(label.frame)/2, NSWidth(label.frame), NSHeight(label.frame));
    [self.learnContent addSubview:label];
    
    //duration
    self.learnDuration = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(NSMaxX(label.frame) + 8, rowMidY - 25/2.0, 130, 25) pullsDown:NO];
    for(NSNumber* minutes in @[@15, @30, @60])
    {
        [self.learnDuration addItemWithTitle:(60 == minutes.intValue) ? NSLocalizedString(@"1 hour", @"1 hour") : [NSString stringWithFormat:NSLocalizedString(@"%@ minutes", @"%@ minutes"), minutes]];
        self.learnDuration.lastItem.tag = minutes.integerValue;
    }
    [self.learnContent addSubview:self.learnDuration];
    
    //'start learning' button
    NSButton* start = [NSButton buttonWithTitle:NSLocalizedString(@"Start learning", @"Start learning") target:self action:@selector(startLearning:)];
    //styled like 'Block'/'Allow' (glass is applied later, w/ theirs)
    start.bezelStyle = self.allowButton.bezelStyle;
    start.controlSize = self.allowButton.controlSize;
    start.font = [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    [start sizeToFit];
    //on duration's row, right-aligned (and same size) w/ 'Allow' button
    CGFloat startWidth = MAX(NSWidth(start.frame), NSWidth(self.allowButton.frame));
    start.frame = NSMakeRect(width - startWidth, rowMidY - rowHeight/2, startWidth, rowHeight);
    [self.learnContent addSubview:start];
    
    //content's height (w/ bottom margin)
    NSRect contentFrame = self.learnContent.frame;
    contentFrame.size.height = NSMaxY(start.frame) + 14;
    self.learnContent.frame = contentFrame;
    
    [self.learnView addSubview:self.learnContent];
    [content addSubview:self.learnView];
    
    //grow window for (collapsed) section
    [self resizeForLearning:[self learningViewHeight]];
    
    return;
}

//(per-app) learning mode: height its section adds
-(CGFloat)learningViewHeight
{
    //none
    if(nil == self.learnView) return 0;
    
    //title row (content starts below it), plus content when shown
    return NSMinY(self.learnContent.frame) + (self.learnContent.hidden ? 0 : NSHeight(self.learnContent.frame));
}

//(per-app) learning mode: grow/shrink window by delta (keeping its top edge)
// and size the (bottom-anchored) section to fill it
-(void)resizeForLearning:(CGFloat)delta
{
    //options' height (if shown)
    CGFloat optionsHeight = (NSControlStateValueOn == self.showOptions.state) ? NSHeight(self.options.frame) : 0;
    
    //new (fixed) size
    CGFloat height = DEFAULT_WINDOW_HEIGHT + optionsHeight + [self learningViewHeight];
    [self.window setContentMinSize:NSMakeSize(self.window.frame.size.width, height)];
    [self.window setContentMaxSize:NSMakeSize(self.window.frame.size.width, height)];
    
    //resize window
    NSRect windowFrame = self.window.frame;
    windowFrame.size.height += delta;
    windowFrame.origin.y -= delta;
    [self.window setFrame:windowFrame display:YES];
    
    //size section
    NSRect frame = self.learnView.frame;
    frame.origin.y = 0;
    frame.size.height = [self learningViewHeight];
    self.learnView.frame = frame;
    
    return;
}

//(per-app) learning mode: show/hide section's content
-(IBAction)toggleLearningView:(id)sender
{
    //show?
    BOOL show = self.learnContent.hidden;
    
    //(re)sync disclosure (title also toggles)
    self.learnDisclosure.state = show ? NSControlStateValueOn : NSControlStateValueOff;
    
    //show/hide
    self.learnContent.hidden = !show;
    
    //resize
    [self resizeForLearning:show ? NSHeight(self.learnContent.frame) : -NSHeight(self.learnContent.frame)];
    
    return;
}

//(per-app) learning mode: allow & start learning
-(IBAction)startLearning:(id)sender
{
    //keep self alive
    // as responding removes it from the alerts dictionary (its only owner)
    AlertWindowController* keepAlive = self;
    
    //set duration (popup's items are tagged w/ minutes)
    self.learnSeconds = self.learnDuration.selectedTag * 60;
    
    //dbg msg
    os_log_debug(logHandle, "user started learning mode (%ld seconds)", (long)self.learnSeconds);
    
    //respond as 'allow'
    [self handleUserResponse:self.allowButton];
    
    //unset
    // as response might not have been sent (e.g. bailed on input error), so a later 'Allow' doesn't learn
    keepAlive.learnSeconds = 0;
    
    return;
}

//set wrapping
-(void)setWrapping:(NSTextView*)textView {
    
    NSRange fullRange = {0,0};
    NSMutableAttributedString* mutableAttrString = nil;
    
    mutableAttrString = [textView.textStorage mutableCopy];
    fullRange = NSMakeRange(0, mutableAttrString.length);

    [mutableAttrString enumerateAttributesInRange:fullRange
                                            options:0
                                         usingBlock:^(NSDictionary* attrs, NSRange range, BOOL *stop) {
        
        NSMutableParagraphStyle* mutableParagraphStyle = nil;
        
        NSParagraphStyle* existingStyle = attrs[NSParagraphStyleAttributeName];
        if(nil != existingStyle)
        {
            mutableParagraphStyle = [existingStyle mutableCopy];
        }
        else
        {
            mutableParagraphStyle = [[NSMutableParagraphStyle alloc] init];
        }
        
        mutableParagraphStyle.lineBreakMode = NSLineBreakByCharWrapping;
        
        NSMutableDictionary* newAttrs = [attrs mutableCopy];
        newAttrs[NSParagraphStyleAttributeName] = mutableParagraphStyle;
        [mutableAttrString setAttributes:newAttrs range:range];
    }];
    
    [textView.textStorage setAttributedString:mutableAttrString];
    
    return;
}

@end
