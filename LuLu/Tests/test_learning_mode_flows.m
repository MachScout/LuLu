//
//  test_learning_mode_flows.m
//  tests (per-app) learning mode end-to-end, through the extension's real flow handling
//
//  compiled against the real extension sources (FilterDataProvider, Rules, Process, ...)
//  feeds fake (outbound) socket flows, from this (test) process, into -[FilterDataProvider processEvent:]
//  then checks the verdict, and which rules were created
//
//  nothing touches disk: rules & preferences are subclassed to not load or save
//   except for (empty, temporary) profile directories, as switching to a profile checks that it exists
//  by default no client is connected, so flows that would alert are instead handled as 'no client' (allow, w/ process rule)
//  except for the alert tests, which connect a (fake) client that captures the alert, and answer it as the app would
//

@import OSLog;
@import Foundation;
@import NetworkExtension;

#import <mach/mach.h>
#import <stdatomic.h>

//extension's globals (rules, alerts, preferences, provider, ...)
#import "main.h"

#import "Rule.h"
#import "Process.h"
#import "GrayList.h"
#import "LearningSessions.h"
#import "XPCDaemon.h"
#import "XPCUserClient.h"

//log handle
os_log_t logHandle = nil;

//(private) verdicts of -[FilterDataProvider processEvent:]
// note: mirrors the enum in FilterDataProvider.m
typedef NS_ENUM(NSInteger, FlowVerdict) {
    kFlowVerdictAllow,
    kFlowVerdictBlock,
    kFlowVerdictPause,
    kFlowVerdictRelated,
};

//(private) flow handling, under test
@interface FilterDataProvider (Testing)
-(FlowVerdict)processEvent:(NEFilterFlow*)flow;
-(void)reapDeadFlows;
-(void)learnedRulesChanged;
@end

#pragma mark test doubles

//rules that are never loaded or saved
static atomic_int saveCount = 0;

@interface TestRules : Rules
//called on each save
@property(nonatomic, copy) void (^onSave)(void);
//saving fails?
@property(nonatomic) BOOL saveFails;
//called (once) after the next lookup of a rule, e.g. to add one while a flow is being handled
@property(nonatomic, copy) void (^afterFind)(void);
@end

@implementation TestRules
-(BOOL)load { return YES; }
-(BOOL)save
{
    atomic_fetch_add(&saveCount, 1);
    if(nil != self.onSave) self.onSave();
    return (YES != self.saveFails);
}
-(Rule*)find:(Process*)process flow:(NEFilterSocketFlow*)flow
{
    Rule* rule = [super find:process flow:flow];
    void (^afterFind)(void) = self.afterFind;
    self.afterFind = nil;
    if(nil != afterFind) afterFind();
    return rule;
}
@end

//current profile (path), nil for default
static NSString* currentProfilePath = nil;

//preferences that are never loaded or saved
@interface TestPreferences : Preferences
//what 'load' finds, e.g. on a profile change
@property(nonatomic, retain) NSDictionary* saved;
//called on each update
@property(nonatomic, copy) void (^onUpdate)(void);
@end

@implementation TestPreferences
-(NSString*)getCurrentProfile { return currentProfilePath; }
-(void)setCurrentProfile:(NSString*)profilePath { currentProfilePath = profilePath; }
-(BOOL)load { self.preferences = [(self.saved ?: @{}) mutableCopy]; return YES; }
-(BOOL)save { return YES; }
-(BOOL)update:(NSDictionary*)updates replace:(BOOL)replace
{
    if(nil != self.onUpdate) self.onUpdate();
    if(YES == replace) self.preferences = [NSMutableDictionary dictionary];
    [self.preferences addEntriesFromDictionary:updates];
    return YES;
}
@end

//profiles that are never written (adding one just succeeds)
@interface TestProfiles : Profiles
@end

@implementation TestProfiles
-(BOOL)add:(NSString*)name preferences:(NSDictionary*)newPreferences { return YES; }
//deleting the current profile switches to the default one
-(BOOL)delete:(NSString*)name
{
    if(YES == [currentProfilePath.lastPathComponent isEqualToString:name]) currentProfilePath = nil;
    return YES;
}
@end

//provider that records how (held) flows are resumed
// flow -> 'drop'?
static NSMutableDictionary<NSValue*, NSNumber*>* resumed = nil;

//save learned rules & tell the app about them (later, as usual)?
// off by default, so this doesn't happen in the middle of an unrelated check
static BOOL saveAndNotify = NO;

@interface TestProvider : FilterDataProvider
@end

@implementation TestProvider
-(void)learnedRulesChanged
{
    if(YES == saveAndNotify) [super learnedRulesChanged];
}
-(void)resumeFlow:(NEFilterFlow*)flow withVerdict:(NEFilterVerdict*)verdict
{
    resumed[[NSValue valueWithNonretainedObject:flow]] = @([[verdict valueForKey:@"drop"] boolValue]);
}
@end

//(connected) client, that captures delivered alerts, for the test to answer
static NSDictionary* deliveredAlert = nil;
static NSUInteger deliveredAlertCount = 0;
static void (^alertReply)(NSDictionary*) = nil;
static atomic_int rulesChangedCount = 0;

@interface TestUserClient : XPCUserClient
@end

@implementation TestUserClient
-(BOOL)isConnected { return YES; }
-(void)rulesChanged { atomic_fetch_add(&rulesChangedCount, 1); }
-(BOOL)deliverAlert:(NSDictionary*)alert reply:(void (^)(NSDictionary*))reply
{
    deliveredAlertCount++;
    deliveredAlert = alert;
    alertReply = reply;
    return YES;
}
@end

//outbound socket flow w/ settable endpoint, protocol and (source) audit token
@interface TestFlow : NEFilterSocketFlow
@property(nonatomic, strong)NSURL* URL;
@property(nonatomic, strong)NSString* remoteHostname;
@property(nonatomic, strong)NWHostEndpoint* remoteEndpoint;
@property(nonatomic, strong)NSData* sourceAppAuditToken;
@property(nonatomic)int socketProtocol;
@property(nonatomic)NETrafficDirection direction;
@end

@implementation TestFlow
@synthesize URL, remoteHostname, remoteEndpoint, sourceAppAuditToken, socketProtocol, direction;
@end

#pragma mark helpers

static int failures = 0;

static void check(BOOL condition, NSString* name)
{
    printf("  %s %s\n", condition ? "✅" : "❌", name.UTF8String);
    if(YES != condition) failures++;
}

//this (test) process' audit token
// flows 'come from' it, so the extension creates a real process object for it
static NSData* selfToken(void)
{
    audit_token_t token = {0};
    mach_msg_type_number_t size = TASK_AUDIT_TOKEN_COUNT;
    task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &size);
    return [NSData dataWithBytes:&token length:sizeof(token)];
}

//flow from this process to host:port
static TestFlow* flowTo(NSString* ip, NSString* host, NSString* port, int protocol)
{
    TestFlow* flow = [[TestFlow alloc] init];
    flow.remoteEndpoint = [NWHostEndpoint endpointWithHostname:ip port:port];
    flow.remoteHostname = host;
    flow.socketProtocol = protocol;
    flow.direction = NETrafficDirectionOutbound;
    flow.sourceAppAuditToken = selfToken();
    return flow;
}

//this process' (rule) key
static NSString* selfKey(void)
{
    audit_token_t token = {0};
    [selfToken() getBytes:&token length:sizeof(token)];
    return [[Process alloc] init:&token].key;
}

//this process' rules
static NSArray<Rule*>* selfRules(void)
{
    return rules.rules[selfKey()][KEY_RULES] ?: @[];
}

//this process' rule for an endpoint
static Rule* ruleFor(NSString* host, NSString* port)
{
    for(Rule* rule in selfRules())
    {
        if( (YES == [rule.endpointAddr isEqualToString:host]) &&
            (YES == [rule.endpointPort isEqualToString:port]) ) return rule;
    }
    return nil;
}

//rules counted by this process' learning session
static NSInteger sessionRules(void)
{
    for(NSDictionary* session in [provider.learningSessions sessions])
    {
        if(YES == [session[KEY_LEARN_KEY] isEqualToString:selfKey()]) return [session[KEY_LEARN_RULES] integerValue];
    }
    return -1;
}

//fresh state: no rules, learning mode enabled, a 15 minute learning session for this process
static void reset(NSDictionary* prefs)
{
    [resumed removeAllObjects];
    rules = [[TestRules alloc] init];
    preferences.preferences = [@{PREF_LEARNING_MODE:@YES} mutableCopy];
    [preferences.preferences addEntriesFromDictionary:prefs];
    provider.learningSessions = [[LearningSessions alloc] init];
    [provider.learningSessions start:selfKey() path:NSProcessInfo.processInfo.arguments.firstObject duration:15*60];
}

//add a user rule for this process, limited to a protocol (or 0, for any)
static void addProtocolRule(NSString* host, NSString* port, int action, int protocol)
{
    NSMutableDictionary* info = [@{KEY_PATH:NSProcessInfo.processInfo.arguments.firstObject, KEY_KEY:selfKey(), KEY_TYPE:@RULE_TYPE_USER, KEY_ACTION:@(action), KEY_ENDPOINT_ADDR:host, KEY_ENDPOINT_PORT:port} mutableCopy];
    if(0 != protocol)
    {
        info[KEY_PROTOCOL] = @(protocol);
        info[KEY_MATCH_PROTOCOL] = @YES;
    }
    [rules add:[[Rule alloc] init:info] save:NO];
}

//add a user rule for this process
static void addRule(NSString* host, NSString* port, int action)
{
    addProtocolRule(host, port, action, 0);
}

//total rules of this process
static NSUInteger ruleCount(void)
{
    return selfRules().count;
}

//process-wide (any endpoint) rule
// created when no client is connected to alert
static Rule* processRule(void)
{
    return ruleFor(VALUE_ANY, VALUE_ANY);
}

//update preferences, as the app does (via XPC)
static void xpcUpdate(NSDictionary* updates)
{
    [[[XPCDaemon alloc] init] updatePreferences:updates reply:^(NSDictionary* prefs) { }];
}

//how a flow was resumed: @YES (dropped), @NO (allowed), nil (not resumed)
static NSNumber* resumedAs(NEFilterFlow* flow)
{
    return resumed[[NSValue valueWithNonretainedObject:flow]];
}

//alert, then answer it (as the app would)
static void alertAndAnswerFlow(TestFlow* flow, int action, int scope, NSInteger learnSeconds, void (^whileShown)(void))
{
    //connected client
    XPCUserClient* client = alerts.xpcUserClient;
    alerts.xpcUserClient = [[TestUserClient alloc] init];
    deliveredAlert = nil;
    alertReply = nil;
    
    //new connection: alert
    FlowVerdict verdict = [provider processEvent:flow];
    check((kFlowVerdictPause == verdict) && (nil != alertReply), @"  (alert shown, flow held)");
    
    //e.g. change modes while alert is shown
    if(nil != whileShown) whileShown();
    
    //answer
    // w/ what the app adds to the alert
    NSMutableDictionary* response = [deliveredAlert mutableCopy];
    response[KEY_TYPE] = @RULE_TYPE_USER;
    response[KEY_ENDPOINT_ADDR] = flow.remoteHostname;
    response[KEY_ACTION] = @(action);
    response[KEY_SCOPE] = @(scope);
    response[KEY_DURATION] = @(RuleDurationAlways);
    response[KEY_LEARN_DURATION] = @(learnSeconds);
    if(nil != alertReply) alertReply(response);
    
    alerts.xpcUserClient = client;
}

//alert for a new (TCP) connection, then answer it w/ the alert's default rule options: process scope, always
// returns the alerted flow, w/ the response applied
static TestFlow* alertAndAnswer(int action, NSInteger learnSeconds, void (^whileShown)(void))
{
    TestFlow* flow = flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP);
    alertAndAnswerFlow(flow, action, ACTION_SCOPE_PROCESS, learnSeconds, whileShown);
    return flow;
}

//sessions, as the app gets them (via XPC)
static NSArray* xpcSessions(void)
{
    __block NSArray* sessions = nil;
    [[[XPCDaemon alloc] init] getLearningSessions:^(NSArray* reply) { sessions = reply; }];
    return sessions;
}

//wait until the app was told rules changed, a number of times (in total)
static BOOL waitUntilTold(int times)
{
    NSDate* deadline = [NSDate dateWithTimeIntervalSinceNow:10];
    while(times > atomic_load(&rulesChangedCount))
    {
        if([deadline timeIntervalSinceNow] < 0) return NO;
        [NSThread sleepForTimeInterval:0.05];
    }
    return YES;
}

#pragma mark scenarios (passive mode x learning mode)

//expected outcome of a new connection
typedef NS_ENUM(NSInteger, Outcome) {
    kOutcomeLearned,        //allowed, endpoint (allow) rule saved & counted by session
    kOutcomeNoClient,       //not learned: falls through to alerting (no client, so allowed w/ process rule)
    kOutcomePassiveAllow,   //passive mode: allowed, no rule
    kOutcomePassiveBlock,   //passive mode: blocked, no rule
    kOutcomePassiveAllowRule, //passive mode: allowed, endpoint (allow) rule saved, not counted
    kOutcomePassiveBlockRule, //passive mode: blocked, endpoint (block) rule saved, not counted
};

//run one new connection, w/ given modes, and check its outcome
static void scenario(BOOL learningMode, BOOL session, NSNumber* passiveAction, BOOL passiveRules, Outcome expected)
{
    //name, e.g. 'learning on, session, passive block + rules'
    NSString* passive = (nil == passiveAction) ? @"passive off" :
        [NSString stringWithFormat:@"passive %@%@", (PREF_PASSIVE_MODE_ALLOW == passiveAction.intValue) ? @"allow" : @"block", passiveRules ? @" + rules" : @""];
    NSString* name = [NSString stringWithFormat:@"learning %@, %@, %@", learningMode ? @"on" : @"off", session ? @"session" : @"no session", passive];

    //modes
    NSMutableDictionary* prefs = [@{PREF_LEARNING_MODE:@(learningMode)} mutableCopy];
    if(nil != passiveAction)
    {
        prefs[PREF_PASSIVE_MODE] = @YES;
        prefs[PREF_PASSIVE_MODE_ACTION] = passiveAction;
        prefs[PREF_PASSIVE_MODE_RULES] = passiveRules ? @PREF_PASSIVE_MODE_RULES_YES : @PREF_PASSIVE_MODE_RULES_NO;
    }
    reset(prefs);
    if(YES != session) [provider.learningSessions stop:selfKey()];

    //new connection
    FlowVerdict verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
    Rule* endpointRule = ruleFor(@"example.com", @"443");
    NSInteger counted = sessionRules();

    BOOL ok = NO;
    switch(expected)
    {
        case kOutcomeLearned:
            ok = (kFlowVerdictAllow == verdict) && (RULE_STATE_ALLOW == endpointRule.action.intValue) && (1 == ruleCount()) && (1 == counted);
            break;
        case kOutcomeNoClient:
            ok = (kFlowVerdictAllow == verdict) && (nil == endpointRule) && (nil != processRule()) && (1 > counted);
            break;
        case kOutcomePassiveAllow:
            ok = (kFlowVerdictAllow == verdict) && (0 == ruleCount()) && (1 > counted);
            break;
        case kOutcomePassiveBlock:
            ok = (kFlowVerdictBlock == verdict) && (0 == ruleCount()) && (1 > counted);
            break;
        case kOutcomePassiveAllowRule:
            ok = (kFlowVerdictAllow == verdict) && (RULE_STATE_ALLOW == endpointRule.action.intValue) && (RULE_TYPE_PASSIVE == endpointRule.type.intValue) && (1 == ruleCount()) && (1 > counted);
            break;
        case kOutcomePassiveBlockRule:
            ok = (kFlowVerdictBlock == verdict) && (RULE_STATE_BLOCK == endpointRule.action.intValue) && (RULE_TYPE_PASSIVE == endpointRule.type.intValue) && (1 == ruleCount()) && (1 > counted);
            break;
    }

    NSArray* outcomes = @[@"learned", @"not learned (alert path)", @"allowed, no rule", @"blocked, no rule", @"allowed + allow rule", @"blocked + block rule"];
    check(ok, [NSString stringWithFormat:@"%@ → %@", name, outcomes[expected]]);
}

#pragma mark tests

int main(int argc, const char* argv[])
{
    @autoreleasepool
    {
        logHandle = os_log_create("com.objective-see.lulu.tests", "learning");

        //extension's globals
        preferences = [[TestPreferences alloc] init];
        alerts = [[Alerts alloc] init];
        rules = [[TestRules alloc] init];
        profiles = [[TestProfiles alloc] init];
        //provider
        // note: NEProvider's init fails w/o the network extension entitlement
        //       so skip it, and set up what -[FilterDataProvider init] would
        provider = [TestProvider alloc];
        resumed = [NSMutableDictionary dictionary];
        provider.cache = [[NSCache alloc] init];
        provider.grayList = [[GrayList alloc] init];
        provider.relatedFlows = [NSMutableDictionary dictionary];
        provider.learningSessions = [[LearningSessions alloc] init];

        printf("\n🧪 learning mode: flows through -[FilterDataProvider processEvent:]\n\n");

        //learning: allows, and saves a rule for the endpoint
        reset(nil);
        FlowVerdict verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        Rule* rule = ruleFor(@"example.com", @"443");
        check(kFlowVerdictAllow == verdict, @"learning: new connection is allowed");
        check(nil != rule, @"learning: rule saved for host & port");
        check(IPPROTO_TCP == rule.protocol.intValue, @"learning: rule has the protocol");
        check(RULE_STATE_ALLOW == rule.action.intValue, @"learning: rule allows");
        check(RULE_TYPE_PASSIVE == rule.type.intValue, @"learning: rule is a 'passive' rule");
        check(1 == sessionRules(), @"learning: session counts the rule");

        //same endpoint again: matched by the saved rule, no duplicate
        verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(kFlowVerdictAllow == verdict, @"learning: repeat connection is allowed");
        check(1 == selfRules().count, @"learning: repeat connection adds no rule");
        check(1 == sessionRules(), @"learning: repeat connection isn't counted");

        //another port: another rule
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"8443", IPPROTO_UDP)];
        check(nil != ruleFor(@"example.com", @"8443"), @"learning: other port gets its own rule");
        check(IPPROTO_UDP == ruleFor(@"example.com", @"8443").protocol.intValue, @"learning: ...w/ its own protocol");
        check(2 == sessionRules(), @"learning: session counts both rules");

        //existing block rule (endpoint): still blocks
        reset(nil);
        addRule(@"blocked.example.com", @"443", RULE_STATE_BLOCK);
        verdict = [provider processEvent:flowTo(@"10.1.2.3", @"blocked.example.com", @"443", IPPROTO_TCP)];
        check(kFlowVerdictBlock == verdict, @"block rule (endpoint): connection is blocked while learning");
        check(1 == selfRules().count, @"block rule (endpoint): no rule learned");
        check(0 == sessionRules(), @"block rule (endpoint): nothing counted");

        //existing block rule (whole program): still blocks
        reset(nil);
        addRule(VALUE_ANY, VALUE_ANY, RULE_STATE_BLOCK);
        verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(kFlowVerdictBlock == verdict, @"block rule (program): connection is blocked while learning");
        check(1 == selfRules().count, @"block rule (program): no rule learned");

        reset(nil);
        TestFlow* tcp = flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP);
        TestFlow* udp = flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_UDP);
        [provider processEvent:tcp];
        [provider.learningSessions stop:selfKey()];
        Process* process = [provider.cache objectForKey:selfToken()];
        Rule* learned = ruleFor(@"example.com", @"443");
        check([@"TCP" isEqualToString:[learned matchingProtocolName]], @"learned TCP rule displays TCP");
        Rule* otherTransport = [[Rule alloc] init];
        otherTransport.matchProtocol = YES;
        otherTransport.protocol = @(IPPROTO_UDP);
        check([@"UDP" isEqualToString:[otherTransport matchingProtocolName]], @"learned UDP rule displays UDP");
        otherTransport.protocol = @132;
        check([[otherTransport matchingProtocolName] containsString:@"132"], @"other transports display their number");
        otherTransport.matchProtocol = NO;
        check(nil == [otherTransport matchingProtocolName], @"unconstrained rules omit protocol metadata");
        check(nil == [rules find:process flow:udp], @"learned TCP rule does not match UDP");
        NSData* archive = [NSKeyedArchiver archivedDataWithRootObject:learned requiringSecureCoding:YES error:NULL];
        Rule* decoded = [NSKeyedUnarchiver unarchivedObjectOfClass:Rule.class fromData:archive error:NULL];
        NSDictionary* json = [NSJSONSerialization JSONObjectWithData:[[NSString stringWithFormat:@"{%@}", [learned toJSON]] dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        Rule* imported = [[Rule alloc] initFromJSON:json];
        for(Rule* restored in @[decoded ?: (id)[NSNull null], imported ?: (id)[NSNull null]])
        {
            rules = [[TestRules alloc] init];
            if([restored isKindOfClass:Rule.class]) [rules add:restored save:NO];
            check(nil != [rules find:process flow:tcp], @"persisted TCP rule matches TCP");
            check(nil == [rules find:process flow:udp], @"persisted TCP rule does not match UDP");
        }

        //importing (edited) rules: limited to a protocol, only if it's a valid one
        // as otherwise rule would never match
        NSMutableDictionary* edited = [json mutableCopy];
        edited[KEY_PROTOCOL] = @"17";
        edited[KEY_MATCH_PROTOCOL] = @"1";
        imported = [[Rule alloc] initFromJSON:edited];
        check((YES == imported.matchProtocol) && (IPPROTO_UDP == imported.protocol.intValue), @"import: protocol (and limit) can be strings");
        for(id protocol in @[@0, @256, @"tcp", NSNull.null])
        {
            edited[KEY_PROTOCOL] = protocol;
            check(nil == [[Rule alloc] initFromJSON:edited], [NSString stringWithFormat:@"import: limited to an invalid protocol (%@), so rejected", protocol]);
        }
        [edited removeObjectForKey:KEY_PROTOCOL];
        check(nil == [[Rule alloc] initFromJSON:edited], @"import: limited, but w/o a protocol, so rejected");
        edited[KEY_MATCH_PROTOCOL] = NSNull.null;
        check(nil == [[Rule alloc] initFromJSON:edited], @"import: invalid limit, so rejected");
        [edited removeObjectForKey:KEY_MATCH_PROTOCOL];
        imported = [[Rule alloc] initFromJSON:edited];
        check((nil != imported) && (YES != imported.matchProtocol), @"import: neither (e.g. from an older version), so for any protocol");

        //learning mode disabled (in preferences): session is ignored
        reset(@{PREF_LEARNING_MODE:@NO});
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"learning mode off: no endpoint rule learned");
        check(0 == sessionRules(), @"learning mode off: nothing counted");

        //global passive mode (block): wins over learning
        reset(@{PREF_PASSIVE_MODE:@YES, PREF_PASSIVE_MODE_ACTION:@PREF_PASSIVE_MODE_BLOCK});
        verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(kFlowVerdictBlock == verdict, @"passive mode (block): connection is blocked, not learned");
        check(0 == sessionRules(), @"passive mode (block): nothing counted");

        //expired session: no longer learning
        reset(nil);
        [provider.learningSessions start:selfKey() path:@"" duration:60 at:[NSDate dateWithTimeIntervalSinceNow:-120]];
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"expired session: no endpoint rule learned");

        //stopped session: no longer learning
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"stopped session: no endpoint rule learned");

        //every combination of passive mode & learning mode
        // passive mode (when on) always wins: its action & rules setting apply, and nothing is learned
        // otherwise, a connection is learned only w/ learning mode on, and a session for the program
        printf("\n  passive mode x learning mode:\n");
        for(NSNumber* learningMode in @[@NO, @YES])
        {
            for(NSNumber* session in @[@NO, @YES])
            {
                //passive off
                scenario(learningMode.boolValue, session.boolValue, nil, NO,
                         (learningMode.boolValue && session.boolValue) ? kOutcomeLearned : kOutcomeNoClient);

                //passive on
                for(NSNumber* passiveRules in @[@NO, @YES])
                {
                    scenario(learningMode.boolValue, session.boolValue, @PREF_PASSIVE_MODE_ALLOW, passiveRules.boolValue,
                             passiveRules.boolValue ? kOutcomePassiveAllowRule : kOutcomePassiveAllow);
                    scenario(learningMode.boolValue, session.boolValue, @PREF_PASSIVE_MODE_BLOCK, passiveRules.boolValue,
                             passiveRules.boolValue ? kOutcomePassiveBlockRule : kOutcomePassiveBlock);
                }
            }
        }

        //saved rules win in every mode
        printf("\n  saved rules, in every mode:\n");
        NSArray* modes = @[@{}, @{PREF_PASSIVE_MODE:@YES, PREF_PASSIVE_MODE_ACTION:@PREF_PASSIVE_MODE_ALLOW, PREF_PASSIVE_MODE_RULES:@PREF_PASSIVE_MODE_RULES_YES},
                           @{PREF_PASSIVE_MODE:@YES, PREF_PASSIVE_MODE_ACTION:@PREF_PASSIVE_MODE_BLOCK, PREF_PASSIVE_MODE_RULES:@PREF_PASSIVE_MODE_RULES_YES}];
        NSArray* modeNames = @[@"learning", @"passive allow + rules", @"passive block + rules"];
        for(NSUInteger i = 0; i < modes.count; i++)
        {
            reset(modes[i]);
            addRule(@"example.com", @"443", RULE_STATE_BLOCK);
            verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
            check((kFlowVerdictBlock == verdict) && (1 == ruleCount()) && (0 == sessionRules()), [NSString stringWithFormat:@"%@: saved block rule blocks, nothing added", modeNames[i]]);

            reset(modes[i]);
            addRule(@"example.com", @"443", RULE_STATE_ALLOW);
            verdict = [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
            check((kFlowVerdictAllow == verdict) && (1 == ruleCount()) && (0 == sessionRules()), [NSString stringWithFormat:@"%@: saved allow rule allows, nothing added", modeNames[i]]);
        }

        //rules changed (by user), during a session
        // a learned rule that's gone isn't created again, and any new rule applies right away
        printf("\n  changing rules during a session:\n");
        reset(nil);
        [provider processEvent:tcp];
        [rules delete:selfKey() rule:ruleFor(@"example.com", @"443").uuid];
        verdict = [provider processEvent:tcp];
        check((kFlowVerdictAllow == verdict) && (0 == ruleCount()), @"learned rule deleted: connection is still allowed, but its rule isn't created again");
        [provider processEvent:udp];
        check(IPPROTO_UDP == ruleFor(@"example.com", @"443").protocol.intValue, @"learned rule deleted: other protocol is still learned");
        [rules delete:selfKey() rule:ruleFor(@"example.com", @"443").uuid];
        addRule(@"example.com", @"443", RULE_STATE_BLOCK);
        verdict = [provider processEvent:tcp];
        check((kFlowVerdictBlock == verdict) && (1 == ruleCount()), @"learned rule deleted, then block rule added (as when edited): connection is blocked");

        reset(nil);
        [provider processEvent:tcp];
        [rules toggleRule:selfKey() rule:ruleFor(@"example.com", @"443").uuid state:@RULE_TOGGLE_STATE_DISABLE];
        verdict = [provider processEvent:tcp];
        check((kFlowVerdictAllow == verdict) && (1 == ruleCount()), @"learned rule disabled: connection is still allowed, but no other rule is created");

        [provider.learningSessions stop:selfKey()];
        [provider.learningSessions start:selfKey() path:@"" duration:15*60];
        [provider processEvent:tcp];
        check(2 == ruleCount(), @"learned rule disabled: a new session learns the connection again");

        reset(nil);
        ((TestRules*)rules).afterFind = ^{ addRule(@"example.com", @"443", RULE_STATE_BLOCK); };
        verdict = [provider processEvent:tcp];
        check(kFlowVerdictBlock == verdict, @"block rule added while connection is being handled: connection is blocked");
        check((1 == ruleCount()) && (0 == sessionRules()), @"block rule added while connection is being handled: nothing learned");

        //a rule limited to one protocol, then a connection w/ another
        // any rule created for it is limited too, as it'd otherwise (being last) override the first one
        printf("\n  a (TCP) rule, then a UDP connection:\n");
        NSArray* endpoints = @[@"example.com", @"*.com"];
        for(NSString* endpoint in endpoints)
        {
            for(NSUInteger i = 1; i < modes.count; i++)
            {
                BOOL allows = (1 == i);
                reset(modes[i]);
                addProtocolRule(endpoint, @"443", allows ? RULE_STATE_BLOCK : RULE_STATE_ALLOW, IPPROTO_TCP);
                selfRules().firstObject.isEndpointAddrRegex = [endpoint hasPrefix:@"*"] ? EndpointTypeGlob : EndpointTypeExact;
                verdict = [provider processEvent:udp];
                check((allows ? kFlowVerdictAllow : kFlowVerdictBlock) == verdict && (2 == ruleCount()), [NSString stringWithFormat:@"%@: UDP gets its own rule", modeNames[i]]);
                verdict = [provider processEvent:tcp];
                check((allows ? kFlowVerdictBlock : kFlowVerdictAllow) == verdict, [NSString stringWithFormat:@"%@: TCP rule (for %@) still applies", modeNames[i], endpoint]);
            }
        }
        reset(modes[1]);
        [provider processEvent:udp];
        check((1 == ruleCount()) && (YES != ruleFor(@"example.com", @"443").matchProtocol), @"passive allow + rules, no TCP rule: rule is for any protocol");

        for(NSNumber* action in @[@RULE_STATE_BLOCK, @RULE_STATE_ALLOW])
        {
            BOOL allows = (RULE_STATE_ALLOW == action.intValue);
            NSString* name = [NSString stringWithFormat:@"UDP alert answered '%@' (this endpoint)", allows ? @"Allow" : @"Block"];
            reset(nil);
            [provider.learningSessions stop:selfKey()];
            addProtocolRule(@"example.com", @"443", allows ? RULE_STATE_BLOCK : RULE_STATE_ALLOW, IPPROTO_TCP);
            alertAndAnswerFlow(flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_UDP), action.intValue, ACTION_SCOPE_ENDPOINT, 0, nil);
            verdict = [provider processEvent:udp];
            check((allows ? kFlowVerdictAllow : kFlowVerdictBlock) == verdict && (2 == ruleCount()), [NSString stringWithFormat:@"%@: applies to UDP", name]);
            verdict = [provider processEvent:tcp];
            check((allows ? kFlowVerdictBlock : kFlowVerdictAllow) == verdict, [NSString stringWithFormat:@"%@: TCP rule still applies", name]);
        }
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alertAndAnswerFlow(flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_UDP), RULE_STATE_BLOCK, ACTION_SCOPE_ENDPOINT, 0, nil);
        verdict = [provider processEvent:tcp];
        check((kFlowVerdictBlock == verdict) && (1 == ruleCount()), @"UDP alert answered 'Block' (this endpoint), no TCP rule: applies to any protocol");

        reset(nil);
        [provider.learningSessions stop:selfKey()];
        addProtocolRule(VALUE_ANY, VALUE_ANY, RULE_STATE_BLOCK, IPPROTO_TCP);
        verdict = [provider processEvent:udp];
        check((kFlowVerdictAllow == verdict) && (2 == ruleCount()), @"no client: UDP is allowed (w/ process rule)");
        check(kFlowVerdictBlock == [provider processEvent:tcp], @"no client: TCP rule still applies");

        //switching passive mode on & off, during a session
        printf("\n  switching modes during a session (via XPC, as the app does):\n");
        reset(nil);
        xpcUpdate(@{PREF_PASSIVE_MODE:@YES, PREF_PASSIVE_MODE_ACTION:@PREF_PASSIVE_MODE_BLOCK});
        check(-1 == sessionRules(), @"passive mode turned on: sessions ended");
        xpcUpdate(@{PREF_PASSIVE_MODE:@NO});
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"passive mode turned off again: nothing learned (session was ended)");
        reset(nil);
        xpcUpdate(@{PREF_LEARNING_MODE:@NO});
        check(-1 == sessionRules(), @"learning mode turned off: sessions ended");
        xpcUpdate(@{PREF_LEARNING_MODE:@YES});
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"learning mode turned back on: nothing learned (session was ended)");
        reset(nil);
        xpcUpdate(@{PREF_ALLOW_DNS:@YES});
        check(0 == sessionRules(), @"other preference changed: session kept");
        reset(nil);
        [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
        check(-1 == sessionRules(), @"profile added (becomes current): sessions ended");
        reset(nil);
        currentProfilePath = @"/Library/Objective-See/LuLu/Profiles/Work";
        [[[XPCDaemon alloc] init] deleteProfile:@"Home" reply:^(BOOL deleted) { }];
        check(0 == sessionRules(), @"other (not current) profile deleted: session kept");
        [[[XPCDaemon alloc] init] deleteProfile:@"Work" reply:^(BOOL deleted) { }];
        check(-1 == sessionRules(), @"current profile deleted (back to default): sessions ended");
        currentProfilePath = nil;
        reset(nil);
        [[[XPCDaemon alloc] init] deleteProfile:@"Home" reply:^(BOOL deleted) { }];
        check(0 == sessionRules(), @"profile deleted while on default: session kept");

        //(re)selecting the current profile keeps sessions, switching to another ends them
        // note: only checks that profile's directory exists, so (empty) temporary ones are used
        NSString* profilesDirectory = profiles.directory;
        profiles.directory = [[NSTemporaryDirectory() stringByResolvingSymlinksInPath] stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        for(NSString* name in @[@"Work", @"Home"])
        {
            [NSFileManager.defaultManager createDirectoryAtPath:[profiles.directory stringByAppendingPathComponent:name] withIntermediateDirectories:YES attributes:nil error:NULL];
        }
        NSArray* switches = @[@[@"", @YES, @"default profile selected again: session kept"],
                              @[@"Work", @NO, @"other profile selected: sessions ended"],
                              @[@"Work", @YES, @"same profile selected again: session kept"],
                              @[@"Home", @NO, @"yet another profile selected: sessions ended"],
                              @[@"", @NO, @"default profile selected: sessions ended"]];
        ((TestPreferences*)preferences).saved = @{PREF_LEARNING_MODE:@YES};
        for(NSArray* info in switches)
        {
            __block BOOL wasSet = NO;
            NSUInteger generation = provider.learningProfileGeneration;
            BOOL kept = [info[1] boolValue];
            reset(nil);
            [[[XPCDaemon alloc] init] setProfile:([info[0] length] ? info[0] : nil) reply:^(BOOL result) { wasSet = result; }];
            check(wasSet && ((kept ? 0 : -1) == sessionRules()) && (kept == (generation == provider.learningProfileGeneration)), info[2]);
        }
        ((TestPreferences*)preferences).saved = @{PREF_LEARNING_MODE:@NO};
        reset(nil);
        [[[XPCDaemon alloc] init] setProfile:nil reply:^(BOOL result) { }];
        check(-1 == sessionRules(), @"same profile selected again, but learning mode is off (in its file): sessions ended");
        ((TestPreferences*)preferences).saved = nil;
        [NSFileManager.defaultManager removeItemAtPath:profiles.directory error:NULL];
        profiles.directory = profilesDirectory;

        // A profile change must wait for an in-flight learning save.
        reset(nil);
        dispatch_semaphore_t saving = dispatch_semaphore_create(0);
        dispatch_semaphore_t finishSave = dispatch_semaphore_create(0);
        dispatch_semaphore_t switching = dispatch_semaphore_create(0);
        dispatch_semaphore_t switched = dispatch_semaphore_create(0);
        dispatch_group_t work = dispatch_group_create();
        ((TestRules*)rules).onSave = ^{
            dispatch_semaphore_signal(saving);
            dispatch_semaphore_wait(finishSave, DISPATCH_TIME_FOREVER);
        };
        dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
        dispatch_group_async(work, queue, ^{
            [provider processEvent:tcp];
            [provider saveLearnedRules];
        });
        check(0 == dispatch_semaphore_wait(saving, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)),
              @"learning save entered before profile change");
        dispatch_group_async(work, queue, ^{
            dispatch_semaphore_signal(switching);
            [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) {
                dispatch_semaphore_signal(switched);
            }];
        });
        dispatch_semaphore_wait(switching, DISPATCH_TIME_FOREVER);
        check(0 != dispatch_semaphore_wait(switched, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC)),
              @"profile transition waits for the old profile's learning save");
        dispatch_semaphore_signal(finishSave);
        dispatch_group_wait(work, DISPATCH_TIME_FOREVER);
        check(-1 == sessionRules(), @"profile transition ends the session after the save");

        //learned rules aren't saved while handling the flow (that's under the provider lock)
        // but are before a profile transition, which replaces the (in-memory) rules
        reset(nil);
        provider.learnedRulesUnsaved = NO;
        __block int saves = 0;
        __block BOOL savedRule = NO;
        __block BOOL savedInSession = NO;
        ((TestRules*)rules).onSave = ^{
            saves++;
            savedRule = (nil != ruleFor(@"example.com", @"443"));
            savedInSession = (-1 != sessionRules());
        };
        [provider processEvent:tcp];
        check(nil != ruleFor(@"example.com", @"443"), @"learned rule is added (in memory)");
        check(0 == saves, @"learned rule isn't saved while its flow is handled");
        [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
        check(1 == saves && savedRule, @"profile transition saves the unsaved learned rule");
        check(savedInSession, @"learned rule is saved before the transition ends the session");
        [[[XPCDaemon alloc] init] addProfile:@"Home" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
        check(1 == saves, @"nothing unsaved: next profile transition doesn't save again");
        ((TestRules*)rules).onSave = nil;

        //saving fails: (periodically) tried again, but never into another profile
        reset(nil);
        provider.learnedRulesUnsaved = NO;
        ((TestRules*)rules).saveFails = YES;
        [provider processEvent:tcp];
        [provider saveLearnedRules];
        check(YES == provider.learnedRulesUnsaved, @"saving learned rule fails: it's still unsaved");
        ((TestRules*)rules).saveFails = NO;
        atomic_store(&saveCount, 0);
        [provider reapDeadFlows];
        check((1 == atomic_load(&saveCount)) && (YES != provider.learnedRulesUnsaved), @"saving learned rule fails: tried again (every minute)");
        ((TestRules*)rules).saveFails = YES;
        [provider processEvent:udp];
        [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
        check(YES != provider.learnedRulesUnsaved, @"saving learned rule fails, then profile changes: not saved into the new one");

        //(slow) preference update, e.g. as it downloads a list
        // a learning program's connection isn't held up meanwhile ...as then all others would be too
        reset(nil);
        __block BOOL handled = NO;
        ((TestPreferences*)preferences).onUpdate = ^{
            dispatch_semaphore_t done = dispatch_semaphore_create(0);
            dispatch_async(queue, ^{
                [provider processEvent:tcp];
                dispatch_semaphore_signal(done);
            });
            handled = (0 == dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)));
        };
        xpcUpdate(@{PREF_USE_BLOCK_LIST:@YES});
        ((TestPreferences*)preferences).onUpdate = nil;
        check((YES == handled) && (1 == sessionRules()), @"preferences are being updated: connection is learned, w/o waiting for that");

        //other programs aren't learned
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        [provider.learningSessions start:@"some.other.program" path:@"/Applications/Other.app" duration:15*60];
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"another program's session: this program isn't learned");

        //what the app sees (via XPC)
        printf("\n  sessions, as the app sees them:\n");
        reset(nil);
        check(1 == xpcSessions().count, @"learning mode on: session listed");
        preferences.preferences[PREF_PASSIVE_MODE] = @YES;
        check(0 == xpcSessions().count, @"passive mode on: no sessions listed");
        preferences.preferences[PREF_PASSIVE_MODE] = @NO;
        preferences.preferences[PREF_LEARNING_MODE] = @NO;
        check(0 == xpcSessions().count, @"learning mode off: no sessions listed");
        preferences.preferences[PREF_LEARNING_MODE] = @YES;
        [[[XPCDaemon alloc] init] stopLearning:selfKey()];
        check(0 == xpcSessions().count, @"stopped (via XPC): no sessions listed");

        //answering an alert (the extension's reply handling)
        printf("\n  answering an alert:\n");
        
        //'Start learning': session, no (user) rule, the alerted flow is learned
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        TestFlow* alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, nil);
        check([provider.learningSessions isLearning:selfKey()], @"'Start learning': session started");
        check(nil == processRule(), @"'Start learning': no (process-wide) user rule");
        check((nil != ruleFor(@"example.com", @"443")) && (1 == sessionRules()), @"'Start learning': alerted connection learned");
        check([@NO isEqual:resumedAs(alerted)], @"'Start learning': alerted connection allowed");
        
        //'Start learning', but passive mode turned on meanwhile: just this connection is allowed ('once')
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, ^{ xpcUpdate(@{PREF_PASSIVE_MODE:@YES}); });
        check(-1 == sessionRules(), @"'Start learning', passive mode on meanwhile: no session");
        check(0 == ruleCount(), @"'Start learning', passive mode on meanwhile: no rule (esp. not process-wide)");
        check([@NO isEqual:resumedAs(alerted)], @"'Start learning', passive mode on meanwhile: just this connection allowed");
        
        //'Start learning', but learning mode turned off meanwhile: same
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, ^{ xpcUpdate(@{PREF_LEARNING_MODE:@NO}); });
        check((-1 == sessionRules()) && (0 == ruleCount()), @"'Start learning', learning mode off meanwhile: no session, no rule");
        check([@NO isEqual:resumedAs(alerted)], @"'Start learning', learning mode off meanwhile: just this connection allowed");
        
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, ^{
            [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
            addRule(@"example.com", @"443", RULE_STATE_BLOCK);
        });
        check((-1 == sessionRules()) && (1 == ruleCount()), @"alert from previous profile cannot start learning or add a rule");
        check([@YES isEqual:resumedAs(alerted)], @"alert from previous profile obeys the current profile block rule");

        reset(nil);
        [provider.learningSessions stop:selfKey()];
        NSUInteger previousAlertCount = deliveredAlertCount;
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, ^{
            [[[XPCDaemon alloc] init] addProfile:@"Work" preferences:@{PREF_LEARNING_MODE:@YES} reply:^(BOOL added) { }];
        });
        check((-1 == sessionRules()) && (0 == ruleCount()), @"unmatched stale learning reply creates no session or rule");
        check((previousAlertCount + 2 == deliveredAlertCount) && (nil != alertReply),
              @"unmatched stale learning reply delivers a fresh alert");
        check(nil == resumedAs(alerted), @"original flow remains held while the fresh alert is shown");
        NSMutableDictionary* freshReply = [deliveredAlert mutableCopy];
        freshReply[KEY_ACTION] = @RULE_STATE_BLOCK;
        freshReply[KEY_DURATION] = @(RuleDurationOnce);
        if(nil != alertReply) alertReply(freshReply);
        check([@YES isEqual:resumedAs(alerted)], @"blocking from the fresh alert drops the original flow");

        reset(nil);
        process.deleted = YES;
        [provider processEvent:tcp];
        check(nil == ruleFor(@"example.com", @"443"), @"deleted process flow is not learned during a session");
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 15*60, ^{
            check([deliveredAlert[KEY_PROCESS_DELETED] boolValue], @"alert identifies a deleted process");
            NSMutableDictionary* response = [deliveredAlert mutableCopy];
            [response removeObjectForKey:KEY_PROCESS_DELETED];
            deliveredAlert = response;
        });
        check((-1 == sessionRules()) && (0 == ruleCount()), @"deleted process cannot start learning through an alert reply");
        check([@NO isEqual:resumedAs(alerted)], @"deleted process learning reply allows only the alerted flow");
        process.deleted = NO;

        //'Block' (even w/ a learn duration): normal block rule, no session
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_BLOCK, 15*60, nil);
        check(-1 == sessionRules(), @"'Block': no session");
        check(RULE_STATE_BLOCK == processRule().action.intValue, @"'Block': (process-wide) block rule");
        check([@YES isEqual:resumedAs(alerted)], @"'Block': alerted connection blocked");
        
        //'Allow' (no learn duration): normal allow rule, no session
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        alerted = alertAndAnswer(RULE_STATE_ALLOW, 0, nil);
        check(-1 == sessionRules(), @"'Allow': no session");
        check(RULE_STATE_ALLOW == processRule().action.intValue, @"'Allow': (process-wide) allow rule");
        check([@NO isEqual:resumedAs(alerted)], @"'Allow': alerted connection allowed");

        //learned rules are saved (at most) once a second, and the app is told every few seconds
        printf("\n  saving learned rules & telling the app:\n");
        reset(nil);
        saveAndNotify = YES;
        provider.learnedRulesUnsaved = NO;
        atomic_store(&saveCount, 0);
        atomic_store(&rulesChangedCount, 0);
        XPCUserClient* client = alerts.xpcUserClient;
        alerts.xpcUserClient = [[TestUserClient alloc] init];
        for(int port = 7001; port <= 7010; port++)
        {
            [provider processEvent:flowTo(@"93.184.216.34", @"example.com", [NSString stringWithFormat:@"%d", port], IPPROTO_TCP)];
        }
        check((10 == sessionRules()) && (0 == atomic_load(&saveCount)) && (0 == atomic_load(&rulesChangedCount)), @"10 learned rules at once: not saved, and app not told yet");
        [NSThread sleepForTimeInterval:2];
        check((1 == atomic_load(&saveCount)) && (0 == atomic_load(&rulesChangedCount)), @"10 learned rules at once: saved once (a second later)");
        check(waitUntilTold(1) && (1 == atomic_load(&rulesChangedCount)), @"10 learned rules at once: app told once (a few seconds later)");
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"7011", IPPROTO_TCP)];
        check(waitUntilTold(2) && (2 == atomic_load(&saveCount)), @"another learned rule later: saved, and app told again");
        saveAndNotify = NO;
        alerts.xpcUserClient = client;

        //filter stopped (e.g. extension is disabled, or replaced), so it'll exit
        // note: last, as it does so via the main queue (that isn't run here)
        printf("\n  stopping the filter:\n");
        reset(nil);
        provider.learnedRulesUnsaved = NO;
        atomic_store(&saveCount, 0);
        __block int savesWhenStopped = -1;
        [provider processEvent:tcp];
        [provider stopFilterWithReason:NEProviderStopReasonProviderDisabled completionHandler:^{ savesWhenStopped = atomic_load(&saveCount); }];
        check(1 == savesWhenStopped, @"unsaved learned rule is saved first");

        printf("\n%s (%d failure(s))\n", (0 == failures) ? "✅ all passed" : "❌ failed", failures);
    }

    return (0 == failures) ? 0 : 1;
}
