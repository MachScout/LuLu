//
//  test_learning_mode_flows.m
//  tests (per-app) learning mode end-to-end, through the extension's real flow handling
//
//  compiled against the real extension sources (FilterDataProvider, Rules, Process, ...)
//  feeds fake (outbound) socket flows, from this (test) process, into -[FilterDataProvider processEvent:]
//  then checks the verdict, and which rules were created
//
//  nothing touches disk: rules & preferences are subclassed to not load or save
//  by default no client is connected, so flows that would alert are instead handled as 'no client' (allow, w/ process rule)
//  except for the alert tests, which connect a (fake) client that captures the alert, and answer it as the app would
//

@import OSLog;
@import Foundation;
@import NetworkExtension;

#import <mach/mach.h>

//extension's globals (rules, alerts, preferences, provider, ...)
#import "main.h"

#import "Rule.h"
#import "Process.h"
#import "GrayList.h"
#import "LearningSessions.h"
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
-(void)learnedRulesChanged;
@end

#pragma mark test doubles

//rules that are never loaded or saved
@interface TestRules : Rules
@end

@implementation TestRules
-(BOOL)load { return YES; }
-(BOOL)save { return YES; }
@end

//current profile (path), nil for default
static NSString* currentProfilePath = nil;

//preferences that are never loaded or saved
@interface TestPreferences : Preferences
@end

@implementation TestPreferences
-(NSString*)getCurrentProfile { return currentProfilePath; }
-(void)setCurrentProfile:(NSString*)profilePath { currentProfilePath = profilePath; }
-(BOOL)load { self.preferences = [NSMutableDictionary dictionary]; return YES; }
-(BOOL)save { return YES; }
-(BOOL)update:(NSDictionary*)updates replace:(BOOL)replace
{
    if(YES == replace) self.preferences = [NSMutableDictionary dictionary];
    [self.preferences addEntriesFromDictionary:updates];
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
static void (^alertReply)(NSDictionary*) = nil;

@interface TestUserClient : XPCUserClient
@end

@implementation TestUserClient
-(BOOL)isConnected { return YES; }
-(void)rulesChanged { }
-(BOOL)deliverAlert:(NSDictionary*)alert reply:(void (^)(NSDictionary*))reply
{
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

        //other programs aren't learned
        reset(nil);
        [provider.learningSessions stop:selfKey()];
        [provider.learningSessions start:@"some.other.program" path:@"/Applications/Other.app" duration:15*60];
        [provider processEvent:flowTo(@"93.184.216.34", @"example.com", @"443", IPPROTO_TCP)];
        check(nil == ruleFor(@"example.com", @"443"), @"another program's session: this program isn't learned");

        printf("\n%s (%d failure(s))\n", (0 == failures) ? "✅ all passed" : "❌ failed", failures);
    }

    return (0 == failures) ? 0 : 1;
}
