//
//  file: LearningSessions.m
//  project: lulu (launch daemon)
//  description: per-app (temporary) learning mode sessions
//

#import "LearningSessions.h"

@implementation LearningSessions
{
    //process key -> session info (KEY_LEARN_*)
    NSMutableDictionary<NSString*, NSMutableDictionary*>* sessions;

    //process key -> endpoints a rule was created for
    // note: (only) its count is in the session info, as KEY_LEARN_RULES
    NSMutableDictionary<NSString*, NSMutableSet<NSString*>*>* endpoints;
}

-(id)init
{
    self = [super init];
    if(nil != self)
    {
        sessions = [NSMutableDictionary dictionary];
        endpoints = [NSMutableDictionary dictionary];
    }
    return self;
}

-(void)start:(NSString*)key path:(NSString*)path duration:(NSTimeInterval)duration
{
    [self start:key path:path duration:duration at:[NSDate date]];
}

-(void)start:(NSString*)key path:(NSString*)path duration:(NSTimeInterval)duration at:(NSDate*)now
{
    //sanity check
    if( (nil == key) || (duration <= 0) ) return;

    @synchronized(sessions)
    {
        //restart? keep its endpoints (rule count)
        if(nil == sessions[key]) endpoints[key] = [NSMutableSet set];

        sessions[key] = [@{KEY_LEARN_KEY:key,
                           KEY_LEARN_PATH:path ?: @"",
                           KEY_LEARN_EXPIRATION:[now dateByAddingTimeInterval:duration],
                           KEY_LEARN_RULES:@(endpoints[key].count)} mutableCopy];
    }
}

-(BOOL)isLearning:(NSString*)key
{
    return [self isLearning:key at:[NSDate date]];
}

-(BOOL)isLearning:(NSString*)key at:(NSDate*)now
{
    //sanity check
    if(nil == key) return NO;

    @synchronized(sessions)
    {
        NSDate* expiration = sessions[key][KEY_LEARN_EXPIRATION];
        if(nil == expiration) return NO;

        //still active?
        if(NSOrderedAscending == [now compare:expiration]) return YES;

        //expired, so remove
        [self stop:key];
    }

    return NO;
}

-(void)ruleAdded:(NSString*)key endpoint:(NSString*)endpoint
{
    //sanity check
    if( (nil == key) || (nil == endpoint) ) return;

    @synchronized(sessions)
    {
        NSMutableDictionary* session = sessions[key];
        if(nil == session) return;

        [endpoints[key] addObject:endpoint];
        session[KEY_LEARN_RULES] = @(endpoints[key].count);
    }
}

-(BOOL)hasLearned:(NSString*)key endpoint:(NSString*)endpoint
{
    //sanity check
    if( (nil == key) || (nil == endpoint) ) return NO;

    @synchronized(sessions)
    {
        return [endpoints[key] containsObject:endpoint];
    }
}

-(void)stop:(NSString*)key
{
    //sanity check
    if(nil == key) return;

    @synchronized(sessions)
    {
        [sessions removeObjectForKey:key];
        [endpoints removeObjectForKey:key];
    }
}

-(void)stopAll
{
    @synchronized(sessions)
    {
        [sessions removeAllObjects];
        [endpoints removeAllObjects];
    }
}

-(NSArray<NSDictionary*>*)sessions
{
    return [self sessionsAt:[NSDate date]];
}

-(NSArray<NSDictionary*>*)sessionsAt:(NSDate*)now
{
    NSMutableArray* active = [NSMutableArray array];

    @synchronized(sessions)
    {
        for(NSString* key in sessions.allKeys)
        {
            //(also) drops expired
            if(YES == [self isLearning:key at:now]) [active addObject:[sessions[key] copy]];
        }
    }

    //soonest to end first
    [active sortUsingComparator:^NSComparisonResult(NSDictionary* a, NSDictionary* b) {
        return [a[KEY_LEARN_EXPIRATION] compare:b[KEY_LEARN_EXPIRATION]];
    }];

    return active;
}

@end
