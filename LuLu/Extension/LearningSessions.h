//
//  file: LearningSessions.h
//  project: lulu (launch daemon)
//  description: per-app (temporary) learning mode sessions (header)
//
//  while a process (key) is learning, its new endpoints are allowed
//  and a (passive) rule is created for each; sessions are in-memory only
//

@import Foundation;

#import "consts.h"

@interface LearningSessions : NSObject

//start (or restart) learning for a process key
// note: ignored for a nil key or a non-positive duration
-(void)start:(NSString*)key path:(NSString*)path duration:(NSTimeInterval)duration;
-(void)start:(NSString*)key path:(NSString*)path duration:(NSTimeInterval)duration at:(NSDate*)now;

//is process key (still) learning?
// note: expired sessions are removed
-(BOOL)isLearning:(NSString*)key;
-(BOOL)isLearning:(NSString*)key at:(NSDate*)now;

//count a rule created by a session, for an endpoint (e.g. 'host:port/protocol')
// note: each endpoint is only counted once (so a rule created twice, e.g. by racing flows, is counted once)
-(void)ruleAdded:(NSString*)key endpoint:(NSString*)endpoint;

//has (still active) session already created a rule for an endpoint?
// if that rule is gone, the user deleted, disabled, or edited it ...so it shouldn't be created again
-(BOOL)hasLearned:(NSString*)key endpoint:(NSString*)endpoint;

//stop learning for a process key
-(void)stop:(NSString*)key;

//stop learning for all process keys
// e.g. when learning mode is turned off, or passive mode on
-(void)stopAll;

//active sessions
// array of dictionaries (KEY_LEARN_*), sorted by expiration
-(NSArray<NSDictionary*>*)sessions;
-(NSArray<NSDictionary*>*)sessionsAt:(NSDate*)now;

@end
