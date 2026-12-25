//
//  FilterDataProvider.h
//  LuLu
//
//  Created by Patrick Wardle on 8/1/20.
//  Copyright (c) 2020 Objective-See. All rights reserved.
//

#import <bsm/libbsm.h>

@import OSLog;
@import NetworkExtension;

#import "GrayList.h"
#import "LearningSessions.h"

@class Process;

@interface FilterDataProvider : NEFilterDataProvider

/* PROPERTIES */

//(process) cache
@property(atomic, retain)NSCache* cache;

//graylist obj
@property(nonatomic, retain)GrayList* grayList;

//related flows
@property(nonatomic, retain)NSMutableDictionary* relatedFlows;

//per-app (temporary) learning sessions
@property(nonatomic, retain)LearningSessions* learningSessions;

// Changes under the provider lock alongside profile transitions and session changes.
@property(atomic)NSUInteger learningProfileGeneration;

//learned rules added (in memory), but not saved yet
// note: only accessed under the provider lock
@property(nonatomic)BOOL learnedRulesUnsaved;

//timer to reap flows whose process has terminated
@property(nonatomic, strong)dispatch_source_t reapTimer;

/* METHODS */

//get best hostname from flow
// prioritizes domain names over IP addresses
-(NSString*)getBestHostnameFromFlow:(NEFilterSocketFlow*)flow;

//is (per-app) learning mode allowed?
-(BOOL)isLearningAllowed;

//(per-app) learning mode: end all sessions, if learning is no longer allowed
-(void)stopLearningIfNotAllowed;

//(per-app) learning mode: end all sessions, as the current profile changed
// note: called w/ the provider lock held
-(void)learningProfileChanged;

//create (and optionally save) a passive rule for a flow's specific endpoint
-(BOOL)addEndpointRule:(Process*)process flow:(NEFilterSocketFlow*)flow action:(NSNumber*)action learned:(BOOL)learned save:(BOOL)save;

//(per-app) learning mode: save learned rules that haven't been saved yet
-(void)saveLearnedRules;

//resume flows + drop their key(s)
// pass a (process) key to resume just that one; pass nil to resume all keys
-(void)resumeFlowsForKey:(NSString*)key verdict:(NEFilterNewFlowVerdict*)verdict;

//remove a single (specific) flow from a key's queue
-(void)removeRelatedFlow:(NEFilterSocketFlow*)flow forKey:(NSString*)key;

//reap flows whose process has terminated
// invoked periodically (timer) so paused flows of dead processes aren't held forever
-(void)reapDeadFlows;

//was flow created on behalf of its (exited) app by a (still running) delegate, e.g. mDNSResponder?
-(BOOL)isDelegated:(NEFilterFlow* _Nonnull)flow;

//is flow DNS (UDP/53) the system resolver is doing on the app's behalf?
-(BOOL)isResolverDNS:(NEFilterFlow* _Nonnull)flow;

@end
