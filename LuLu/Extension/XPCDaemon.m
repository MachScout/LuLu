//
//  file: XPCDaemon.m
//  project: lulu (launch daemon)
//  description: interface for XPC methods, invoked by user
//
//  created by Patrick Wardle
//  copyright (c) 2017 Objective-See. All rights reserved.
//

#import "Rule.h"
#import "Rules.h"
#import "Alerts.h"
#import "consts.h"
#import "Profiles.h"
#import "XPCDaemon.h"
#import "utilities.h"
#import "Preferences.h"
#import "SelfDefense.h"
#import "FilterDataProvider.h"

//global rules obj
extern Rules* rules;

//global alerts obj
extern Alerts* alerts;

//global profiles obj
extern Profiles* profiles;

//global prefs obj
extern Preferences* preferences;

//self-defense
extern SelfDefense* selfDefense;

//filter provider
extern FilterDataProvider* provider;

//global log handle
extern os_log_t logHandle;

@implementation XPCDaemon

//check in
// if this is invoked (& replies), the daemon is up & accepting XPC connections
-(void)checkIn:(void (^)(BOOL))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);

    //(always) happy
    reply(YES);

    return;
}

//send preferences to the client
-(void)getPreferences:(void (^)(NSDictionary*))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //reply w/ prefs
    reply(preferences.preferences);
        
    return;
}

//update preferences
// note: sends full preferences back to the client
-(void)updatePreferences:(NSDictionary*)updates reply:(void (^)(NSDictionary*))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' (%{public}@)", __PRETTY_FUNCTION__, updates);
    
    //call into prefs obj
    // note: not under the provider lock, as this might download a (remote) list
    //       ...while a learning program's flow would wait for the lock, holding up all other flows
    if(YES != [preferences update:updates replace:NO])
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to updates to preferences");
    }
    
    //learning mode turned off (or passive mode on)?
    // end all (per-app) learning sessions
    @synchronized(provider)
    {
        [provider stopLearningIfNotAllowed];
    }
    
    //reply w/ prefs
    reply(preferences.preferences);
    
    return;
}

//send rules to the client
-(void)getRules:(void (^)(NSData*))reply
{
    //archived rules
    NSData* archivedRules = nil;
    
    //error
    NSError* error = nil;
    
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //archive rules
    // under lock, as rules may be mutated concurrently (e.g. temp rule added/reaped)
    @synchronized(rules)
    {
        archivedRules = [NSKeyedArchiver archivedDataWithRootObject:rules.rules requiringSecureCoding:YES error:&error];
    }
    if(nil == archivedRules)
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to archive rules: %{public}@", error);
            
    } else os_log_debug(logHandle, "archived %lu rules, and sending to user...", (unsigned long)rules.rules.count);

    //reply w/ rules
    reply(archivedRules);
           
    return;
}

//add a rule
-(void)addRule:(NSDictionary*)info
{
    //binary obj
    Binary* binary = nil;
    
    //rule info
    NSMutableDictionary* ruleInfo = nil;
    
    //default cs flags
    SecCSFlags flags = kSecCSDefaultFlags | kSecCSCheckNestedCode | kSecCSDoNotValidateResources | kSecCSCheckAllArchitectures;
    
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with info: %{public}@", __PRETTY_FUNCTION__, info);
    
    //make copy
    ruleInfo = [info mutableCopy];
    
    //non-specific path
    // init binary and cs info
    if(YES != [info[KEY_PATH] hasSuffix:VALUE_ANY])
    {
        //init binary obj w/ path
        binary = [[Binary alloc] init:info[KEY_PATH]];
        if(nil == binary)
        {
            //err msg
            os_log_error(logHandle, "ERROR: failed init binary object for %@", info[KEY_PATH]);
            
            //bail
            goto bail;
        }
        
        //generate cs info
        [binary generateSigningInfo:flags];
        
        //add any code signing info
        if(nil != binary.csInfo) 
        {
            //add
            ruleInfo[KEY_CS_INFO] = binary.csInfo;
        }
    }
    
    //create and add rule
    if(YES != [rules add:[[Rule alloc] init:ruleInfo] save:YES])
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to add rule for %{public}@", ruleInfo[KEY_PATH]);
         
        //bail
        goto bail;
    }
    
    //dbg msg
    os_log_debug(logHandle, "added rule");
    
bail:
    
    return;
}

//disable (or re-enable) rule
-(void)toggleRule:(NSString*)key rule:(NSString*)uuid state:(NSNumber*)state
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with key: %{public}@, rule id: %{public}@", __PRETTY_FUNCTION__, key, uuid);
    
    //toggle
    if(YES != [rules toggleRule:key rule:uuid state:state])
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to toggle rule");
        
        //bail
        goto bail;
    }
    
    //dbg msg
    os_log_debug(logHandle, "toggled rule");
    
bail:
    
    return;

}

//delete rule
-(void)deleteRule:(NSString*)key rule:(NSString*)uuid
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with key: %{public}@, rule id: %{public}@", __PRETTY_FUNCTION__, key, uuid);

    //delete rule
    if(YES != [rules delete:key rule:uuid])
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to delete rule");
        
        //bail
        goto bail;
    }
    
    //dbg msg
    os_log_debug(logHandle, "deleted rule");
    
bail:
    
    return;
}

//import rules
-(void)importRules:(NSData*)importedRules userOnly:(BOOL)userOnly result:(void (^)(BOOL))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //import rules
    reply([rules import:importedRules userOnly:userOnly]);

    return;
}

//cleanup rules
-(void)cleanupRules:(BOOL)full reply:(void (^)(NSInteger))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //cleanup rules
    reply([rules cleanup:full]);

    return;
}

//uninstall
-(void)uninstall:(void (^)(BOOL))reply
{
    //flag
    BOOL uninstalled = NO;
    
    //directory
    NSString* path = nil;

    //error
    NSError* error = nil;
    
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //init path w/ install dir
    path = INSTALL_DIRECTORY;
    
    //remove install directory
    if(YES != [NSFileManager.defaultManager removeItemAtPath:path error:&error])
    {
        //err msg
        os_log_error(logHandle, "ERROR: failed to remove %{public}@ (error: %{public}@)", path, error);
    }
    else
    {
        //dbg msg
        os_log_debug(logHandle, "removed %{public}@", path);
        
        //happy
        uninstalled = YES;
    }
    
    //up to Obj-See's install dir
    path = [path stringByDeletingLastPathComponent];
    
    //no other Obj-See tools?
    // remove the Obj-See directory too
    if( (0 == [[NSFileManager.defaultManager contentsOfDirectoryAtPath:path error:&error] count]) &&
        (nil == error) )
    {
        //remove
        if(YES != [NSFileManager.defaultManager removeItemAtPath:path error:&error])
        {
            //err msg
            os_log_error(logHandle, "ERROR: failed to delete %{public}@ (error: %{public}@)", path, error);
        }
        else
        {
            //dbg msg
            os_log_debug(logHandle, "removed %{public}@", path);
            
            //happy
            uninstalled = YES;
        }
    }
    
    //return result
    reply(uninstalled);
    
    return;
}

//get current profile *name*
-(void)getCurrentProfile:(void (^)(NSString*))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //reply
    reply([[preferences getCurrentProfile] lastPathComponent]);
        
    return;
}

//get list of profile names
-(void)getProfiles:(void (^)(NSArray*))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);
    
    //reply w/ prefs
    // return immutable copy
    reply([profiles enumerate].copy);
        
    return;
}

//add profile
-(void)addProfile:(NSString*)name preferences:(NSDictionary*)newPreferences reply:(void (^)(BOOL))reply
{
    //flag
    BOOL wasAdded = NO;
    
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with %{public}@", __PRETTY_FUNCTION__, name);
    
    @synchronized(provider)
    {
        //save any (not yet saved) learned rules
        // as they belong to the current profile, whose (in-memory) rules might be replaced
        [provider saveLearnedRules];

        NSString* previousProfile = [preferences getCurrentProfile];
        wasAdded = [profiles add:name preferences:newPreferences];
        NSString* currentProfile = [preferences getCurrentProfile];
        if(wasAdded || (previousProfile != currentProfile && ![previousProfile isEqualToString:currentProfile]))
        {
            [provider learningProfileChanged];
        }

        if(!wasAdded)
        {
            //err msg
            os_log_error(logHandle, "ERROR: failed to add new profile '%{public}@'", name);

            //bail
            goto bail;
        }

        //dbg msg
        os_log_debug(logHandle, "added new profile '%{public}@'", name);
    }

bail:
    
    reply(wasAdded);
    
    return;
}

//set profile
-(void)setProfile:(NSString*)name reply:(void (^)(BOOL))reply
{
    //flag
    BOOL wasSet = NO;

    //full path
    NSString* newProfilePath = nil;

    //current profile (before switching)
    NSString* currentProfile = nil;

    //directory flag
    BOOL isDirectory = NO;

    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with name: %{public}@", __PRETTY_FUNCTION__, name);

    @synchronized(provider)
    {
        //new profile?
        if(nil != name)
        {
            //init path for new profile directory
            // note: resolves (client-supplied) name, ensuring it's within the profiles directory
            newProfilePath = [profiles resolve:name];
            if(nil == newProfilePath)
            {
                //err msg
                os_log_error(logHandle, "ERROR: failed to resolve profile name '%{public}@'", name);
                goto bail;
            }

            //ensure profile (directory) exists
            // otherwise would switch to an empty profile (default rules/prefs)
            if( (YES != [NSFileManager.defaultManager fileExistsAtPath:newProfilePath isDirectory:&isDirectory]) ||
                (YES != isDirectory) )
            {
                //err msg
                os_log_error(logHandle, "ERROR: profile '%{public}@' doesn't exist", newProfilePath);
                goto bail;
            }
        }

        //save any (not yet saved) learned rules
        // as they belong to the current profile, whose (in-memory) rules might be replaced
        [provider saveLearnedRules];

        //grab current profile
        // to tell if it's actually changing
        currentProfile = [preferences getCurrentProfile];

        //set
        [profiles set:newProfilePath];

        //reload rules
        [rules load];

        //reload prefs
        [preferences load];

        //switched to another profile?
        // end all (per-app) learning sessions, as they were started under the previous one (its rules & prefs)
        if( (newProfilePath != currentProfile) &&
            (YES != [newProfilePath isEqualToString:currentProfile]) )
        {
            [provider learningProfileChanged];
        }
        //(re)selected the current one
        // keep sessions, unless learning is (per its reloaded prefs) no longer allowed
        else
        {
            [provider stopLearningIfNotAllowed];
        }

        //happy
        wasSet = YES;

        //dbg msg
        os_log_debug(logHandle, "set profile to %{public}@", newProfilePath ? newProfilePath : @"Default");
    }

bail:

    if(wasSet) [alerts.xpcUserClient rulesChanged];
    reply(wasSet);

    return;
}

//delete profile
-(void)deleteProfile:(NSString*)name reply:(void (^)(BOOL))reply
{
    //flag
    BOOL wasDeleted = NO;
    
    //current profile (before deletion)
    NSString* currentProfile = nil;
    
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s' with name: %{public}@", __PRETTY_FUNCTION__, name);
    
    //sanity check
    if(nil == name)
    {
        //err msg
        os_log_error(logHandle, "ERROR: profile name is nil, so ignoring...");
        goto bail;
    }

    @synchronized(provider)
    {
        //save any (not yet saved) learned rules
        // as they belong to the current profile, whose (in-memory) rules might be replaced
        [provider saveLearnedRules];

        //grab current profile
        // to tell if the deleted profile was the current one
        currentProfile = [preferences getCurrentProfile];

        //delete profile
        if(YES != [profiles delete:name])
        {
            //err msg
            os_log_error(logHandle, "ERROR: failed to delete profile");
            goto bail;
        }

        //deleted the current profile?
        // end all (per-app) learning sessions, as the default profile (its rules & prefs) is now current
        if( (nil != currentProfile) &&
            (YES != [currentProfile isEqualToString:[preferences getCurrentProfile]]) )
        {
            [provider learningProfileChanged];
        }

        //happy
        wasDeleted = YES;

        //dbg msg
        os_log_debug(logHandle, "deleted profile %{public}@", name);
    }

bail:
    
    reply(wasDeleted);
    
    return;
}

//get self-defense status
// if enabled but not (yet) active, (re)tries to start it first, e.g. as full disk access may now be granted
-(void)selfDefenseStatus:(void (^)(NSInteger))reply
{
    //enabled?
    // (re)start, which is a no-op if already active
    if(YES == [preferences.preferences[PREF_SELF_DEFENSE] boolValue])
    {
        reply([selfDefense start]);
        return;
    }

    reply([selfDefense status]);
    return;
}

//get (per-app) learning mode sessions
-(void)getLearningSessions:(void (^)(NSArray*))reply
{
    //dbg msg
    os_log_debug(logHandle, "XPC request: '%s'", __PRETTY_FUNCTION__);

    //not allowed? none
    if(YES != [provider isLearningAllowed])
    {
        reply(@[]);
        return;
    }

    reply([provider.learningSessions sessions]);
    return;
}

//stop (per-app) learning mode for an item
-(void)stopLearning:(NSString*)key
{
    //dbg msg
    os_log(logHandle, "XPC request: '%s' with key: %{public}@", __PRETTY_FUNCTION__, key);

    @synchronized(provider)
    {
        [provider.learningSessions stop:key];
    }
    return;
}

@end
