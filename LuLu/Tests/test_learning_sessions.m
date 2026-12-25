//
//  file: test_learning_sessions.m
//  project: lulu (tests)
//  description: tests for per-app (temporary) learning sessions
//               compiles against the real Extension/LearningSessions.m
//

@import Foundation;

#import "LearningSessions.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if(cond) { printf("  ✅ %s\n", msg); } \
    else { printf("  ❌ %s\n", msg); failures++; } \
} while(0)

int main(int argc, const char * argv[])
{
    @autoreleasepool
    {
        NSDate* now = [NSDate dateWithTimeIntervalSince1970:1000000];

        printf("🧪 LearningSessions\n");

        //no session
        LearningSessions* sessions = [[LearningSessions alloc] init];
        CHECK(NO == [sessions isLearning:@"app-a" at:now], "no session by default");

        //started session is active before expiry
        [sessions start:@"app-a" path:@"/Applications/A.app" duration:15*60 at:now];
        CHECK(YES == [sessions isLearning:@"app-a" at:now], "active right after start");
        CHECK(YES == [sessions isLearning:@"app-a" at:[now dateByAddingTimeInterval:15*60 - 1]], "active just before expiry");

        //other apps are unaffected
        CHECK(NO == [sessions isLearning:@"app-b" at:now], "other app is not learning");

        //expired
        CHECK(NO == [sessions isLearning:@"app-a" at:[now dateByAddingTimeInterval:15*60]], "inactive at expiry");

        //expired session is dropped (stays inactive even if asked with an earlier time)
        CHECK(NO == [sessions isLearning:@"app-a" at:now], "expired session is removed");

        //restart extends
        [sessions start:@"app-a" path:@"/Applications/A.app" duration:15*60 at:now];
        [sessions start:@"app-a" path:@"/Applications/A.app" duration:30*60 at:[now dateByAddingTimeInterval:10*60]];
        CHECK(YES == [sessions isLearning:@"app-a" at:[now dateByAddingTimeInterval:35*60]], "restart replaces expiry");

        //invalid input is ignored
        [sessions start:@"app-c" path:nil duration:0 at:now];
        CHECK(NO == [sessions isLearning:@"app-c" at:now], "zero duration is ignored");
        [sessions start:@"app-c" path:nil duration:-60 at:now];
        CHECK(NO == [sessions isLearning:@"app-c" at:now], "negative duration is ignored");
        [sessions start:nil path:nil duration:60 at:now];
        CHECK(NO == [sessions isLearning:nil at:now], "nil key is ignored");

        //convenience (wall clock) variants
        [sessions start:@"app-d" path:@"/bin/d" duration:60];
        CHECK(YES == [sessions isLearning:@"app-d"], "wall clock: active after start");

        //concurrent access
        dispatch_apply(1000, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^(size_t i) {
            NSString* key = [NSString stringWithFormat:@"app-%zu", i % 10];
            [sessions start:key path:key duration:60 at:now];
            (void)[sessions isLearning:key at:now];
        });
        CHECK(YES == [sessions isLearning:@"app-5" at:now], "concurrent start/check is safe");

        //rule counting, listing & stopping
        LearningSessions* list = [[LearningSessions alloc] init];
        [list start:@"app-x" path:@"/Applications/X.app" duration:30*60 at:now];
        [list start:@"app-y" path:@"/Applications/Y.app" duration:15*60 at:now];
        [list ruleAdded:@"app-x" endpoint:@"a.example.com:443/6"];
        [list ruleAdded:@"app-x" endpoint:@"b.example.com:443/6"];
        [list ruleAdded:@"app-x" endpoint:@"a.example.com:443/6"];
        [list ruleAdded:@"app-x" endpoint:nil];
        [list ruleAdded:@"not-learning" endpoint:@"a.example.com:443/6"];

        NSArray* active = [list sessionsAt:now];
        CHECK(2 == active.count, "lists active sessions");
        CHECK([active.firstObject[KEY_LEARN_KEY] isEqualToString:@"app-y"], "sorted by expiration (soonest first)");
        CHECK([active.lastObject[KEY_LEARN_PATH] isEqualToString:@"/Applications/X.app"], "session has path");
        CHECK(2 == [active.lastObject[KEY_LEARN_RULES] integerValue], "counts rules per session (each endpoint once)");
        CHECK(0 == [active.firstObject[KEY_LEARN_RULES] integerValue], "rule count is per app");

        //learned endpoints
        CHECK(YES == [list hasLearned:@"app-x" endpoint:@"a.example.com:443/6"], "knows endpoints it created a rule for");
        CHECK(NO == [list hasLearned:@"app-x" endpoint:@"a.example.com:443/17"], "other protocol isn't learned yet");
        CHECK(NO == [list hasLearned:@"app-y" endpoint:@"a.example.com:443/6"], "learned endpoints are per app");
        CHECK(NO == [list hasLearned:@"not-learning" endpoint:@"a.example.com:443/6"], "nothing is learned w/o a session");
        CHECK(NO == [list hasLearned:nil endpoint:nil], "nil key/endpoint is ignored");

        //restart keeps the rule count
        [list start:@"app-x" path:@"/Applications/X.app" duration:60*60 at:now];
        CHECK(2 == [[list sessionsAt:now].lastObject[KEY_LEARN_RULES] integerValue], "restart keeps rule count");
        CHECK(YES == [list hasLearned:@"app-x" endpoint:@"a.example.com:443/6"], "restart keeps learned endpoints");

        //expired sessions aren't listed
        CHECK(1 == [list sessionsAt:[now dateByAddingTimeInterval:20*60]].count, "expired session not listed");

        //stop
        [list stop:@"app-x"];
        CHECK(NO == [list isLearning:@"app-x" at:now], "stop ends session");
        CHECK(0 == [list sessionsAt:now].count, "stopped session not listed");
        [list stop:nil];

        //started again (after stop): count starts over
        [list start:@"app-x" path:@"/Applications/X.app" duration:60*60 at:now];
        CHECK(0 == [[list sessionsAt:now].lastObject[KEY_LEARN_RULES] integerValue], "new session after stop starts at 0 rules");
        CHECK(NO == [list hasLearned:@"app-x" endpoint:@"a.example.com:443/6"], "new session after stop can learn the same endpoints again");

        //stop all
        [list start:@"app-z" path:@"/Applications/Z.app" duration:60*60 at:now];
        [list stopAll];
        CHECK(0 == [list sessionsAt:now].count, "stop all ends every session");
        CHECK(NO == [list isLearning:@"app-z" at:now], "stop all: not learning");

        printf("\n%s (%d failure(s))\n", (0 == failures) ? "✅ all passed" : "❌ FAILED", failures);
    }

    return (0 == failures) ? 0 : 1;
}
