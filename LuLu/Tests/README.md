# LuLu Passive Mode Improvements Tests

This directory contains tests for the passive mode FQDN rule creation improvements.

## What's Tested

### 🎯 Domain Name Prioritization
- Prioritizes `flow.URL.host` over `flow.remoteHostname` over `remoteEndpoint.hostname`
- Ensures rules use domain names like `github.com` instead of IP addresses like `140.82.112.3`

### 🎨 Smart Port Display  
- Hides common ports (80, 443) for cleaner UI display
- Shows uncommon ports (8080, 3000, etc.) to highlight important information
- Preserves full data internally for precise filtering

### 🔗 End-to-End Integration
- Validates complete flow from network traffic to final rule display
- Tests real-world scenarios with complex URLs and various port configurations

## Running Tests

```bash
# Run the complete test suite
./run_passive_mode_tests.sh
```

## Test Results

✅ **9/9 tests pass** covering all functionality

### Before/After Examples

| Before (IP-based) | After (Domain-based) |
|------------------|---------------------|
| `140.82.112.3:443` | `github.com` |
| `52.36.184.210:443` | `api.slack.com` |
| `127.0.0.1:8080` | `localhost:8080` |

## Files

- `test_passive_mode_improvements.m` - Comprehensive test suite
- `run_passive_mode_tests.sh` - Build and run script
- `README.md` - This file

# Per-App Learning Mode Tests

`test_learning_sessions.m` tests `Extension/LearningSessions.m` (compiled directly, no copy): sessions start/expire per process key, other apps are unaffected, invalid input is ignored, and concurrent access is safe.

```bash
./run_learning_sessions_tests.sh
```

`test_learning_mode_flows.m` tests learning mode end-to-end, through the extension's real `-[FilterDataProvider processEvent:]`: the extension's sources are compiled in (minus `main.m`), and fake outbound flows from the test process are fed in. Rules and preferences are subclassed so nothing is read from or written to disk (switching profiles just needs their directories, so uses empty, temporary ones). It checks:

- a learning program's new connections are allowed and saved as host/port/protocol rules (counted by its session)
- every combination of learning mode (on/off), a session (yes/no) and passive mode (off, allow, block, each w/ and w/o 'create rules'): passive mode, when on, always wins; otherwise a connection is learned only w/ learning mode on and a session for that program
- saved (block or allow) rules win in every mode, and nothing is added
- turning learning mode off or passive mode on (via XPC, as the app does), adding a profile, switching to another or deleting the current one, ends all sessions; other preference changes (or deleting another profile, or selecting the current one again) don't
- a learned rule that the user deletes or disables isn't created again by its session, and a rule added while a connection is being handled applies to it
- a rule limited to a protocol (e.g. a learned one) still applies after a rule is created for another protocol: by passive mode, an alert's answer, or w/o a client. If there's no such rule, those rules are for any protocol
- imported rules can be limited to a protocol, but only a valid one
- learned rules are saved at most once a second, and the app is told about them every few seconds (many at once → one save, one notification)
- a failed save is tried again (but not into another profile), and stopping the filter saves first
- a slow preference update (e.g. that downloads a list) doesn't hold up a learning program's connections
- answering an alert: 'Start learning' starts a session (no user rule) and learns the alerted connection; if learning was turned off (or passive mode on) while the alert was shown, just that connection is allowed (no rule); 'Block' and 'Allow' create their usual rules
- another program's session doesn't make this one learn, and expired or stopped sessions learn nothing
- the app (via XPC) sees sessions only when learning is allowed

```bash
./run_learning_mode_flow_tests.sh
```
