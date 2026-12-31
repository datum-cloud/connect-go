# Conformance

connect-go targets the [Datum Connect SDK contract](https://github.com/datum-cloud/enhancements/blob/0d46726606d85de088f2b71427ae3f23e859fa3d/enhancements/networking/connectors/sdks/contract.md)
at revision `0d46726606d85de088f2b71427ae3f23e859fa3d`, contract version 0.3. The
contract and its [MASQUE transport](https://github.com/datum-cloud/enhancements/blob/0d46726606d85de088f2b71427ae3f23e859fa3d/enhancements/networking/connectors/sdks/transports/masque.md) prove
conformance with the scenarios in their Conformance sections:
[the contract's](https://github.com/datum-cloud/enhancements/blob/0d46726606d85de088f2b71427ae3f23e859fa3d/enhancements/networking/connectors/sdks/contract.md#conformance) Core, Credentials, Session
and Devices scenarios, and [the MASQUE transport's](https://github.com/datum-cloud/enhancements/blob/0d46726606d85de088f2b71427ae3f23e859fa3d/enhancements/networking/connectors/sdks/transports/masque.md#conformance).
The tables below map each scenario to the connect-go tests that prove it.

- **Covered** means the listed tests prove the scenario.
- **Pending** means connect-go doesn't meet the scenario yet. The linked issue
  tracks the change that will. The listed tests, if any, cover the part
  connect-go meets today.

Tests are named `package.Test`, where `connect` is the root package. They run
in-process against the `masque/masquetest` provider or fake drivers and
sessions, without privileges or network access.

## Checking conformance

```sh
task conformance
```

runs the whole test suite and prints each scenario's result: it fails when any
test fails, or when a test this file names doesn't run and pass. The
[Conformance workflow](.github/workflows/conformance.yaml) runs it on every
pull request and push to `main`, writes the result to the run's summary, and
checks that the documents under `internal/conformance/testdata` are the
contract's documents at the pinned revision.

`task conformance` shows partial progress: a pending scenario appears in the
report but doesn't fail it. A release that claims full conformance runs the
release check instead:

```sh
task conformance:release
```

It runs the same suite and fails unless every scenario in the pinned
contract appears here once, is covered, and is proven by tests that all ran
and passed. A pending scenario, a scenario missing from this file, or a
mapped test that failed, was skipped, didn't run or doesn't exist makes it
exit non-zero. So does a mapped test that passed while one of its subtests,
such as its HTTP/3 run, was skipped or failed. `task conformance` notes such
a subtest in the report without failing. The report's heading reads `(release)`, and its Release
blockers section names each scenario that blocks the release and why. Both
tasks write the report to `conformance-report.md` and the `go test -json`
events to `conformance.out`.

The [Release workflow](.github/workflows/release.yaml) calls
`task conformance:release`, so that task name is the stable entry point. It
attaches the report to the GitHub release; see [RELEASING.md](RELEASING.md).
To check events you already have, pass `-release` to the reporter directly;
it exits 0 when the release check passes, 1 when it doesn't, and 2 when it
can't produce a report:

```sh
go test -race -count=1 -json ./... > conformance.out
go run ./internal/conformance/cmd/report -release < conformance.out
```

`TestMatrix` in `internal/conformance`, part of `task test`, checks this file
against those copies: every scenario ID in the contract's documents appears
here exactly once with the documents' wording, every covered scenario names at
least one test, and every named test exists.

To move to a new contract revision, replace the copies, update
`ContractRevision` in `internal/conformance` and the links in `doc.go`, and
remap the scenarios that changed.

The Core, Credentials and Devices scenarios run against fake drivers, and the
Session and MASQUE scenarios against the real transport, as the contract's
Conformance section allows.

## Core

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| CORE-01 | Creating a client with missing or malformed configuration fails | Covered | `connect.TestNewInvalidConfig`, `connect.ExampleNew` |
| CORE-02 | State and network follow each transition; there is no network outside `up` and `fallback` | Covered | `connect.TestStateAndNetworkFollowTransitions` |
| CORE-03 | A transient failure reconnects with backoff | Covered | `connect.TestTransientFailureReconnects` |
| CORE-04 | The backoff keeps growing while tunnels drop soon after coming up | Covered | `connect.TestBackoffKeepsGrowingAfterShortSession` |
| CORE-05 | The backoff resets after a tunnel that stayed up past the stable window | Covered | `connect.TestBackoffResetsAfterStableSession` |
| CORE-06 | The stable window counts from the first `up` of an attempt | Covered | `connect.TestStableWindowStartsAtFirstUp` |
| CORE-07 | A refused credential is refetched once and the fresh one tried at once | Covered | `connect.TestRefusedCredentialIsRefetchedOnce` |
| CORE-08 | A rotated credential is picked up after a refusal | Covered | `masque.TestRotatedCredentialIsRefetched` |
| CORE-09 | The same credential returned after a refusal revokes | Covered | `connect.TestSameCredentialAfterRefusalRevokes` |
| CORE-10 | A fresh credential refused too revokes | Covered | `connect.TestFreshCredentialRefusedTooRevokes` |
| CORE-11 | A revoked credential ends the run with `Revoked` | Covered | `masque.TestRevokedCredentialStops`, `connect.TestSameCredentialAfterRefusalRevokes` |
| CORE-12 | A replaced session ends the run with `Replaced` | Covered | `connect.TestReplacedStops`, `connect.TestSessionEndReasons`, `masque.TestReplacedSessionEndsTheRun` |
| CORE-13 | A terminal state stays after the run ends | Covered | `connect.TestTerminalStateSticksAfterRun` |
| CORE-14 | A credential source failure is retried with backoff | Covered | `connect.TestCredentialSourceErrorRetries` |
| CORE-15 | A source that returns no credential counts as a source failure, also on refetch | Covered | `connect.TestNilCredentialIsASourceError`, `connect.TestNilCredentialOnRefetchIsASourceError` |
| CORE-16 | Stopping during a backoff wait ends the run promptly, without an error | Covered | `connect.TestCancelDuringBackoffReturnsPromptly` |
| CORE-17 | Stopping during a credential fetch ends the run without an error | Covered | `connect.TestCancelDuringCredentialFetchReturnsNil` |
| CORE-18 | Stopping while up ends the run without an error | Covered | `connect.TestUpThenCancelReturnsNil` |
| CORE-19 | A network change ends a running tunnel and reconnects at once | Covered | `connect.TestNetworkChangedReconnectsAtOnce`, `connect.TestNetworkChangeReachesTheDriver` |
| CORE-20 | A network change cuts a backoff wait short | Covered | `connect.TestNetworkChangedSkipsBackoffWait` |
| CORE-21 | A network change while the client is not running does nothing | Covered | `connect.TestNetworkChangedWhileIdleIsHarmless` |
| CORE-22 | Concurrent network changes count as one | Covered | `connect.TestNetworkChangedConcurrentCalls` |
| CORE-23 | A reader that falls behind loses the oldest events, never the newest | Covered | `connect.TestEmitKeepsNewestWhenFull`, `connect.TestEmitConcurrentWithReader` |
| CORE-24 | A slow reader still sees the `up` after many failures | Covered | `connect.TestSlowReaderStillGetsUpAfterManyFailures` |
| CORE-25 | Counters count traffic and reconnects | Covered | `connect.TestReporterCountsTraffic`, `connect.TestReconnectsCountTunnelsThatCameUp` |
| CORE-26 | A fallback path reports `fallback`, not `up` | Covered | `connect.TestFallbackPathReportsFallback`, `masque.TestFallbackToHTTP2` |

## Credentials

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| CRED-01 | Two credentials are equal only when their tokens match | Covered | `connect.TestCredentialEquality` |
| CRED-02 | A file source picks up a rotated file | Covered | `credential.TestFileTrimsAndPicksUpRotation`, `masque.TestGrantFilePicksUpRotation` |
| CRED-03 | An empty credential is an error, from any source | Covered | `credential.TestEmptyIsAnError`, `credential.TestEmptyIsAnErrorFromEverySource`, `masque.TestGrantSources` |
| CRED-04 | Environment and callback sources | Covered | `credential.TestEnv`, `credential.TestFunc`, `credential.ExampleFunc` |
| CRED-05 | A grant and a bare credential are both read | Covered | `masque.TestParseGrant`, `masque.TestGrantSources` |
| CRED-06 | The grant's VPC is available to the application | Covered | `masque.TestParseGrant`, `masque.ExampleParseGrant` |
| CRED-07 | A Connector-key source signs a token for every attempt that galactic's rules accept, with `aud` from the host of `authority` even when `endpoint` or `serverName` differs, `exp` at most 300 seconds after `iat`, and a new nonce each time; galactic's test vector signs byte for byte | Covered | `credential.TestConnectorKeyVector`, `credential.TestConnectorKeyTokens`, `credential.TestConnectorKeyNeedsAHost`, `connect.TestAudienceSourceGetsTheAuthorityHost`, `connect.TestAudienceSourceNewClient`, `masque.TestConnectorKeyEndToEnd` |
| CRED-08 | Creating a client with a Connector-key source fails with `InvalidConfig` for a seed that is not 32 bytes, a `keyId` that doesn't match the seed, a source VPC that differs from the client's, an IP-address authority, or a `propagation` that is not positive | Covered | `credential.TestNewConnectorKeyRejects`, `connect.TestNewChecksConnectorKey`, `masque.TestConnectorKeyRejectsAnIPAuthority` |
| CRED-09 | A Connector key refused with 401 reports `down` with `CredentialRefused`, retries with a new token after waits of 1, 2, 4 and 8 seconds, and reports `up` when the provider accepts it before the deadline | Covered | `connect.TestConnectorKey401RetriedUntilUp`, `connect.TestConnectorKeyRetrySchedule`, `masque.TestConnectorKey401RetriedEndToEnd` |
| CRED-10 | A Connector key still refused with 401 at the deadline is tried once at the deadline, then reports `revoked` and ends the run with `Revoked`, for the default deadline and a configured one | Covered | `connect.TestConnectorKeyRetrySchedule`, `connect.TestConnectorKey401RevokedAtTheDeadline`, `masque.TestConnectorKey401RevokedEndToEnd` |
| CRED-11 | A Connector key refused with 403, on the attempt's session or on a move's new session, reports `revoked` and ends the run with `Revoked` without another attempt | Covered | `connect.TestConnectorKey403Revokes`, `connect.TestRefusalPolicy`, `masque.TestConnectorKey403RevokesEndToEnd`, `masque.TestConnectorKey403OnAMoveRevokesEndToEnd` |
| CRED-12 | A network change during a Connector key's retry wait reconnects at once and doesn't move the deadline | Covered | `connect.TestConnectorKeyNetworkChangeKeepsTheDeadline` |
| CRED-13 | A tunnel that comes up closes the deadline: a 401 after a later reconnect gets a full `propagation` again | Covered | `connect.TestConnectorKeyUpClosesTheDeadline` |
| CRED-14 | The SDK never logs a Connector-key seed or a token it signed | Covered | `credential.TestConnectorKeyNeverPrintsSeed`, `masque.TestConnectorKeyEndToEnd`, `masque.TestConnectorKey401RetriedEndToEnd` |

## Session

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| SESSION-01 | A session ended with reason 1 reports `replaced` and ends the run with `Replaced`, also when it is either session of a move | Covered | `connect.TestSessionEndReasons`, `masque.TestReplacedSessionEndsTheRun`, `masque.TestAnotherClientTakingOverReplacesThisOne`, `masque.TestReason1EndsTheRunOnEitherSessionOfAMove` |
| SESSION-02 | A session ended with reason 2 reports `down` with `CredentialRefused` and fetches the credential again: after `up`, a different credential reconnects at once; the same credential, or a session that never reached `up`, waits out the backoff | Covered | `connect.TestSessionEndReason2`, `connect.TestSessionEndReason2ThenRefusalFollowsTheRefusalRules`, `masque.TestSessionEndWithReason2FetchesTheCredentialAgain` |
| SESSION-03 | A session ended with reason 0, an unknown reason, an empty `SESSION_END`, no `SESSION_END`, or a reset reports `down` and reconnects with backoff, and bytes after the reason are ignored | Covered | `connect.TestSessionEndReasons`, `masque.TestSessionEndWithoutReplacementReconnects`, `masque.TestSessionEndCapsule` |
| SESSION-04 | During a move, the old session's end with reason 3 neither ends the run nor reconnects when the move completes, including on a tunnel that carries no packets | Covered | `masque.TestOldSessionEndDuringSuccessfulMoveKeepsTheTunnel`, `masque.TestMoveBackToHTTP3WithoutTraffic` |
| SESSION-05 | A move whose new session fails, or doesn't complete within 5 seconds of the old session's end, reconnects with backoff | Covered | `masque.TestOldSessionEndAndFailedMoveReconnects`, `masque.TestProviderEndsHTTP2AndMoveFails`, `masque.TestHTTP2EndsDuringMoveBackDial` |
| SESSION-06 | A move that completes with a different network reports it, and the packet rules switch to it at once | Covered | `masque.TestMoveBackToADifferentNetwork` |
| SESSION-07 | A network change during a move ends both sessions and reconnects at once | Covered | `masque.TestNetworkChangeDuringAMove` |
| SESSION-08 | Every session of a client carries the same `galactic-client-id`, and a new client sends a different one | Covered | `connect.TestClientIDIsTheSameForEveryRun`, `masque.TestClientIDStaysTheSameForAClient` |
| SESSION-09 | A session ended with reason 3 outside a move reports `down` and reconnects with backoff | Covered | `connect.TestSessionEndReasons`, `masque.TestSessionEndWithoutReplacementReconnects` |
| SESSION-10 | During a move, the old session ending with reason 0, with no `SESSION_END`, or with a reset doesn't reconnect when the move completes within 5 seconds | Covered | `masque.TestOldSessionEndDuringSuccessfulMoveKeepsTheTunnel` |
| SESSION-11 | During a move, the old session ending with reason 2 abandons the move and acts as reason 2 | Covered | `masque.TestOldSessionReason2AbandonsTheMove` |
| SESSION-12 | A move whose new session is refused with a contract version, a 404, a 401, or a 403 of any source but a Connector key, or assigns no IPv6 prefix, or whose source fails to supply a credential, keeps the old session and the run without a reconnect. A move whose new session refuses the credential after the old session ended reports `down` with `CredentialRefused` and reconnects after the backoff | Covered | `masque.TestRefusedMoveKeepsTheOldSession`, `masque.TestRefusedCredentialOnTheNewSessionKeepsTheOldSession`, `masque.TestMoveBackWithoutAcceptedCredentialDoublesTheWait`, `masque.TestMoveBackWithoutCredentialKeepsHTTP2`, `masque.TestMoveBackRefusedAfterHTTP2EndedEndsRun`, `connect.TestCredentialRefusedAfterUpReconnectsAfterTheBackoff`, `masque.TestConnectorKey403OnAMoveRevokesEndToEnd` |
| SESSION-13 | During a move, the new session ending with reason 2 before the move completes closes the old session and acts as reason 2 | Covered | `masque.TestNewSessionReason2BeforeTheMoveCompletes` |
| SESSION-14 | Every move asks the credential source for a credential, and its new session carries the one the source returns then, not the attempt's | Covered | `masque.TestMoveBackFetchesFreshCredential`, `masque.TestMoveBackRefusedCredentialKeepsHTTP2` |

## Devices

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| DEV-01 | Packets read during a reconnect reach the next tunnel | Covered | `packetio.TestPacketSentDuringReconnectReachesNextTunnel`, `masque.TestPacketsReadBetweenRunsReachNextRun`, `masque.TestUnsentPacketGoesToNextRun` |
| DEV-02 | A device failure ends the attempt, reports `down` with the device's error, and reconnects with backoff | Covered | `packetio.TestDeviceCloseEndsAttempt`, `masque.TestDeviceFailureEndsRun` |
| DEV-03 | Stopping the client leaves the device open | Covered | `packetio.TestStoppedClientLeavesDeviceUsable`, `masque.TestReleaseStopsPumpAndKeepsDriver`, `masque.TestStoppedRunReleasesDeviceRead` |

## MASQUE

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| MASQUE-01 | Configuration without `authority` or `vpc` is rejected | Covered | `masque.TestConfigInvalid`, `connect.TestNewInvalidConfig` |
| MASQUE-02 | The client is assigned its network and forwards packets both ways over HTTP/3 | Covered | `masque.TestClientOverHTTP3`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-03 | Over HTTP/2, the same | Covered | `masque.TestFallbackToHTTP2`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-04 | Refusals map to errors as in the contract's Refusals and Paths: 401, 403, 400, 404 and 421 over HTTP/3 never try HTTP/2, and any other refusal over HTTP/2, or over HTTP/3 with `http` set to `h3`, reports `down` with `ProviderStatus` | Covered | `masque.TestRefusalsMapToErrors`, `masque.TestDialRefusals` |
| MASQUE-05 | HTTP/3 unanswered or refused with 503 falls back to HTTP/2 and reports `fallback` | Covered | `masque.TestFallbackToHTTP2` |
| MASQUE-06 | A reconnect while HTTP/3 is being skipped goes straight to HTTP/2, also when `h3Retry` is 0, and a network change ends the skip | Covered | `masque.TestReconnectSkipsHTTP3WhileItBacksOff`, `masque.TestSkipWhenMovingBackIsOff` |
| MASQUE-07 | A tunnel on HTTP/2 moves back to HTTP/3 without a reconnect, and keeps its network when the provider assigns the same one | Covered | `masque.TestMovesBackToHTTP3WithoutReconnect`, `masque.TestProviderSeesMoveBackToHTTP3` |
| MASQUE-08 | A failed move back keeps HTTP/2 and doubles the wait before the next try, and a completed move resets it to `h3Retry`. A move back refused with 503 and a `Retry-After` tries again after that delay, or after the longest wait if that is shorter, and leaves the wait as it was | Covered | `masque.TestFailedMoveKeepsHTTP2AndBacksOff`, `masque.TestH3RetryWaitCapAndReset`, `masque.TestMoveBackRefusedCredentialKeepsHTTP2`, `masque.TestMoveBackRetryAfterSchedulesRetry`, `masque.TestMoveBackRetryAfterIsCapped` |
| MASQUE-09 | No move back when `http` is `h3` or `h2`, or `h3Retry` is 0 | Covered | `masque.TestNoMoveBackWhenForcedOrDisabled`, `masque.TestH3RetryValidation` |
| MASQUE-10 | A move back whose credential is refused, or whose source fails to supply one, while HTTP/2 is up keeps HTTP/2 and the run and doubles the wait. One refused after HTTP/2 ended reconnects after the backoff with the credential the source then returns | Covered | `masque.TestRefusedCredentialOnTheNewSessionKeepsTheOldSession`, `masque.TestMoveBackWithoutAcceptedCredentialDoublesTheWait`, `masque.TestMoveBackWithoutCredentialKeepsHTTP2`, `masque.TestMoveBackRefusedAfterHTTP2EndedEndsRun`, `connect.TestCredentialRefusedAfterUpReconnectsAfterTheBackoff` |
| MASQUE-11 | The provider ending HTTP/2 with reason 3 during a successful move loses no tunnel | Covered | `masque.TestProviderEndsHTTP2DuringSuccessfulMove` |
| MASQUE-12 | The provider ending HTTP/2 when the move fails leads to a reconnect with backoff | Covered | `masque.TestProviderEndsHTTP2AndMoveFails`, `masque.TestHTTP2EndsDuringMoveBackDial` |
| MASQUE-13 | The provider ending the session without a `SESSION_END`, over HTTP/3 or HTTP/2, leads to a reconnect with backoff | Covered | `masque.TestReconnectsAfterProviderEndsSession`, `masque.TestSessionEndWithoutReplacementReconnects` |
| MASQUE-14 | An idle session stays up, and a provider that stops answering at the transport level for 30 seconds ends it, over HTTP/3 and HTTP/2 | Covered | `masque.TestH2PingsKeepStreamAlive`, `masque.TestH2SilentPeerFailsStream`, `masque.TestH3KeepAliveHoldsIdleSession`, `masque.TestH3SilentProviderEndsSessionAndReconnects`, `masque.TestH3IdleSessionSettings` |
| MASQUE-15 | The hop limit is decremented, and a packet that would reach zero is dropped and counted | Covered | `masque.TestHopLimitOverBothTransports`, `masque.TestH2WritePacketDecrementsHopLimit`, `masque.TestTunnelWriteDoesNotChangeThePacket` |
| MASQUE-16 | A packet too large for the path is answered with Packet Too Big | Covered | `masque.TestPacketTooBigOverBothTransports`, `masque.TestH2WritePacketTooBig` |
| MASQUE-17 | Device packets with a source outside the prefix are dropped and counted | Covered | `masque.TestSourceOutsidePrefixIsDroppedAndCounted`, `masque.TestH2WritePacketEnforcesSourceAndRoutes` |
| MASQUE-18 | A malformed capsule, including one longer than 64 KiB, ends the session | Covered | `masque.TestMalformedCapsuleReconnects`, `masque.TestH2MalformedCapsuleEndsSession`, `masque.TestH3MalformedControlCapsuleEndsSession`, `masque.TestMalformedAndOversizedCapsulesEndTheSession`, `masque.TestCapsulesAcceptEveryVarintEncoding` |
| MASQUE-19 | The network is built from the assignment and routes as specified | Covered | `masque.TestNetworkFromAssignment`, `masque.TestRangesToPrefixes`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-20 | New routes during a session are reported with the current state, without a reconnect | Covered | `masque.TestNetworkUpdatesReachTheCaller`, `masque.TestTunnelNetworkUpdates`, `masque.TestTunnelRoutesAfterGraceAreAnUpdate`, `masque.TestLateRoutesReachTheCaller`, `masque.TestH3WithdrawalOfTheAssignmentEndsSessionAndOfRoutesDoesNot` |
| MASQUE-21 | A new assignment during a session changes the address, and one with no IPv6 prefix leads to a reconnect | Covered | `masque.TestNetworkUpdatesReachTheCaller`, `masque.TestTunnelNetworkUpdates`, `masque.TestTunnelUpdateWithoutIPv6Ends`, `masque.TestTunnelUpdateRejectedByPolicyKeepsNetwork` |
| MASQUE-22 | Packets to destinations outside the routes are dropped and counted, over HTTP/3 and HTTP/2 | Covered | `masque.TestPacketsOutsideTheRoutesAreDropped`, `masque.TestH2WritePacketEnforcesSourceAndRoutes`, `masque.TestAllowedOutboundIPv6` |
| MASQUE-23 | Every request carries the contract version the SDK reports at run time, over HTTP/3 and HTTP/2 | Covered | `connect.TestContractVersion`, `masque.TestRequestsCarryTheContractVersion` |
| MASQUE-24 | A client that sends no SDK build version, with a supported contract version, is admitted and reports `up` | Covered | `masque.TestRequestsCarryTheContractVersion` |
| MASQUE-25 | A refused contract version reports `incompatible` and ends the run with `IncompatibleContract`, carrying the provider's supported versions, without trying HTTP/2 or retrying | Covered | `connect.TestIncompatibleContractIsTerminal`, `masque.TestRefusedContractVersionIsTerminal` |
| MASQUE-26 | Received packets to addresses outside the assigned prefix are dropped and counted, over HTTP/3 and HTTP/2 | Covered | `masque.TestReceivedPacketsOutsideThePrefixAreDropped`, `masque.TestTunnelReceiveRule` |
| MASQUE-27 | A session that assigns no IPv6 prefix within the wait reports `down` with `NoAssignment` and retries with backoff | Covered | `connect.TestNoAssignmentAndProviderStatusAreRetried`, `masque.TestNoAssignmentRetries`, `masque.TestTunnelAwaitNetworkWithoutAssignment` |

MASQUE-14: HTTP/3 keeps an idle session alive with QUIC keep-alives and ends
it after the QUIC idle timeout. With the timers shortened,
`masque.TestH3KeepAliveHoldsIdleSession` idles a session through a UDP relay
for several idle timeouts and still gets a reply with no reconnect, and
`masque.TestH3SilentProviderEndsSessionAndReconnects` drops every datagram
at the relay and sees the session end and the client reconnect.
`masque.TestH3IdleSessionSettings` checks the production 30-second idle
timeout and 10-second keep-alive.

MASQUE-22: both HTTP versions drop a packet to a destination outside the
routes and count it as dropped, not sent. connect-go also checks the IP
protocol a range was advertised for, which the contract leaves to the
provider.
