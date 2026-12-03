# Conformance

connect-go targets the [Datum Connect SDK contract](https://github.com/datum-cloud/enhancements/blob/1f635f65b2e8aaac49bb3c187aec39b94cd3163f/enhancements/networking/connectors/sdks/contract.md)
at revision `1f635f65b2e8aaac49bb3c187aec39b94cd3163f`, contract version 0.1. The
contract proves conformance with the scenarios in its
[Conformance](https://github.com/datum-cloud/enhancements/blob/1f635f65b2e8aaac49bb3c187aec39b94cd3163f/enhancements/networking/connectors/sdks/contract.md#conformance)
section. The tables below map each scenario to the connect-go tests that prove it.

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
checks that `internal/conformance/testdata/contract.md` is the contract at the
pinned revision.

`TestMatrix` in `internal/conformance`, part of `task test`, checks this file
against that copy: every scenario ID in the contract appears here exactly once
with the contract's wording, every covered scenario names at least one test,
and every named test exists.

To move to a new contract revision, replace the copy, update
`ContractRevision` in `internal/conformance` and the link in `doc.go`, and
remap the scenarios that changed.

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
| CORE-12 | A replaced session ends the run with `Replaced` | Pending [#18](https://github.com/datum-cloud/connect-go/issues/18) | `connect.TestReplacedStops` |
| CORE-13 | A terminal state stays after the run ends | Covered | `connect.TestTerminalStateSticksAfterRun` |
| CORE-14 | A credential source failure is retried with backoff | Covered | `connect.TestCredentialSourceErrorRetries` |
| CORE-15 | A source that returns no credential counts as a source failure, also on refetch | Covered | `connect.TestNilCredentialIsASourceError`, `connect.TestNilCredentialOnRefetchIsASourceError` |
| CORE-16 | Stopping during a backoff wait ends the run promptly, without an error | Covered | `connect.TestCancelDuringBackoffReturnsPromptly` |
| CORE-17 | Stopping during a credential fetch ends the run without an error | Covered | `connect.TestCancelDuringCredentialFetchReturnsNil` |
| CORE-18 | Stopping while up ends the run without an error | Covered | `connect.TestUpThenCancelReturnsNil` |
| CORE-19 | A network change ends a running tunnel and reconnects at once | Covered | `connect.TestNetworkChangedReconnectsAtOnce` |
| CORE-20 | A network change cuts a backoff wait short | Covered | `connect.TestNetworkChangedSkipsBackoffWait` |
| CORE-21 | A network change while the client is not running does nothing | Covered | `connect.TestNetworkChangedWhileIdleIsHarmless` |
| CORE-22 | Concurrent network changes count as one | Covered | `connect.TestNetworkChangedConcurrentCalls` |
| CORE-23 | A reader that falls behind loses the oldest events, never the newest | Covered | `connect.TestEmitKeepsNewestWhenFull`, `connect.TestEmitConcurrentWithReader` |
| CORE-24 | A slow reader still sees the `up` after many failures | Covered | `connect.TestSlowReaderStillGetsUpAfterManyFailures` |
| CORE-25 | Counters count traffic and reconnects | Covered | `connect.TestReporterCountsTraffic`, `connect.TestReconnectsCountTunnelsThatCameUp` |
| CORE-26 | A fallback path reports `fallback`, not `up` | Covered | `connect.TestFallbackPathReportsFallback`, `masque.TestFallbackToHTTP2` |

CORE-12: the client reports `replaced` and ends its run with `ErrReplaced`
when its driver returns that error, which `connect.TestReplacedStops` checks.
Nothing produces the error yet, because the provider has no signal for a
replaced session; #18 adds it once the contract defines one.

## Credentials

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| CRED-01 | Two credentials are equal only when their tokens match | Covered | `connect.TestCredentialEquality` |
| CRED-02 | A file source picks up a rotated file | Covered | `credential.TestFileTrimsAndPicksUpRotation`, `masque.TestGrantFilePicksUpRotation` |
| CRED-03 | An empty credential is an error, from any source | Covered | `credential.TestEmptyIsAnError`, `credential.TestEmptyIsAnErrorFromEverySource`, `masque.TestGrantSources` |
| CRED-04 | Environment and callback sources | Covered | `credential.TestEnv`, `credential.TestFunc`, `credential.ExampleFunc` |
| CRED-05 | A grant and a bare credential are both read | Covered | `masque.TestParseGrant`, `masque.TestGrantSources` |
| CRED-06 | The grant's VPC is available to the application | Covered | `masque.TestParseGrant`, `masque.ExampleParseGrant` |

## MASQUE

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| MASQUE-01 | Configuration without `authority` or `vpc` is rejected | Covered | `masque.TestConfigInvalid`, `connect.TestNewInvalidConfig` |
| MASQUE-02 | The client is assigned its network and forwards packets both ways over HTTP/3 | Covered | `masque.TestClientOverHTTP3`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-03 | Over HTTP/2, the same | Covered | `masque.TestFallbackToHTTP2`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-04 | Refusals map to errors as in [Refusals](https://github.com/datum-cloud/enhancements/blob/1f635f65b2e8aaac49bb3c187aec39b94cd3163f/enhancements/networking/connectors/sdks/contract.md#refusals) | Covered | `masque.TestRefusalsMapToErrors`, `masque.TestDialRefusals` |
| MASQUE-05 | HTTP/3 unanswered or refused with 503 falls back to HTTP/2 and reports `fallback` | Covered | `masque.TestFallbackToHTTP2` |
| MASQUE-06 | A reconnect while HTTP/3 is being skipped goes straight to HTTP/2 | Covered | `masque.TestReconnectSkipsHTTP3WhileItBacksOff` |
| MASQUE-07 | A tunnel on HTTP/2 moves back to HTTP/3 without a reconnect and keeps its address | Covered | `masque.TestMovesBackToHTTP3WithoutReconnect`, `masque.TestProviderSeesMoveBackToHTTP3` |
| MASQUE-08 | A failed move back keeps HTTP/2 and waits longer before the next try | Covered | `masque.TestFailedMoveKeepsHTTP2AndBacksOff` |
| MASQUE-09 | No move back when the transport is fixed or moving back is off | Covered | `masque.TestNoMoveBackWhenForcedOrDisabled` |
| MASQUE-10 | A move back that refuses the credential leads to a reconnect with a fresh one | Covered | `masque.TestMoveBackRefusedCredentialEndsRun`, `connect.TestRefusedCredentialIsRefetchedOnce` |
| MASQUE-11 | The provider ending HTTP/2 during a successful move loses no tunnel | Covered | `masque.TestProviderEndsHTTP2DuringSuccessfulMove` |
| MASQUE-12 | The provider ending HTTP/2 when the move fails leads to a reconnect | Covered | `masque.TestProviderEndsHTTP2AndMoveFails`, `masque.TestHTTP2EndsDuringMoveBackDial` |
| MASQUE-13 | The provider ending the session leads to a reconnect | Covered | `masque.TestReconnectsAfterProviderEndsSession` |
| MASQUE-14 | An idle session stays up, and a silent provider ends it | Covered | `masque.TestH2PingsKeepStreamAlive`, `masque.TestH2SilentPeerFailsStream`, `masque.TestH3IdleSessionSettings` |
| MASQUE-15 | The hop limit is decremented, and a packet that would reach zero is dropped | Covered | `masque.TestHopLimitOverBothTransports`, `masque.TestH2WritePacketDecrementsHopLimit` |
| MASQUE-16 | A packet too large for the path is answered with Packet Too Big | Covered | `masque.TestPacketTooBigOverBothTransports`, `masque.TestH2WritePacketTooBig` |
| MASQUE-17 | Packets from outside the prefix are dropped and counted | Covered | `masque.TestSourceOutsidePrefixIsDroppedAndCounted`, `masque.TestH2WritePacketEnforcesSourceAndRoutes` |
| MASQUE-18 | A malformed capsule ends the session | Covered | `masque.TestMalformedCapsuleReconnects`, `masque.TestH2MalformedCapsuleEndsSession`, `masque.TestH3MalformedControlCapsuleEndsSession` |
| MASQUE-19 | The network is built from the assignment and routes as specified | Covered | `masque.TestNetworkFromAssignment`, `masque.TestRangesToPrefixes`, `masque.TestDialAssignsNetworkAndForwards` |
| MASQUE-20 | New routes during a session are reported with the current state, without a reconnect | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | `masque.TestLateRoutesReachTheCaller`, `masque.TestH2FirstRoutesAfterGraceAreInitial`, `masque.TestH3FirstRoutesAfterGraceAreInitial` |
| MASQUE-21 | A new assignment during a session changes the address, and one with no IPv6 prefix leads to a reconnect | Pending [#9](https://github.com/datum-cloud/connect-go/issues/9) | none yet |
| MASQUE-22 | Packets to destinations outside the routes are dropped and counted, over both transports | Pending [#10](https://github.com/datum-cloud/connect-go/issues/10) | `masque.TestH2WritePacketEnforcesSourceAndRoutes`, `masque.TestAllowedOutboundIPv6` |
| MASQUE-23 | Every request carries the contract version the SDK reports at run time, over both transports | Pending [#20](https://github.com/datum-cloud/connect-go/issues/20) | `connect.TestContractVersion` |
| MASQUE-24 | A client that sends no SDK build version, with a supported contract version, is admitted and reports `up` | Pending [#20](https://github.com/datum-cloud/connect-go/issues/20) | none yet |
| MASQUE-25 | A refused contract version reports `incompatible` and ends the run with `IncompatibleContract`, carrying the provider's supported versions, without trying the other transport or retrying | Pending [#20](https://github.com/datum-cloud/connect-go/issues/20) | none yet |

MASQUE-14: HTTP/3 keeps an idle session alive with QUIC keep-alives and ends
it after the QUIC idle timeout, which `masque.TestH3IdleSessionSettings`
checks without waiting out the 30-second timeout.

MASQUE-20: routes the provider first advertises after the route grace period
reach the caller without a reconnect, but any later change to the routes ends
the session and reconnects.

MASQUE-22: both transports drop a packet to a destination outside the routes,
but connect-go counts it as sent rather than dropped. Packets dropped for their
hop limit or answered with Packet Too Big are counted as sent too; #10 fixes
the counting for all three.

MASQUE-23: `ContractVersion` reports the contract version at run time, but
requests don't carry it yet.

## Devices

| ID | Scenario | Status | Tests |
|----|----------|--------|-------|
| DEV-01 | Packets read during a reconnect reach the next tunnel | Covered | `packetio.TestPacketSentDuringReconnectReachesNextTunnel`, `masque.TestPacketsReadBetweenRunsReachNextRun`, `masque.TestUnsentPacketGoesToNextRun` |
| DEV-02 | A device failure ends the attempt | Covered | `packetio.TestDeviceCloseEndsAttempt`, `masque.TestDeviceFailureEndsRun` |
| DEV-03 | Stopping the client leaves the device open | Covered | `packetio.TestStoppedClientLeavesDeviceUsable`, `masque.TestReleaseStopsPumpAndKeepsDriver` |
