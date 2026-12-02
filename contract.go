// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

// ContractVersion is the version of the Datum Connect SDK contract this SDK
// targets. The contract has every MASQUE request carry it, over HTTP/3 and
// HTTP/2, in the galactic-contract-version header, and the provider decides
// from it alone whether it supports the client.
//
// It is independent of the SDK's build version: a new release keeps the
// same contract version until the SDK targets a new contract.
const ContractVersion = "0.1"
