// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import "go.datum.net/connect-go/internal/core"

// ContractVersion is the version of the Datum Connect SDK contract this SDK
// targets. The contract has every session request carry it, over HTTP/3 and
// HTTP/2, in the galactic-contract-version header, and the provider decides
// from it alone whether it supports the client. While the contract is below
// version 1, each minor version is incompatible with the others.
//
// It is independent of the SDK's build version: a new release keeps the
// same contract version until the SDK targets a new contract.
const ContractVersion = core.ContractVersion
