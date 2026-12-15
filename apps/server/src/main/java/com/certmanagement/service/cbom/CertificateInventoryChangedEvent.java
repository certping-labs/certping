// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

/**
 * Published after any write to a certificate, its crypto metadata, a discovered certificate or an endpoint TLS
 * target or check (which the HNDL risk is read from), including bulk soft-deletes.
 */
public record CertificateInventoryChangedEvent() {
}
