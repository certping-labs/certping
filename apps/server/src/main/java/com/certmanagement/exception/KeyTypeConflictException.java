// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.exception;

/**
 * No key type is accepted by every deployment target of a certificate, so no key can be generated for it. The
 * message names the targets that conflict and what each accepts.
 */
public class KeyTypeConflictException extends BadRequestException {

    public KeyTypeConflictException(String message) {
        super(message);
    }
}
