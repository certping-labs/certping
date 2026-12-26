// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service;

import com.certmanagement.exception.ForbiddenException;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

/**
 * The one-time token first-run setup asks for, so that reaching the URL of a fresh installation is
 * not enough to become its admin. Reading it takes access to the server's log or its database.
 * Every method joins the caller's transaction, which holds the first-run setup lock.
 */
@Service
@RequiredArgsConstructor
public class FirstRunSetupTokenService {

    private static final int TOKEN_BYTES = 24;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final JdbcTemplate jdbc;

    /** The installation's setup token, created on first use and the same for every replica and restart. */
    @Transactional(propagation = Propagation.MANDATORY)
    public String getOrCreate() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        jdbc.update("INSERT INTO first_run_setup_token (id, token) VALUES (1, ?) ON CONFLICT (id) DO NOTHING",
                Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
        return jdbc.queryForObject("SELECT token FROM first_run_setup_token WHERE id = 1", String.class);
    }

    /** Refuses a token that is not the stored one, and any token while none is stored. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void require(String presented) {
        List<String> stored = jdbc.queryForList("SELECT token FROM first_run_setup_token WHERE id = 1", String.class);
        if (stored.isEmpty() || presented == null || !MessageDigest.isEqual(
                stored.getFirst().getBytes(StandardCharsets.UTF_8),
                presented.trim().getBytes(StandardCharsets.UTF_8))) {
            throw new ForbiddenException("The setup token is not valid. The server writes it to its log at every "
                    + "start until setup is done.");
        }
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void delete() {
        jdbc.update("DELETE FROM first_run_setup_token");
    }
}
