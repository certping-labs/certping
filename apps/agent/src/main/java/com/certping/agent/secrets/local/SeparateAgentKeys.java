// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.secrets.local;

import com.certping.agent.secrets.SecretStoreProperties.LocalProperties;
import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The agent's own LOCAL store, next to the one it shares with the server. The server has neither its
 * directory nor its key; the shared store then holds only what the server writes.
 *
 * <p>A secret's name decides its store, never where a file is found: a file the server puts in the
 * shared directory under a name of the agent's is not read as the agent's key.
 */
@Slf4j
final class SeparateAgentKeys {

    static final String KEY_SETTING = "CERTPING_AGENT_KEY_STORE_KEY";
    /** In the shared directory: the agent's keys are elsewhere, so an agent without the setting must not start. */
    private static final String MOVED_MARKER = "agent-keys-are-separate";
    /** In the agent's store, once the move is done. Reading it also proves the key is the right one. */
    private static final String READY = "key-store-ready";
    /** What the server names credentials (AgentSecretWriter) and integration secrets (IntegrationService). */
    private static final Pattern SERVER_SECRET = Pattern.compile("(certping-org|integration-)\\d+-.*");

    private static final String RESTORE_HINT = "first back up both CERTPING_LOCAL_SECRET_DIR and CERTPING_AGENT_KEY_STORE_DIR "
            + "as they are now, then empty both and extract it (docs/operations.md has the commands)";

    private SeparateAgentKeys() {
    }

    static boolean isServerSecret(String name, String ownPrefix) {
        return name.startsWith(ownPrefix) && SERVER_SECRET.matcher(name.substring(ownPrefix.length())).matches();
    }

    static void requireNeverSeparated(LocalSecretFiles shared) {
        if (Files.exists(shared.directory().resolve(MOVED_MARKER))) {
            throw new IllegalStateException("This agent's private keys are in its separate key store, but "
                    + "CERTPING_SEPARATE_AGENT_KEYS is off. Turn it on again (Helm: "
                    + "bundledAgent.separateKeyStore.enabled); the keys are still there. "
                    + "Going back to a store shared with the server is not supported");
        }
    }

    /** Opens the agent's store; the first time, moves the agent's secrets there from the shared one. */
    static LocalSecretFiles open(LocalSecretFiles shared, LocalProperties settings, String ownPrefix) {
        if (settings.getKeyStoreKey() != null && settings.getKey() != null
                && settings.getKeyStoreKey().trim().equals(settings.getKey().trim())) {
            throw new IllegalStateException(KEY_SETTING + " must differ from CERTPING_LOCAL_SECRET_KEY, "
                    + "which the server has");
        }
        Path directory = Path.of(settings.getKeyDirectory()).toAbsolutePath().normalize();
        Path sharedDirectory = shared.directory().toAbsolutePath().normalize();
        if (directory.startsWith(sharedDirectory) || sharedDirectory.startsWith(directory)) {
            throw new IllegalStateException("CERTPING_AGENT_KEY_STORE_DIR must be outside CERTPING_LOCAL_SECRET_DIR, "
                    + "which the server can read");
        }
        LocalSecretFiles own = new LocalSecretFiles(directory, settings.getKeyStoreKey(), KEY_SETTING);
        Predicate<String> agentSecret = name -> name.startsWith(ownPrefix) && !isServerSecret(name, ownPrefix);
        Path marker = shared.directory().resolve(MOVED_MARKER);
        try {
            List<String> toMove = shared.names().stream().filter(agentSecret).toList();
            if (own.read(READY).isPresent()) {
                if (!toMove.isEmpty()) {
                    log.warn("{} secret(s) with an agent name are in the store shared with the server, for example "
                            + "from a restored backup. They are not used; the server can read them. To go back to a "
                            + "backup from before the separate store, " + RESTORE_HINT, toMove.size());
                }
                if (!Files.exists(marker)) {
                    writeMarker(marker);
                }
                return own;
            }
            if (!Files.exists(marker)) {
                // Until the marker exists the shared store is the one in use, so a copy left by a start that
                // was refused is replaced. Nothing is deleted before every secret reads back from its new place.
                for (String name : toMove) {
                    copy(name, shared, own);
                }
                writeMarker(marker);
            } else if (toMove.isEmpty() && own.names().isEmpty()) {
                // Not refused: a start interrupted before the first key, and a recovery without the lost keys, look the same.
                log.error("The separate key store is empty, but this agent was set up to keep its private keys there. "
                        + "If it held keys, its volume was lost or is not mounted: stop the agent and put back "
                        + "CERTPING_AGENT_KEY_STORE_DIR from a backup. Certificates whose keys are missing "
                        + "cannot be deployed until they are renewed");
            }
            for (String name : toMove) {
                Optional<String> moved = own.read(name);
                if (moved.isEmpty()) {
                    throw new IllegalStateException("Secret '" + name + "' is missing from the separate key store; the "
                            + "shared store may hold the only copy, which was left there. Put back "
                            + "CERTPING_AGENT_KEY_STORE_DIR from the same backup. If the backup is from before the "
                            + "separate store, " + RESTORE_HINT);
                }
                if (!moved.equals(shared.read(name))) {
                    throw new IllegalStateException("Secret '" + name + "' is in both the shared and the separate key "
                            + "store with different contents. Neither was deleted. Move the shared copy out of "
                            + "CERTPING_LOCAL_SECRET_DIR, then start the agent again");
                }
                shared.delete(name);
            }
            shared.deleteUnfinishedWrites(agentSecret);
            own.write(READY, "ready");
            log.info("Separate key store ready: moved {} secret(s) out of the store shared with the server",
                    toMove.size());
            return own;
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot set up the agent's separate key store", e);
        }
    }

    private static void writeMarker(Path marker) throws IOException {
        Files.writeString(marker, "The bundled agent keeps its private keys in its own store. Do not delete this file.\n");
    }

    private static void copy(String name, LocalSecretFiles from, LocalSecretFiles to) throws IOException {
        Optional<String> value = from.read(name);
        if (value.isPresent()) {
            to.write(name, value.get());
            to.flush(name);
        }
    }
}
