// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certping.agent.secrets.local;

import com.certping.agent.exception.PermanentAgentException;
import com.certping.agent.secrets.SecretStoreProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code agent.secret-store.local.separate-keys}: the server's directory and key never yield an agent key. */
@ExtendWith(OutputCaptureExtension.class)
class SeparateAgentKeysTest {

    private static final String SHARED_KEY = key('s');
    private static final String AGENT_KEY = key('a');
    /** Names the server writes: AgentSecretWriter.buildSecretName and IntegrationService.newSecretName. */
    private static final String CREDENTIAL = "certping-certping-org7-cred-1";
    private static final String INTEGRATION = "certping-integration-7-slack-webhook-url";

    @TempDir
    Path root;
    private Path sharedDir;
    private Path agentDir;

    @BeforeEach
    void directories() {
        sharedDir = root.resolve("secrets");
        agentDir = root.resolve("agent-keys");
    }

    private static String key(char c) {
        return Base64.getEncoder().encodeToString(String.valueOf(c).repeat(32).getBytes());
    }

    private LocalSecretStoreDriver driver(boolean separate, String sharedKey, String agentKey) {
        SecretStoreProperties properties = new SecretStoreProperties();
        properties.getLocal().setDirectory(sharedDir.toString());
        properties.getLocal().setKey(sharedKey);
        properties.getLocal().setSeparateKeys(separate);
        properties.getLocal().setKeyDirectory(agentDir.toString());
        properties.getLocal().setKeyStoreKey(agentKey);
        return new LocalSecretStoreDriver(properties);
    }

    private LocalSecretStoreDriver separate() {
        return driver(true, SHARED_KEY, AGENT_KEY);
    }

    private LocalSecretStoreDriver shared() {
        return driver(false, SHARED_KEY, AGENT_KEY);
    }

    private LocalSecretFiles server() {
        return new LocalSecretFiles(sharedDir, SHARED_KEY);
    }

    private static List<String> secretsIn(Path dir) throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).filter(n -> n.endsWith(".secret")).sorted().toList();
        }
    }

    @Test
    void keysTheAgentWritesNeverReachTheServersDirectory() throws Exception {
        LocalSecretStoreDriver driver = separate();
        String handle = driver.create("cert-1", "bundle");

        assertThat(handle).isEqualTo("local:certping-cert-1");
        assertThat(driver.read(handle)).isEqualTo("bundle");
        assertThat(secretsIn(sharedDir)).isEmpty();
        assertThat(server().read("certping-cert-1")).isEmpty();
        assertThatThrownBy(() -> new LocalSecretFiles(agentDir, SHARED_KEY).read("certping-cert-1"))
                .isInstanceOf(IllegalStateException.class);

        assertThat(driver.update(handle, "renewed")).isEqualTo(handle);
        assertThat(driver.read(handle)).isEqualTo("renewed");
        assertThat(secretsIn(sharedDir)).isEmpty();
        driver.delete(handle);
        assertThatThrownBy(() -> driver.read(handle)).isInstanceOf(PermanentAgentException.class);
    }

    @Test
    void credentialsTheServerWritesStayReadable() throws Exception {
        LocalSecretStoreDriver driver = separate();
        server().write(CREDENTIAL, "token");
        assertThat(driver.read("local:" + CREDENTIAL)).isEqualTo("token");
    }

    @Test
    void theAgentDoesNotWriteKeysUnderTheServersNames() {
        LocalSecretStoreDriver driver = separate();
        assertThatThrownBy(() -> driver.create("certping-org7-cred-1", "key"))
                .isInstanceOf(PermanentAgentException.class);
        assertThatThrownBy(() -> driver.update("local:" + INTEGRATION, "key"))
                .isInstanceOf(PermanentAgentException.class);
    }

    @Test
    void aKeyPlantedInTheServersDirectoryIsNeverUsed() throws Exception {
        separate();
        server().write("certping-acme-acct-7", "planted");
        LocalSecretStoreDriver restarted = separate();

        assertThatThrownBy(() -> restarted.read("local:certping-acme-acct-7"))
                .isInstanceOf(PermanentAgentException.class)
                .satisfies(e -> assertThat(((PermanentAgentException) e).getErrorCode())
                        .isEqualTo("LOCAL_SECRET_NOT_FOUND"));
    }

    @Test
    void turningItOnMovesTheAgentsKeysAndLeavesTheServersSecrets() throws Exception {
        LocalSecretStoreDriver before = shared();
        String cert = before.create("cert-1", "bundle");
        String account = before.create("acme-acct-7-abc", "account");
        server().write(CREDENTIAL, "token");
        server().write(INTEGRATION, "webhook");
        server().write("someone-else", "foreign");
        Files.write(sharedDir.resolve(".certping-cert-1123.tmp"), new byte[] {1});

        LocalSecretStoreDriver after = separate();

        assertThat(after.read(cert)).isEqualTo("bundle");
        assertThat(after.read(account)).isEqualTo("account");
        assertThat(after.read("local:" + CREDENTIAL)).isEqualTo("token");
        assertThat(secretsIn(sharedDir)).containsExactly(
                CREDENTIAL + ".secret", INTEGRATION + ".secret", "someone-else.secret");
        assertThat(sharedDir.resolve(".certping-cert-1123.tmp")).doesNotExist();
    }

    @Test
    void anInterruptedMoveFinishesAtTheNextStart() throws Exception {
        LocalSecretStoreDriver before = shared();
        String one = before.create("cert-1", "one");
        String two = before.create("cert-2", "two");
        new LocalSecretFiles(agentDir, AGENT_KEY).write("certping-cert-1", "one");
        new LocalSecretFiles(agentDir, AGENT_KEY).write("certping-cert-2", "two");
        Files.createFile(sharedDir.resolve("agent-keys-are-separate"));
        server().delete("certping-cert-1");

        LocalSecretStoreDriver after = separate();

        assertThat(after.read(one)).isEqualTo("one");
        assertThat(after.read(two)).isEqualTo("two");
        assertThat(secretsIn(sharedDir)).isEmpty();
    }

    @Test
    void aKeyThatDiffersInBothStoresStopsTheStartAndKeepsBoth() throws Exception {
        shared().create("cert-1", "older");
        new LocalSecretFiles(agentDir, AGENT_KEY).write("certping-cert-1", "newer");
        Files.createFile(sharedDir.resolve("agent-keys-are-separate"));

        assertThatThrownBy(this::separate).hasMessageContaining("certping-cert-1").hasMessageContaining("both");
        assertThat(server().read("certping-cert-1")).contains("older");
        assertThat(new LocalSecretFiles(agentDir, AGENT_KEY).read("certping-cert-1")).contains("newer");
    }

    @Test
    void anOldBackupOverAnEmptiedAgentStoreSaysTheKeyIsMissingThere() throws Exception {
        shared().create("cert-1", "only copy");
        Files.createFile(sharedDir.resolve("agent-keys-are-separate"));

        assertThatThrownBy(this::separate).hasMessageContaining("certping-cert-1")
                .hasMessageContaining("missing from the separate key store")
                .hasMessageContaining("only copy")
                .hasMessageNotContaining("different contents").hasMessageNotContaining("Move the shared copy out");
        assertThat(server().read("certping-cert-1")).contains("only copy");
    }

    @Test
    void anOldBackupWorksInEitherModeOnceBothDirectoriesWereEmptied() throws Exception {
        String cert = shared().create("cert-1", "old");
        byte[] backup = Files.readAllBytes(sharedDir.resolve("certping-cert-1.secret"));
        separate().update(cert, "renewed");

        restoreAfterEmptying(backup);
        assertThat(shared().read(cert)).isEqualTo("old");
        assertThat(separate().read(cert)).isEqualTo("old");
    }

    private void restoreAfterEmptying(byte[] backup) throws IOException {
        for (Path dir : List.of(sharedDir, agentDir)) {
            try (Stream<Path> files = Files.list(dir)) {
                for (Path file : files.toList()) {
                    Files.delete(file);
                }
            }
        }
        Files.write(sharedDir.resolve("certping-cert-1.secret"), backup);
    }

    @Test
    void aMarkerLostFromTheSharedDirectoryIsWrittenBack() throws Exception {
        String cert = separate().create("cert-1", "bundle");
        Files.delete(sharedDir.resolve("agent-keys-are-separate"));

        assertThat(separate().read(cert)).isEqualTo("bundle");
        assertThatThrownBy(this::shared).hasMessageContaining("CERTPING_SEPARATE_AGENT_KEYS");
    }

    @Test
    void theWarningAboutRestoredKeysSaysToBackUpBeforeEmptying(CapturedOutput output) throws Exception {
        separate();
        server().write("certping-cert-1", "old");

        separate();

        assertThat(output.toString()).containsSubsequence("are not used", "back up", "empty both");
    }

    @Test
    void anAgentStoreThatLostItsKeysStartsWithAnError(CapturedOutput output) throws Exception {
        separate().create("cert-1", "bundle");
        assertThat(output).doesNotContain("ERROR");
        try (Stream<Path> files = Files.list(agentDir)) {
            for (Path file : files.toList()) {
                Files.delete(file);
            }
        }

        LocalSecretStoreDriver driver = separate();

        assertThat(output).contains("ERROR").contains("separate key store is empty");
        assertThat(driver.read(driver.create("cert-2", "new"))).isEqualTo("new");
    }

    @Test
    void aSharedKeyThatDoesNotDecryptStopsTheStartAndKeepsTheFile() throws Exception {
        shared().create("cert-1", "bundle");
        assertThatThrownBy(() -> driver(true, key('x'), AGENT_KEY)).hasMessageContaining("CERTPING_LOCAL_SECRET_KEY");
        assertThat(secretsIn(sharedDir)).containsExactly("certping-cert-1.secret");
        assertThat(separate().read("local:certping-cert-1")).isEqualTo("bundle");
    }

    @Test
    void aRefusedMoveCanBeTurnedOffAndTriedAgain() throws Exception {
        LocalSecretStoreDriver before = shared();
        String cert = before.create("cert-1", "bundle");
        Files.writeString(sharedDir.resolve("certping-cert-2.secret"), "damaged");
        assertThatThrownBy(this::separate).hasMessageContaining("certping-cert-2");

        LocalSecretStoreDriver off = shared();
        assertThat(off.read(cert)).isEqualTo("bundle");
        off.update(cert, "renewed meanwhile");
        Files.delete(sharedDir.resolve("certping-cert-2.secret"));

        assertThat(separate().read(cert)).isEqualTo("renewed meanwhile");
        assertThat(secretsIn(sharedDir)).isEmpty();
    }

    @Test
    void turningItOffAgainRefusesToStartAndLosesNothing() throws Exception {
        String handle = separate().create("cert-1", "bundle");
        assertThatThrownBy(this::shared).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("CERTPING_SEPARATE_AGENT_KEYS");
        assertThat(separate().read(handle)).isEqualTo("bundle");
    }

    @Test
    void aWrongMissingOrSharedAgentKeyRefusesToStart() {
        separate();
        assertThatThrownBy(() -> driver(true, SHARED_KEY, key('b'))).hasMessageContaining("CERTPING_AGENT_KEY_STORE_KEY");
        assertThatThrownBy(() -> driver(true, SHARED_KEY, "")).hasMessageContaining("CERTPING_AGENT_KEY_STORE_KEY");
        assertThatThrownBy(() -> driver(true, SHARED_KEY, SHARED_KEY)).hasMessageContaining("must differ");
    }

    @Test
    void theAgentsDirectoryMustNotBeTheServers() {
        agentDir = sharedDir.resolve("keys");
        assertThatThrownBy(this::separate).hasMessageContaining("CERTPING_AGENT_KEY_STORE_DIR");
        agentDir = sharedDir;
        assertThatThrownBy(this::separate).hasMessageContaining("CERTPING_AGENT_KEY_STORE_DIR");
    }

    @Test
    void errorsNameNoKeyMaterial() {
        separate().create("cert-1", "very-secret-bundle");
        assertThatThrownBy(() -> driver(true, SHARED_KEY, key('b')))
                .hasMessageNotContaining(key('b')).hasMessageNotContaining("very-secret-bundle");
    }
}
