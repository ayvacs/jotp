package com.ayvacs.otp;

import com.ayvacs.otp.ProtonAuthenticatorStore.Entry;
import com.ayvacs.otp.ProtonAuthenticatorStore.Vault;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProtonAuthenticatorStoreTest {

    private static final String SAMPLE_URI =
            "otpauth://totp/Example%20Account?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30";

    @TempDir
    Path tempDir;

    @Test
    void loadMissingFileReturnsEmptyVersion1Vault() throws IOException {
        ProtonAuthenticatorStore store = new ProtonAuthenticatorStore(tempDir.resolve("missing.json"));
        Vault vault = store.load();
        assertEquals(1, vault.version);
        assertTrue(vault.entries.isEmpty());
    }

    @Test
    void saveAndLoadPreservesProtonSchema() throws IOException {
        Path file = tempDir.resolve("nested/vault.json");
        ProtonAuthenticatorStore store = new ProtonAuthenticatorStore(file);

        Vault vault = new Vault();
        vault.entries.add(ProtonAuthenticatorStore.createEntry("Example Account", SAMPLE_URI, ""));
        store.save(vault);

        String rawJson = Files.readString(file);
        JsonObject root = JsonParser.parseString(rawJson).getAsJsonObject();
        assertEquals(1, root.get("version").getAsInt());

        JsonArray entries = root.getAsJsonArray("entries");
        assertEquals(1, entries.size());

        JsonObject first = entries.get(0).getAsJsonObject();
        assertNotNull(first.get("id").getAsString());
        assertEquals("", first.get("note").getAsString());

        JsonObject content = first.getAsJsonObject("content");
        assertEquals("Example Account", content.get("name").getAsString());
        assertEquals(SAMPLE_URI, content.get("uri").getAsString());
        assertEquals("Totp", content.get("entry_type").getAsString());

        Vault reloaded = store.load();
        assertEquals(1, reloaded.entries.size());
        Entry reloadedEntry = reloaded.entries.get(0);
        assertEquals("Example Account", reloadedEntry.content.name);
        assertEquals(SAMPLE_URI, reloadedEntry.content.uri);
        assertEquals("Totp", reloadedEntry.content.entryType);
    }

    @Test
    void createEntryRejectsInvalidInput() {
        assertThrows(IllegalArgumentException.class,
                () -> ProtonAuthenticatorStore.createEntry(" ", SAMPLE_URI, ""));
        assertThrows(IllegalArgumentException.class,
                () -> ProtonAuthenticatorStore.createEntry("Test", "https://example.com", ""));
    }

    @Test
    void parsesPeriodAndIssuerFromUri() {
        assertEquals(30, ProtonAuthenticatorStore.parsePeriod(SAMPLE_URI));
        assertEquals("Example", ProtonAuthenticatorStore.parseIssuer(SAMPLE_URI));
        assertEquals(60, ProtonAuthenticatorStore.parsePeriod(
                "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=60"));
        assertEquals("", ProtonAuthenticatorStore.parseIssuer(
                "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP"));
    }
}
