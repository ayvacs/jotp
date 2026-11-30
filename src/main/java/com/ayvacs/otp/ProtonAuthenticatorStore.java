package com.ayvacs.otp;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.annotations.SerializedName;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Reads and writes TOTP entries to disk using the Proton Authenticator JSON
 * export/import format.
 *
 * <p>The on-disk schema matches Proton Authenticator's version-1 JSON layout so
 * entries can be transferred between this application and Proton Authenticator:
 * <pre>{@code
 * {
 *   "version": 1,
 *   "entries": [
 *     {
 *       "id": "unique-entry-id",
 *       "content": {
 *         "name": "Example Account",
 *         "uri": "otpauth://totp/Example%20Account?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30",
 *         "entry_type": "Totp"
 *       },
 *       "note": ""
 *     }
 *   ]
 * }
 * }</pre>
 *
 * <h2>Security warning</h2>
 * <p><strong>Storage is completely unencrypted.</strong> All TOTP shared secrets
 * are written to disk as plaintext {@code otpauth://} URIs inside a standard
 * JSON file.  Any user or process with read access to the file (or backups of
 * it) can extract the secrets and generate valid 2FA codes.  Do not use this
 * storage mechanism for high-value accounts without external full-disk or
 * file-level encryption.
 *
 * @see TotpSwingApp
 * @see TotpGenerator#fromOtpAuthUri(String)
 */
public class ProtonAuthenticatorStore
{

    /** Current Proton Authenticator JSON schema version supported by this store. */
    public static final int SCHEMA_VERSION = 1;

    private static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .disableHtmlEscaping()
            .create();

    private final Path filePath;

    /**
     * Creates a store backed by the given JSON file path.
     *
     * @param filePath path to the JSON file on disk; must not be {@code null}
     * @throws IllegalArgumentException if {@code filePath} is {@code null}
     */
    public ProtonAuthenticatorStore(Path filePath)
    {
        if (filePath == null)
            throw new IllegalArgumentException("filePath must not be null.");

        this.filePath = filePath;
    }

    /**
     * Returns the path to the backing JSON file.
     *
     * @return the file path
     */
    public Path getFilePath()
    {
        return filePath;
    }

    /**
     * Loads the vault from disk.
     *
     * <p>If the file does not yet exist, an empty {@link Vault} with
     * {@link #SCHEMA_VERSION} is returned without creating the file.
     *
     * @return the loaded (or newly initialised empty) {@link Vault}
     * @throws IOException if reading or parsing the file fails
     */
    public Vault load() throws IOException
    {
        if (!Files.exists(filePath))
            return new Vault();

        String json = Files.readString(filePath, StandardCharsets.UTF_8);
        if (json.isBlank())
            return new Vault();

        Vault vault = GSON.fromJson(json, Vault.class);
        if (vault == null)
            return new Vault();

        if (vault.entries == null)
            vault.entries = new ArrayList<>();

        return vault;
    }

    /**
     * Writes the given vault to disk as pretty-printed UTF-8 JSON.
     *
     * <p>Parent directories are created automatically if they do not exist.
     * Note that secrets are written in <strong>plaintext</strong> with no
     * encryption or obfuscation.
     *
     * @param vault the vault to persist; must not be {@code null}
     * @throws IOException              if writing the file fails
     * @throws IllegalArgumentException if {@code vault} is {@code null}
     */
    public void save(Vault vault) throws IOException
    {
        if (vault == null)
            throw new IllegalArgumentException("vault must not be null.");

        Path parent = filePath.getParent();
        if (parent != null)
            Files.createDirectories(parent);

        Files.writeString(filePath, GSON.toJson(vault), StandardCharsets.UTF_8);
    }

    /**
     * Creates a new {@link Entry} with a generated UUID and {@code "Totp"} entry
     * type, validating that {@code uri} is a parseable {@code otpauth://totp/} URI.
     *
     * @param name display name for the account; must not be {@code null} or blank
     * @param uri  valid {@code otpauth://totp/} URI; must not be {@code null}
     * @param note optional free-form note (stored as {@code ""} if {@code null})
     * @return a new {@link Entry} ready to be added to a {@link Vault}
     * @throws IllegalArgumentException if {@code name} is blank or {@code uri}
     *                                  is not a valid TOTP URI
     */
    public static Entry createEntry(String name, String uri, String note)
    {
        if (name == null || name.isBlank())
            throw new IllegalArgumentException("Account name must not be blank.");
        if (note == null || note.isBlank())
            note = "";

        // Validate URI structure and secret using TotpGenerator
        TotpGenerator.fromOtpAuthUri(uri);

        String id = UUID.randomUUID().toString();
        Content content = new Content(name.trim(), uri.trim(), "Totp");
        return new Entry(id, content, note);
    }

    /**
     * Extracts the {@code period} (time step in seconds) from an
     * {@code otpauth://totp/} URI, defaulting to {@code 30} if absent or invalid.
     *
     * @param uri the {@code otpauth://} URI string
     * @return time step in seconds (always &gt; 0)
     */
    public static int parsePeriod(String uri)
    {
        String value = queryParam(uri, "period");
        if (value != null)
        {
            try
            {
                int parsed = Integer.parseInt(value);
                if (parsed > 0)
                    return parsed;
            }
            catch (NumberFormatException ignored)
            {
                // Fall back to RFC 6238 default
            }
        }
        return 30;
    }

    /**
     * Extracts the {@code issuer} query parameter from an {@code otpauth://} URI,
     * returning an empty string if absent.
     *
     * @param uri the {@code otpauth://} URI string
     * @return decoded issuer name, or {@code ""} if not present
     */
    public static String parseIssuer(String uri)
    {
        String value = queryParam(uri, "issuer");
        return (value == null)
            ? ""
            : value;
    }

    private static String queryParam(String uri, String targetKey)
    {
        if (uri == null || uri.isBlank())
            return null;

        try
        {
            // extract the query string
            String query = URI.create(uri.trim()).getRawQuery();
            if (query == null)
                return null;

            // walk through the pairs
            for (String part : query.split("&"))
            {
                String[] kv = part.split("=", 2);
                if (kv.length != 2)
                    continue;

                String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                if (targetKey.equalsIgnoreCase(key))
                    return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
            }
        }
        catch (IllegalArgumentException ignored)
        {
            return null;
        }

        return null;
    }

    /**
     * Root JSON object of a Proton Authenticator export/import file.
     */
    public static class Vault
    {

        /** Schema version (always {@code 1}). */
        public int version = SCHEMA_VERSION;

        /** Ordered list of stored authenticator entries. */
        public List<Entry> entries = new ArrayList<>();

        /** Creates an empty vault at {@link #SCHEMA_VERSION}. */
        public Vault()
        {
        }
    }

    /**
     * A single authenticator entry inside a {@link Vault}.
     */
    public static class Entry
    {

        /** Unique identifier for this entry (typically a UUID). */
        public String id;

        /** Account metadata and {@code otpauth://} URI payload. */
        public Content content;

        /** Optional user note associated with the entry. */
        public String note;

        /** No-arg constructor for Gson deserialisation. */
        public Entry()
        {
        }

        /**
         * Constructs an entry with all fields populated.
         *
         * @param id      unique entry identifier
         * @param content entry payload containing name, URI, and type
         * @param note    optional note
         */
        public Entry(String id, Content content, String note)
        {
            this.id = id;
            this.content = content;
            this.note = note;
        }
    }

    /**
     * Payload of an {@link Entry}, matching Proton Authenticator's
     * {@code content} object.
     */
    public static class Content
    {

        /** Human-readable account label displayed in the UI. */
        public String name;

        /** Standard {@code otpauth://totp/...} URI containing the secret. */
        public String uri;

        /** Entry type discriminator (e.g. {@code "Totp"}). */
        @SerializedName("entry_type")
        public String entryType = "Totp";

        /** No-arg constructor for Gson deserialisation. */
        public Content()
        {
        }

        /**
         * Constructs a content payload.
         *
         * @param name      human-readable account name
         * @param uri       {@code otpauth://totp/} URI
         * @param entryType entry type (typically {@code "Totp"})
         */
        public Content(String name, String uri, String entryType)
        {
            this.name = name;
            this.uri = uri;
            this.entryType = entryType;
        }
    }
}
