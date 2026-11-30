package com.ayvacs.otp;

import com.ayvacs.otp.ProtonAuthenticatorStore.Entry;
import com.ayvacs.otp.ProtonAuthenticatorStore.Vault;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * A minimal Java Swing desktop application for managing and viewing live TOTP
 * 2FA codes.
 *
 * <p>Codes are displayed in a grid and persisted to
 * disk via {@link ProtonAuthenticatorStore} using the Proton Authenticator
 * version-1 JSON schema, allowing direct export/import between this app and
 * Proton Authenticator.
 *
 * <h2>Security warning</h2>
 * <p><strong>This application does NOT encrypt stored secrets.</strong> Every
 * entry's {@code otpauth://} URI (including its raw Base32 secret) is saved in
 * plaintext JSON on disk.  Treat the storage file with the same care as a file
 * containing plaintext passwords, and do not use this app for sensitive
 * production accounts.
 *
 * <h2>Launching</h2>
 * <pre>{@code
 * java -cp ... com.ayvacs.otp.TotpSwingApp [optional-path-to-vault.json]
 * }</pre>
 * <p>When no path argument is given, the vault defaults to
 * {@code ~/.jotp/proton-authenticator.json}.
 *
 * @see ProtonAuthenticatorStore
 * @see TotpGenerator
 */
public class TotpSwingApp extends JFrame
{

    private static final Path DEFAULT_VAULT_PATH = Paths.get(
            System.getProperty("user.home"), ".jotp", "proton-authenticator.json");

    /** Persistence store for loading and saving the Proton Authenticator vault. */
    private final ProtonAuthenticatorStore store;

    /** Two-column grid panel holding one card per TOTP entry. */
    private final JPanel gridPanel;

    /** Active card views refreshed every second by the Swing timer. */
    private final List<CardView> cards = new ArrayList<>();

    /** In-memory representation of the loaded Proton Authenticator vault. */
    private Vault vault;

    /**
     * Creates the Swing window backed by the specified
     * {@link ProtonAuthenticatorStore}, loads any existing entries from disk,
     * and starts a 1-second refresh timer.
     *
     * @param store persistence store used to load and save TOTP entries;
     *              must not be {@code null}
     * @throws IllegalArgumentException if {@code store} is {@code null}
     */
    public TotpSwingApp(ProtonAuthenticatorStore store)
    {
        super("JOTP Authenticator");

        if (store == null)
            throw new IllegalArgumentException("store must not be null.");
        this.store = store;

        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));
        setMinimumSize(new Dimension(640, 420));

        add(buildHeaderPanel(), BorderLayout.NORTH);

        gridPanel = new JPanel(new GridLayout(0, 2, 10, 10));
        gridPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(gridPanel, BorderLayout.NORTH);

        JScrollPane scrollPane = new JScrollPane(wrapper);
        scrollPane.getVerticalScrollBar().setUnitIncrement(16);
        add(scrollPane, BorderLayout.CENTER);

        loadVault();
        rebuildGrid();

        Timer timer = new Timer(1000, e -> refreshCodes());
        timer.start();

        pack();
        setLocationRelativeTo(null);
    }

    /**
     * Launches the Swing application on the Event Dispatch Thread.
     *
     * @param args optional first argument specifying the path to the Proton
     *             Authenticator JSON file; defaults to
     *             {@code ~/.jotp/proton-authenticator.json}
     */
    public static void main(String[] args)
    {
        Path vaultPath = (args.length > 0)
            ? Paths.get(args[0])
            : DEFAULT_VAULT_PATH;

        // swing is not thread-safe
        // so all creation and modification of GUI components
        // must happen on one specific thread,
        // the Event Dispatch Thread (EDT)
        SwingUtilities.invokeLater(() -> {
            ProtonAuthenticatorStore store = new ProtonAuthenticatorStore(vaultPath);
            TotpSwingApp app = new TotpSwingApp(store);
            app.setVisible(true);
        });
    }

    private JPanel buildHeaderPanel()
    {
        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));

        JPanel toolbar = new JPanel(new BorderLayout(8, 0));
        toolbar.setBorder(BorderFactory.createEmptyBorder(8, 10, 4, 10));

        JLabel pathLabel = new JLabel("Vault: " + store.getFilePath());
        pathLabel.setFont(pathLabel.getFont().deriveFont(11f));
        toolbar.add(pathLabel, BorderLayout.WEST);

        JButton addButton = new JButton("+ Add Code");
        addButton.addActionListener(e -> showAddDialog());
        toolbar.add(addButton, BorderLayout.EAST);

        JLabel warningLabel = new JLabel(
                "WARNING: Secrets are stored in plaintext JSON on disk (unencrypted).");
        warningLabel.setForeground(new Color(160, 40, 20));
        warningLabel.setFont(warningLabel.getFont().deriveFont(Font.BOLD, 11f));
        warningLabel.setBorder(BorderFactory.createEmptyBorder(2, 10, 6, 10));

        header.add(toolbar);
        header.add(warningLabel);
        return header;
    }

    private void loadVault()
    {
        try
        {
            vault = store.load();
        }
        catch (IOException ex)
        {
            vault = new Vault();
            JOptionPane.showMessageDialog(this,
                    "Failed to load vault: " + ex.getMessage(),
                    "Load Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private void saveVault() {
        try
        {
            store.save(vault);
        }
        catch (IOException ex)
        {
            JOptionPane.showMessageDialog(this,
                    "Failed to save vault: " + ex.getMessage(),
                    "Save Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private void rebuildGrid()
    {
        gridPanel.removeAll();
        cards.clear();

        if (vault.entries.isEmpty())
        {
            JLabel empty = new JLabel("No 2FA codes yet. Click \"+ Add Code\" to add one.");
            empty.setBorder(BorderFactory.createEmptyBorder(20, 10, 20, 10));
            gridPanel.add(empty);
        }
        else
        {
            for (Entry entry : vault.entries)
            {
                if (entry.content == null || entry.content.uri == null)
                    continue;

                if (entry.content.entryType != null
                 && !"Totp".equalsIgnoreCase(entry.content.entryType))
                    continue;

                CardView card = createCard(entry);
                if (card != null)
                {
                    cards.add(card);
                    gridPanel.add(card.panel);
                }
            }
        }

        gridPanel.revalidate();
        gridPanel.repaint();
        refreshCodes();
    }

    private CardView createCard(Entry entry)
    {
        TotpGenerator generator;
        try
        {
            generator = TotpGenerator.fromOtpAuthUri(entry.content.uri);
        }
        catch (IllegalArgumentException ex)
        {
            return null;
        }

        int period = ProtonAuthenticatorStore.parsePeriod(entry.content.uri);
        String issuer = ProtonAuthenticatorStore.parseIssuer(entry.content.uri);
        String title = (entry.content.name != null && !entry.content.name.isBlank())
                ? entry.content.name
                : "Unnamed";

        JPanel panel = new JPanel(new BorderLayout(6, 6));
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(200, 200, 200)),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        panel.setBackground(Color.WHITE);

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        top.setOpaque(false);

        JLabel titleLabel = new JLabel(title);
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 14f));
        top.add(titleLabel);

        if (!issuer.isBlank())
        {
            JLabel issuerLabel = new JLabel(issuer);
            issuerLabel.setFont(issuerLabel.getFont().deriveFont(11f));
            issuerLabel.setForeground(Color.GRAY);
            top.add(issuerLabel);
        }

        JLabel codeLabel = new JLabel("------");
        codeLabel.setFont(new Font(Font.MONOSPACED, Font.BOLD, 26));

        JPanel bottom = new JPanel(new BorderLayout());
        bottom.setOpaque(false);

        JLabel timerLabel = new JLabel(period + "s");
        timerLabel.setForeground(Color.DARK_GRAY);
        bottom.add(timerLabel, BorderLayout.WEST);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        actions.setOpaque(false);

        JButton copyButton = new JButton("Copy");
        copyButton.addActionListener(e -> {
            String raw = codeLabel.getText().replace(" ", "");
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(raw), null);
        });

        JButton deleteButton = new JButton("Delete");
        deleteButton.addActionListener(e -> {
            vault.entries.remove(entry);
            saveVault();
            rebuildGrid();
        });

        actions.add(copyButton);
        actions.add(deleteButton);
        bottom.add(actions, BorderLayout.EAST);

        panel.add(top, BorderLayout.NORTH);
        panel.add(codeLabel, BorderLayout.CENTER);
        panel.add(bottom, BorderLayout.SOUTH);

        return new CardView(panel, codeLabel, timerLabel, generator, period);
    }

    private void refreshCodes()
    {
        Instant now = Instant.now();
        long epochSeconds = now.getEpochSecond();
        for (CardView card : cards)
        {
            String code = card.generator.generate(now);
            long remaining = card.period - (epochSeconds % card.period);
            card.codeLabel.setText(formatCode(code));
            card.timerLabel.setText(remaining + "s");
        }
    }

    private static String formatCode(String code)
    {
        if (code.length() == 6)
            return code.substring(0, 3) + " " + code.substring(3);

        return code;
    }

    private void showAddDialog()
    {
        JTextField uriField = new JTextField(28);
        JTextField nameField = new JTextField(28);
        JTextField issuerField = new JTextField(28);
        JTextField secretField = new JTextField(28);
        JComboBox<HashAlgorithm> algoBox = new JComboBox<>(HashAlgorithm.values());
        JComboBox<Integer> digitsBox = new JComboBox<>(new Integer[]{6, 7, 8});
        JTextField periodField = new JTextField("30", 6);
        JTextField noteField = new JTextField(28);

        JPanel form = new JPanel(new GridLayout(0, 2, 6, 6));
        form.add(new JLabel("otpauth:// URI (optional):"));
        form.add(uriField);
        form.add(new JLabel("Account Name:"));
        form.add(nameField);
        form.add(new JLabel("Issuer (optional):"));
        form.add(issuerField);
        form.add(new JLabel("Base32 Secret:"));
        form.add(secretField);
        form.add(new JLabel("Algorithm:"));
        form.add(algoBox);
        form.add(new JLabel("Digits:"));
        form.add(digitsBox);
        form.add(new JLabel("Period (seconds):"));
        form.add(periodField);
        form.add(new JLabel("Note (optional):"));
        form.add(noteField);

        JPanel container = new JPanel();
        container.setLayout(new BoxLayout(container, BoxLayout.Y_AXIS));
        container.add(new JLabel("Paste an otpauth:// URI OR fill in the fields below:"));
        container.add(Box.createVerticalStrut(6));
        container.add(form);

        int result = JOptionPane.showConfirmDialog(
                this, container, "Add 2FA Code",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);

        if (result != JOptionPane.OK_OPTION)
        {
            return;
        }

        try
        {
            String rawUri = uriField.getText().trim();
            String name = nameField.getText().trim();
            String note = noteField.getText().trim();

            String finalUri;
            if (!rawUri.isEmpty())
            {
                TotpGenerator.fromOtpAuthUri(rawUri);
                finalUri = rawUri;
                if (name.isEmpty())
                {
                    String parsedIssuer = ProtonAuthenticatorStore.parseIssuer(rawUri);
                    name = parsedIssuer.isEmpty() ? "Imported Account" : parsedIssuer;
                }
            }
            else
            {
                Secret secret = Secret.fromBase32(secretField.getText().trim());
                int period = Integer.parseInt(periodField.getText().trim());
                int digits = (Integer) digitsBox.getSelectedItem();
                HashAlgorithm algo = (HashAlgorithm) algoBox.getSelectedItem();
                TotpGenerator gen = new TotpGenerator(secret, period, digits, algo);
                String issuer = issuerField.getText().trim();
                finalUri = gen.toOtpAuthUri(name, issuer.isEmpty() ? null : issuer);
            }

            Entry entry = ProtonAuthenticatorStore.createEntry(name, finalUri, note);
            vault.entries.add(entry);
            saveVault();
            rebuildGrid();
        }
        catch (Exception ex)
        {
            JOptionPane.showMessageDialog(this,
                    "Could not add entry: " + ex.getMessage(),
                    "Invalid Input",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private record CardView(
            JPanel panel,
            JLabel codeLabel,
            JLabel timerLabel,
            TotpGenerator generator,
            int period)
    {
    }
}
