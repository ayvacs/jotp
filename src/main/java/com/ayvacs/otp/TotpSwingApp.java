package com.ayvacs.otp;

import com.ayvacs.otp.ProtonAuthenticatorStore.Entry;
import com.ayvacs.otp.ProtonAuthenticatorStore.Vault;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.WindowConstants;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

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
    private static final Color COLOR_CANVAS         = Color.decode("#F8FAFC");
    private static final Color COLOR_SURFACE        = Color.decode("#FFFFFF");
    private static final Color COLOR_BORDER         = Color.decode("#E2E8F0");
    private static final Color COLOR_INK            = Color.decode("#0F172A");
    private static final Color COLOR_MUTED          = Color.decode("#64748B");
    private static final Color COLOR_ACCENT         = Color.decode("#2563EB");
    private static final Color COLOR_ACCENT_SOFT    = Color.decode("#EFF6FF");
    private static final Color COLOR_DANGER         = Color.decode("#DC2626");
    private static final Color COLOR_DANGER_SOFT    = Color.decode("#FEF2F2");

    private static final Path DEFAULT_VAULT_PATH = Paths.get(
            System.getProperty("user.home"), ".jotp", "proton-authenticator.json");

    /** Persistence store for loading and saving the Proton Authenticator vault. */
    private final ProtonAuthenticatorStore store;

    /** Wrapper panel holding either the empty-state message or {@link #gridPanel}. */
    private final JPanel contentWrapper;

    /** Two-column grid panel holding one card per TOTP entry. */
    private final JPanel gridPanel;

    /** Empty-state message shown when no valid TOTP entries are present. */
    private final JLabel emptyLabel;

    /** Active card views refreshed every second by {@link #refreshTimer}. */
    private final List<TotpCardPanel> cards = new ArrayList<>();

    /** 1-second Swing timer driving live code and countdown refreshes. */
    private final Timer refreshTimer;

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
        setLayout(new BorderLayout(0, 0));
        setMinimumSize(new Dimension(680, 460));
        getContentPane().setBackground(COLOR_CANVAS);

        add(buildHeaderPanel(), BorderLayout.NORTH);

        gridPanel = new JPanel(new GridLayout(0, 2, 12, 12));
        gridPanel.setBackground(COLOR_CANVAS);
        gridPanel.setBorder(BorderFactory.createEmptyBorder(14, 16, 16, 16));

        emptyLabel = new JLabel("No 2FA codes yet. Click \"+ Add Code\" to add one.");
        emptyLabel.setForeground(COLOR_MUTED);
        emptyLabel.setFont(emptyLabel.getFont().deriveFont(13f));
        emptyLabel.setBorder(BorderFactory.createEmptyBorder(32, 16, 32, 16));

        contentWrapper = new JPanel(new BorderLayout());
        contentWrapper.setBackground(COLOR_CANVAS);
        JScrollPane scrollPane = new JScrollPane(contentWrapper);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        scrollPane.getViewport().setBackground(COLOR_CANVAS);
        scrollPane.getVerticalScrollBar().setUnitIncrement(16);
        add(scrollPane, BorderLayout.CENTER);

        loadVault();
        rebuildGrid();

        refreshTimer = new Timer(1000, e -> refreshCodes());
        refreshTimer.start();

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

    @Override
    public void dispose()
    {
        refreshTimer.stop();
        super.dispose();
    }

    private JPanel buildHeaderPanel()
    {
        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));
        header.setBackground(COLOR_SURFACE);
        header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, COLOR_BORDER));

        JPanel toolbar = new JPanel(new BorderLayout(12, 0));
        toolbar.setOpaque(false);
        toolbar.setBorder(BorderFactory.createEmptyBorder(10, 16, 6, 16));

        JPanel titleGroup = new JPanel();
        titleGroup.setLayout(new BoxLayout(titleGroup, BoxLayout.Y_AXIS));
        titleGroup.setOpaque(false);

        JLabel appTitle = new JLabel("JOTP Authenticator");
        appTitle.setForeground(COLOR_INK);
        appTitle.setFont(appTitle.getFont().deriveFont(Font.BOLD, 16f));

        JLabel pathLabel = new JLabel("Vault: " + store.getFilePath());
        pathLabel.setForeground(COLOR_MUTED);
        pathLabel.setFont(pathLabel.getFont().deriveFont(11f));

        titleGroup.add(appTitle);
        titleGroup.add(Box.createVerticalStrut(2));
        titleGroup.add(pathLabel);
        toolbar.add(titleGroup, BorderLayout.WEST);

        JButton addButton = createStyledButton("+ Add Code", COLOR_ACCENT, COLOR_SURFACE, 8, 14);
        addButton.setFont(addButton.getFont().deriveFont(Font.BOLD, 12f));
        addButton.addActionListener(e -> onAddEntry());
        JPanel addWrapper = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        addWrapper.setOpaque(false);
        addWrapper.add(addButton);
        toolbar.add(addWrapper, BorderLayout.EAST);

        JPanel warningStrip = new JPanel(new BorderLayout());
        warningStrip.setBackground(COLOR_DANGER_SOFT);
        warningStrip.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, COLOR_BORDER),
                BorderFactory.createEmptyBorder(6, 16, 6, 16)));
        JLabel warningLabel = new JLabel(
                "WARNING: Secrets are stored in plaintext JSON on disk (unencrypted).");
        warningLabel.setForeground(COLOR_DANGER);
        warningLabel.setFont(warningLabel.getFont().deriveFont(Font.BOLD, 11f));
        warningStrip.add(warningLabel, BorderLayout.CENTER);

        header.add(toolbar);
        header.add(warningStrip);
        return header;
    }

    private static JButton createStyledButton(String text, Color bg, Color fg, int padV, int padH)
    {
        JButton button = new JButton(text);
        button.setBackground(bg);
        button.setForeground(fg);
        button.setOpaque(true);
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(padV, padH, padV, padH));
        return button;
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

    private void saveVault()
    {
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
        contentWrapper.removeAll();
        cards.clear();

        for (Entry entry : vault.entries)
        {
            if (!isTotpEntry(entry))
                continue;

            TotpCardPanel card = TotpCardPanel.create(entry, this::onDeleteEntry);
            if (card != null)
            {
                cards.add(card);
                gridPanel.add(card);
            }
        }

        contentWrapper.add(cards.isEmpty() ? emptyLabel : gridPanel, BorderLayout.NORTH);
        contentWrapper.revalidate();
        contentWrapper.repaint();
        refreshCodes();
    }

    private static boolean isTotpEntry(Entry entry)
    {
        if (entry.content == null || entry.content.uri == null)
            return false;

        return entry.content.entryType == null
                || "Totp".equalsIgnoreCase(entry.content.entryType);
    }

    private void refreshCodes()
    {
        Instant now = Instant.now();
        for (TotpCardPanel card : cards)
        {
            card.refresh(now);
        }
    }

    private void onAddEntry()
    {
        AddEntryDialog.show(this).ifPresent(entry -> {
            vault.entries.add(entry);
            saveVault();
            rebuildGrid();
        });
    }

    private void onDeleteEntry(Entry entry)
    {
        vault.entries.remove(entry);
        saveVault();
        rebuildGrid();
    }

    /**
     * Swing card component displaying a single TOTP entry's account info, live
     * code, countdown timer, and Copy/Delete actions.
     */
    private static final class TotpCardPanel extends JPanel
    {

        private final TotpGenerator generator;
        private final int period;
        private final JLabel codeLabel;
        private final JLabel timerLabel;

        private TotpCardPanel(Entry entry,
                              TotpGenerator generator,
                              int period,
                              Consumer<Entry> onDelete)
        {
            super(new BorderLayout(6, 8));
            this.generator = generator;
            this.period = period;

            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

            add(buildHeader(entry), BorderLayout.NORTH);

            codeLabel = new JLabel("------");
            codeLabel.setFont(new Font(Font.MONOSPACED, Font.BOLD, 28));
            codeLabel.setForeground(COLOR_INK);
            add(codeLabel, BorderLayout.CENTER);

            timerLabel = new JLabel(period + "s");
            timerLabel.setFont(timerLabel.getFont().deriveFont(Font.BOLD, 12f));
            timerLabel.setForeground(COLOR_MUTED);
            add(buildFooter(entry, onDelete), BorderLayout.SOUTH);
        }

        @Override
        protected void paintComponent(Graphics g)
        {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth();
            int h = getHeight();
            g2.setColor(COLOR_SURFACE);
            g2.fillRoundRect(0, 0, w - 1, h - 1, 12, 12);
            g2.setColor(COLOR_BORDER);
            g2.drawRoundRect(0, 0, w - 1, h - 1, 12, 12);
            g2.dispose();
            super.paintComponent(g);
        }

        static TotpCardPanel create(Entry entry, Consumer<Entry> onDelete)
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
            return new TotpCardPanel(entry, generator, period, onDelete);
        }

        void refresh(Instant now)
        {
            String code = generator.generate(now);
            long remaining = period - (now.getEpochSecond() % period);
            codeLabel.setText(formatCode(code));
            timerLabel.setText(remaining + "s");
            timerLabel.setForeground(remaining <= 5 ? COLOR_DANGER : COLOR_MUTED);
        }

        private JPanel buildHeader(Entry entry)
        {
            JPanel top = new JPanel();
            top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
            top.setOpaque(false);

            String title = (entry.content.name != null && !entry.content.name.isBlank())
                    ? entry.content.name
                    : "Unnamed";
            JLabel titleLabel = new JLabel(title);
            titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 14f));
            titleLabel.setForeground(COLOR_INK);
            top.add(titleLabel);

            String issuer = ProtonAuthenticatorStore.parseIssuer(entry.content.uri);
            if (!issuer.isBlank())
            {
                JLabel issuerLabel = new JLabel(issuer);
                issuerLabel.setFont(issuerLabel.getFont().deriveFont(11f));
                issuerLabel.setForeground(COLOR_MUTED);
                top.add(issuerLabel);
            }

            return top;
        }

        private JPanel buildFooter(Entry entry, Consumer<Entry> onDelete)
        {
            JPanel bottom = new JPanel(new BorderLayout());
            bottom.setOpaque(false);
            bottom.add(timerLabel, BorderLayout.WEST);

            JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            actions.setOpaque(false);

            JButton copyButton = createStyledButton("Copy", COLOR_ACCENT_SOFT, COLOR_ACCENT, 5, 10);
            copyButton.setFont(copyButton.getFont().deriveFont(Font.BOLD, 11f));
            copyButton.addActionListener(e -> copyCodeToClipboard());

            JButton deleteButton = createStyledButton("Delete", COLOR_DANGER_SOFT, COLOR_DANGER, 5, 10);
            deleteButton.setFont(deleteButton.getFont().deriveFont(Font.BOLD, 11f));
            deleteButton.addActionListener(e -> onDelete.accept(entry));

            actions.add(copyButton);
            actions.add(deleteButton);
            bottom.add(actions, BorderLayout.EAST);
            return bottom;
        }

        private void copyCodeToClipboard()
        {
            String raw = codeLabel.getText().replace(" ", "");
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(raw), null);
        }

        private static String formatCode(String code)
        {
            if (code.length() == 6)
                return code.substring(0, 3) + " " + code.substring(3);

            return code;
        }
    }

    /**
     * Modal dialog for creating a new TOTP {@link Entry} from either an
     * {@code otpauth://} URI or manually entered parameters.
     */
    private static final class AddEntryDialog
    {

        private final JTextField uriField = new JTextField(28);
        private final JTextField nameField = new JTextField(28);
        private final JTextField issuerField = new JTextField(28);
        private final JTextField secretField = new JTextField(28);
        private final JComboBox<HashAlgorithm> algoBox = new JComboBox<>(HashAlgorithm.values());
        private final JComboBox<Integer> digitsBox = new JComboBox<>(new Integer[]{6, 7, 8});
        private final JTextField periodField = new JTextField("30", 6);
        private final JTextField noteField = new JTextField(28);

        private AddEntryDialog()
        {
            JComponent[] manualOnly = {issuerField, secretField, algoBox, digitsBox, periodField};
            Runnable syncMode = () -> {
                boolean manual = uriField.getText().trim().isEmpty();
                for (JComponent field : manualOnly)
                {
                    field.setEnabled(manual);
                }
            };
            uriField.getDocument().addDocumentListener(new DocumentListener()
            {
                @Override public void insertUpdate(DocumentEvent e) { syncMode.run(); }
                @Override public void removeUpdate(DocumentEvent e) { syncMode.run(); }
                @Override public void changedUpdate(DocumentEvent e) { syncMode.run(); }
            });
        }

        static Optional<Entry> show(Component parent)
        {
            return new AddEntryDialog().prompt(parent);
        }

        private Optional<Entry> prompt(Component parent)
        {
            JPanel container = buildContent();
            while (true)
            {
                int result = JOptionPane.showConfirmDialog(
                        parent, container, "Add 2FA Code",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);

                if (result != JOptionPane.OK_OPTION)
                    return Optional.empty();

                try
                {
                    return Optional.of(buildEntry());
                }
                catch (Exception ex)
                {
                    JOptionPane.showMessageDialog(parent,
                            "Could not add entry: " + ex.getMessage(),
                            "Invalid Input",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }

        private JPanel buildContent()
        {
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
            return container;
        }

        private Entry buildEntry()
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

            return ProtonAuthenticatorStore.createEntry(name, finalUri, note);
        }
    }
}
