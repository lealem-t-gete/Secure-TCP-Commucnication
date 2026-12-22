import java.awt.*;
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.security.SecureRandom;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;

public class SecureClientGUI extends JFrame {
    private static final int DEFAULT_PORT = 1234;
    private static final Integer[] KEY_LENGTH_OPTIONS = {64, 512, 1024, 2048};

    // GUI Components
    private JTextField hostField;
    private JTextField portField;
    private JComboBox<Integer> keyLengthBox;
    private JButton connectBtn;
    private JLabel statusLabel;
    private JTextArea logArea;
    private JTextField inputField;
    private JButton sendBtn;

    // Networking & Crypto State
    private Socket socket;
    private BufferedReader in;
    private PrintWriter out;
    private SecretKeySpec aesKey;

    public SecureClientGUI() {
        // Main Window
        setTitle("Secure TCP Client");
        setSize(760, 500);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));

        // Host, Port, Key Length, Connect Button & Status
        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 8));
        topPanel.add(new JLabel("Host:"));
        hostField = new JTextField("127.0.0.1", 10);
        topPanel.add(hostField);

        topPanel.add(new JLabel("Port:"));
        portField = new JTextField(String.valueOf(DEFAULT_PORT), 5);
        topPanel.add(portField);

        topPanel.add(new JLabel("DH Bits:"));
        keyLengthBox = new JComboBox<>(KEY_LENGTH_OPTIONS);
        keyLengthBox.setSelectedItem(1024);
        topPanel.add(keyLengthBox);

        connectBtn = new JButton("Connect");
        statusLabel = new JLabel("Status: Disconnected");
        statusLabel.setForeground(Color.RED);
        topPanel.add(connectBtn);
        topPanel.add(statusLabel);
        add(topPanel, BorderLayout.NORTH);

        // This is the Scrollable Log & Chat Area
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(true);
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        //  Message Input & Send Button
        JPanel bottomPanel = new JPanel(new BorderLayout(6, 6));
        bottomPanel.setBorder(BorderFactory.createEmptyBorder(5, 8, 8, 8));
        inputField = new JTextField();
        sendBtn = new JButton("Send Encrypted");
        inputField.setEnabled(false);
        sendBtn.setEnabled(false);
        bottomPanel.add(inputField, BorderLayout.CENTER);
        bottomPanel.add(sendBtn, BorderLayout.EAST);
        add(bottomPanel, BorderLayout.SOUTH);

        // Event Starter
        connectBtn.addActionListener(e -> connectToServer());
        sendBtn.addActionListener(e -> sendEncryptedMessage());
        inputField.addActionListener(e -> sendEncryptedMessage());
    }

    private void appendLog(String text) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(text + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    private void updateStatus(String text, Color color) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText("Status: " + text);
            statusLabel.setForeground(color);
        });
    }

    private void setChatEnabled(boolean enabled) {
        SwingUtilities.invokeLater(() -> {
            inputField.setEnabled(enabled);
            sendBtn.setEnabled(enabled);
        });
    }

    private void setConnectionControlsEnabled(boolean enabled) {
        SwingUtilities.invokeLater(() -> {
            hostField.setEnabled(enabled);
            portField.setEnabled(enabled);
            keyLengthBox.setEnabled(enabled);
            connectBtn.setEnabled(enabled);
        });
    }

    private void connectToServer() {
        String host = hostField.getText().trim();
        if (host.isEmpty()) {
            JOptionPane.showMessageDialog(
                this,
                "Please enter a server host or IP address.",
                "Invalid Host",
                JOptionPane.WARNING_MESSAGE
            );
            return;
        }

        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
            if (port < 1024 || port > 65535) {
                JOptionPane.showMessageDialog(
                    this,
                    "Please enter a port number between 1024 and 65535.",
                    "Invalid Port",
                    JOptionPane.WARNING_MESSAGE
                );
                return;
            }
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(
                this,
                "Port must be a valid number.",
                "Invalid Port",
                JOptionPane.ERROR_MESSAGE
            );
            return;
        }

        final int selectedPort = port;
        final int selectedKeyLength = (Integer) keyLengthBox.getSelectedItem();

        // Lock controls while connecting/connected
        setConnectionControlsEnabled(false);

        new Thread(() -> {
            try {
                updateStatus("Generating DH keys...", Color.BLUE);
                appendLog("[CLIENT] Generating " + selectedKeyLength + "-bit Diffie-Hellman parameters...");

                // --- PHASE 1: Generate DH Parameters ---
                SecureRandom sr = new SecureRandom();
                BigInteger q = new BigInteger(selectedKeyLength, 10, sr);
                BigInteger a = new BigInteger(selectedKeyLength - 1, sr);
                BigInteger xa = new BigInteger(selectedKeyLength - 1, sr);
                BigInteger ya = a.modPow(xa, q);

                // Connect to TCP Server
                appendLog("[CLIENT] Connecting to " + host + ":" + selectedPort + "...");
                socket = new Socket(host, selectedPort);
                in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
                out = new PrintWriter(socket.getOutputStream(), true);

                // Send q, a, Ya to Server
                out.println(q);
                out.println(a);
                out.println(ya);
                appendLog("[DH] Sent q, a, and client public key Ya to server.");

                // Receive Server's public key Yb
                BigInteger yb = new BigInteger(in.readLine());
                appendLog("[DH] Received server public key Yb.");

                // Compute shared secret K = Yb^Xa mod q
                BigInteger sharedKey = yb.modPow(xa, q);
                appendLog("[DH] Shared Secret Key K:\n" + sharedKey + "\n");

                // --- PHASE 2: Derive AES Session Key ---
                aesKey = CryptoUtil.deriveAESKey(sharedKey);
                updateStatus("Connected & Encrypted (AES-128)", new Color(0, 128, 0));
                appendLog("[CRYPTO] AES-128 session key derived. Type 'close' to disconnect.\n");
                setChatEnabled(true);

                // --- PHASE 3: Listen for Encrypted Replies from Server ---
                String encryptedLine;
                while ((encryptedLine = in.readLine()) != null) {
                    String decrypted = CryptoUtil.decrypt(encryptedLine, aesKey);
                    appendLog("[WIRE - Ciphertext] " + encryptedLine);
                    appendLog("[SERVER] " + decrypted + "\n");
                }
            } catch (Exception ex) {
                appendLog("[ERROR] " + ex.getMessage());
            } finally {
                setChatEnabled(false);
                updateStatus("Disconnected", Color.RED);
                closeResources();
                setConnectionControlsEnabled(true);
            }
        }).start();
    }

    private void sendEncryptedMessage() {
        String plainText = inputField.getText().trim();
        if (plainText.isEmpty() || out == null || aesKey == null) return;

        try {
            String encrypted = CryptoUtil.encrypt(plainText, aesKey);
            out.println(encrypted);
            appendLog("[WIRE - Sent Ciphertext] " + encrypted);
            appendLog("[YOU (Client)] " + plainText + "\n");
            inputField.setText("");

            if (plainText.equalsIgnoreCase("close")) {
                appendLog("[CLIENT] Closing connection...");
                closeResources();
            }
        } catch (Exception ex) {
            appendLog("[ERROR] Failed to encrypt/send: " + ex.getMessage());
        }
    }

    private void closeResources() {
        try {
            if (socket != null) socket.close();
        } catch (IOException ignored) {}
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new SecureClientGUI().setVisible(true));
    }
}