import java.awt.*;
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.security.SecureRandom;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;

public class SecureServerGUI extends JFrame {
    private static final int DEFAULT_PORT = 1234;

    // GUI Components
    private JTextField portField;
    private JButton startBtn;
    private JLabel statusLabel;
    private JTextArea logArea;
    private JTextField inputField;
    private JButton sendBtn;

    // Networking & Crypto State
    private ServerSocket serverSocket;
    private Socket clientSocket;
    private BufferedReader in;
    private PrintWriter out;
    private SecretKeySpec aesKey;

    public SecureServerGUI() {
        // Main Window
        setTitle("Secure TCP Server");
        setSize(650, 500);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));

        // Port numbers, Start Button & Status
        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 8));
        topPanel.add(new JLabel("Port:"));
        portField = new JTextField(String.valueOf(DEFAULT_PORT), 6);
        topPanel.add(portField);

        startBtn = new JButton("Start Server");
        statusLabel = new JLabel("Status: Stopped");
        statusLabel.setForeground(Color.RED);
        topPanel.add(startBtn);
        topPanel.add(statusLabel);
        add(topPanel, BorderLayout.NORTH);

        // This is the Scrollable Log & Chat Area
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(true);
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        // Message Input & Send Button
        JPanel bottomPanel = new JPanel(new BorderLayout(6, 6));
        bottomPanel.setBorder(BorderFactory.createEmptyBorder(5, 8, 8, 8));
        inputField = new JTextField();
        sendBtn = new JButton("Send Encrypted");
        inputField.setEnabled(false);
        sendBtn.setEnabled(false);
        bottomPanel.add(inputField, BorderLayout.CENTER);
        bottomPanel.add(sendBtn, BorderLayout.EAST);
        add(bottomPanel, BorderLayout.SOUTH);

        // Event starters
        startBtn.addActionListener(e -> startServer());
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

    private void startServer() {
        // Read and validate the port entered by the user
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

        // Lock controls while the server is active
        startBtn.setEnabled(false);
        portField.setEnabled(false);

        final int selectedPort = port;
        new Thread(() -> {
            try {
                serverSocket = new ServerSocket(selectedPort);
                updateStatus("Listening on port " + selectedPort + "...", Color.BLUE);
                appendLog("[SERVER] Port " + selectedPort + " opened. Waiting for a client...");

                clientSocket = serverSocket.accept();
                appendLog("[SERVER] Client connected from: " + clientSocket.getInetAddress());

                in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream()));
                out = new PrintWriter(clientSocket.getOutputStream(), true);

                // --- PHASE 1: Diffie-Hellman Key Exchange ---
                appendLog("\n--- Starting Diffie-Hellman Key Exchange ---");
                BigInteger q = new BigInteger(in.readLine());
                BigInteger a = new BigInteger(in.readLine());
                BigInteger ya = new BigInteger(in.readLine());
                appendLog("[DH] Received public parameters q, a, and client public key Ya.");

                SecureRandom sr = new SecureRandom();
                BigInteger xb = new BigInteger(q.bitLength() - 1, sr);
                BigInteger yb = a.modPow(xb, q);

                out.println(yb);
                appendLog("[DH] Sent server public key Yb to client.");

                BigInteger sharedKey = ya.modPow(xb, q);
                appendLog("[DH] Shared Secret Key K:\n" + sharedKey + "\n");

                // --- PHASE 2: Derive AES Session Key ---
                aesKey = CryptoUtil.deriveAESKey(sharedKey);
                updateStatus("Connected & Encrypted (AES-128)", new Color(0, 128, 0));
                appendLog("[CRYPTO] AES-128 session key derived. Secure channel active!\n");
                setChatEnabled(true);

                // --- PHASE 3: Listen for Encrypted Messages ---
                String encryptedLine;
                int msgCount = 0;
                while ((encryptedLine = in.readLine()) != null) {
                    String decrypted = CryptoUtil.decrypt(encryptedLine, aesKey);
                    if (decrypted.equalsIgnoreCase("close")) {
                        appendLog("[CLIENT] Closed the connection.");
                        break;
                    }
                    msgCount++;
                    appendLog("[WIRE - Ciphertext] " + encryptedLine);
                    appendLog("[CLIENT #" + msgCount + "] " + decrypted + "\n");
                }
            } catch (Exception ex) {
                appendLog("[ERROR] " + ex.getMessage());
            } finally {
                setChatEnabled(false);
                updateStatus("Disconnected", Color.RED);
                closeResources();
                SwingUtilities.invokeLater(() -> {
                    startBtn.setEnabled(true);
                    portField.setEnabled(true);
                });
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
            appendLog("[YOU (Server)] " + plainText + "\n");
            inputField.setText("");
        } catch (Exception ex) {
            appendLog("[ERROR] Failed to encrypt/send: " + ex.getMessage());
        }
    }

    private void closeResources() {
        try {
            if (clientSocket != null) clientSocket.close();
            if (serverSocket != null) serverSocket.close();
        } catch (IOException ignored) {}
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new SecureServerGUI().setVisible(true));
    }
}