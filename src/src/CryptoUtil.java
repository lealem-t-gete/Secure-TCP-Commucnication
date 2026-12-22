import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoUtil {
    private static final String Alg ="AES/CBC/PKCS5Padding";
    private static final int IV_Length =16;

    // This converts the DH BigData secret into a 128bit AES Key
    public static SecretKeySpec deriveAESKey(BigInteger sharedSecret)
        throws Exception{
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] hash = sha256.digest(sharedSecret.toByteArray());
        byte[] keyBytes = Arrays.copyOf(hash, 16);
        return new SecretKeySpec(keyBytes, "AES");
    }
    // This help encrpting the plaintext to a single line B64 string
    public static String encrypt(String plainText, SecretKeySpec key)
        throws Exception{
        byte[] iv = new byte[IV_Length];
        new SecureRandom().nextBytes(iv); // this make a new IV for every msg

        Cipher cipher = Cipher.getInstance(Alg);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] cipherByte = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        byte[] combined = new byte[IV_Length + cipherByte.length];
        System.arraycopy(iv, 0, combined,0, IV_Length);
        System.arraycopy(cipherByte,0, combined,IV_Length, cipherByte.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    public static String decrypt(String base64CipherText, SecretKeySpec key)
        throws Exception{
        byte[] combined = Base64.getDecoder().decode(base64CipherText);
        byte[] iv = Arrays.copyOfRange(combined, 0, IV_Length);
        byte[] cipherBytes = Arrays.copyOfRange(combined, IV_Length, combined.length);

        Cipher cipher = Cipher.getInstance(Alg);
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] plainBytes = cipher.doFinal(cipherBytes);

        return new String(plainBytes, StandardCharsets.UTF_8);
    }

}