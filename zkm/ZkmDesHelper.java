import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;
import javax.crypto.spec.IvParameterSpec;
import java.nio.charset.StandardCharsets;

/**
 * Pure static reimplementation of ZKM's DES/CBC/PKCS5Padding (strings) and
 * DES/CBC/NoPadding (long/int constants) decryption primitives.
 */
public final class ZkmDesHelper {
    private static final IvParameterSpec ZERO_IV = new IvParameterSpec(new byte[8]);
    private static final ThreadLocal<Cipher> TL_PKCS5 = ThreadLocal.withInitial(() -> {
        try { return Cipher.getInstance("DES/CBC/PKCS5Padding"); } catch (Exception e) { throw new RuntimeException(e); }
    });
    private static final ThreadLocal<Cipher> TL_NOPAD = ThreadLocal.withInitial(() -> {
        try { return Cipher.getInstance("DES/CBC/NoPadding"); } catch (Exception e) { throw new RuntimeException(e); }
    });
    private static final ThreadLocal<SecretKeyFactory> TL_SKF = ThreadLocal.withInitial(() -> {
        try { return SecretKeyFactory.getInstance("DES"); } catch (Exception e) { throw new RuntimeException(e); }
    });

    private ZkmDesHelper() {}

    public static byte[] longToKeyBytes(long key) {
        byte[] b = new byte[8];
        b[0] = (byte) (key >>> 56);
        for (int i = 1; i < 8; i++) {
            b[i] = (byte) ((key << (i * 8)) >>> 56);
        }
        return b;
    }

    public static byte[] longToBytesBE(long v) {
        return new byte[]{
            (byte) (v >>> 56), (byte) (v >>> 48), (byte) (v >>> 40), (byte) (v >>> 32),
            (byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v
        };
    }

    public static long bytesToLongBE(byte[] b) {
        return ((long) (b[0] & 0xFF) << 56) | ((long) (b[1] & 0xFF) << 48)
                | ((long) (b[2] & 0xFF) << 40) | ((long) (b[3] & 0xFF) << 32)
                | ((long) (b[4] & 0xFF) << 24) | ((long) (b[5] & 0xFF) << 16)
                | ((long) (b[6] & 0xFF) << 8) | ((long) (b[7] & 0xFF));
    }

    public static String decryptString(String isoCiphertext, long key) throws Exception {
        byte[] ct = isoCiphertext.getBytes(StandardCharsets.ISO_8859_1);
        return decryptBytes(ct, key);
    }

    public static String decryptBytes(byte[] ct, long key) throws Exception {
        Cipher cipher = TL_PKCS5.get();
        SecretKey sk = TL_SKF.get().generateSecret(new DESKeySpec(longToKeyBytes(key)));
        cipher.init(Cipher.DECRYPT_MODE, sk, ZERO_IV);
        byte[] pt = cipher.doFinal(ct);
        return decodeZkmUtf8(pt);
    }

    public static long decryptLongNoPadding(long encryptedVal, long key) throws Exception {
        Cipher cipher = TL_NOPAD.get();
        SecretKey sk = TL_SKF.get().generateSecret(new DESKeySpec(longToKeyBytes(key)));
        cipher.init(Cipher.DECRYPT_MODE, sk, ZERO_IV);
        byte[] pt = cipher.doFinal(longToBytesBE(encryptedVal));
        return bytesToLongBE(pt);
    }

    /** Exact reimplementation of ZKM's a([B)Ljava/lang/String; modified-UTF8 decoder. */
    public static String decodeZkmUtf8(byte[] data) {
        int outIdx = 0;
        int len = data.length;
        char[] chars = new char[len];
        for (int i = 0; i < len; i++) {
            int b0 = data[i] & 0xFF;
            if (b0 < 192) {
                chars[outIdx++] = (char) b0;
            } else if (b0 < 224) {
                char c = (char) ((char) (b0 & 31) << 6);
                int b1 = data[++i];
                c = (char) (c | (char) (b1 & 63));
                chars[outIdx++] = c;
            } else if (i < len - 2) {
                char c = (char) ((char) (b0 & 15) << 12);
                int b1 = data[++i];
                c = (char) (c | (char) ((char) (b1 & 63) << 6));
                int b2 = data[++i];
                c = (char) (c | (char) (b2 & 63));
                chars[outIdx++] = c;
            }
        }
        return new String(chars, 0, outIdx);
    }
}
