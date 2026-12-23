package app.radon;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Base64;
import java.io.*;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Account files are replaced atomically. Record names are authenticated, not secret. */
final class SecretStore {
    private static final String ALIAS = "app.radon.v1", PREFIX = "radon:gcm:1:";
    private static synchronized SecretKey key(boolean create) throws Exception {
        var ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        var k = (SecretKey)ks.getKey(ALIAS, null);
        if (k != null) return k;
        if (!create) throw new IOException("Ключ Radon недоступен");
        var gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return gen.generateKey();
    }
    static boolean encrypted(String value) { return value.startsWith(PREFIX); }
    static String seal(String name, String value) {
        try {
            var c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key(true));
            c.updateAAD(name.getBytes(UTF_8));
            byte[] iv = c.getIV(), body = c.doFinal(value.getBytes(UTF_8));
            if (iv.length != 12) throw new IOException();
            byte[] all = Arrays.copyOf(iv, 12 + body.length);
            System.arraycopy(body, 0, all, 12, body.length);
            return PREFIX + Base64.encodeToString(all, Base64.NO_WRAP);
        } catch (Exception e) { throw new IllegalStateException("Не удалось зашифровать данные Radon", e); }
    }
    static String open(String name, String value) {
        if (!encrypted(value)) return value; // 0.10.8; caller validates and migrates on read
        try {
            byte[] all = Base64.decode(value.substring(PREFIX.length()), Base64.NO_WRAP);
            var c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, all, 0, 12));
            c.updateAAD(name.getBytes(UTF_8));
            return new String(c.doFinal(all, 12, all.length - 12), UTF_8);
        } catch (Exception e) { throw new IllegalStateException("Не удалось расшифровать данные Radon", e); }
    }
    static synchronized JSONObject account(File path) throws Exception {
        String value;
        try (var in = new AtomicFile(path).openRead()) {
            byte[] bytes = RoutingSettings.readOutput(in, 96*1024);
            if (bytes.length >= 96*1024) throw new IOException("Слишком большой профиль");
            value = new String(bytes, UTF_8);
        }
        var data = WarpAccount.readJson(new ByteArrayInputStream(open(path.getName(), value).getBytes(UTF_8)));
        if (!encrypted(value)) {
            if (path.getName().equals("masque-account.json")) MasqueProfile.parse(data);
            else WarpAccount.validate(data);
            WarpAccount.saveJson(path, data);
        }
        return data;
    }
    static void send(Process process, File path) throws Exception {
        try (var out = process.getOutputStream()) { out.write(account(path).toString().getBytes(UTF_8)); }
    }
}
