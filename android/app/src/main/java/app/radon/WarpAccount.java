package app.radon;

import android.content.Context;
import android.net.Uri;
import android.util.AtomicFile;

import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyPair;
import com.wireguard.config.InetAddresses;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

final class WarpAccount {
    private static final HttpUrl REG = HttpUrl.get("https://api.devices.cloudflare.com/v0a4005/reg");
    private static final MediaType JSON = MediaType.get("application/json");
    private static final OkHttpClient HTTP = new OkHttpClient.Builder()
            .callTimeout(12, TimeUnit.SECONDS).followRedirects(false).retryOnConnectionFailure(false).build();
    private static final int MAX_ACCOUNT_BYTES = 65536;

    final String privateKey;
    final String peer;
    final String v4;
    final String v6;

    private WarpAccount(JSONObject data) throws Exception {
        privateKey = data.getString("private_key");
        peer = data.getString("peer_public_key");
        Key.fromBase64(privateKey);
        Key.fromBase64(peer);
        String ipv4 = data.optString("ipv4", "");
        v4 = ipv4.isEmpty() ? "172.16.0.2" : ipv4;
        v6 = data.optString("ipv6", "");
        if (v4.contains("%") || v6.contains("%") || !AddressPolicy.profile(InetAddresses.parse(v4))
                || (!v6.isEmpty() && !AddressPolicy.profile(InetAddresses.parse(v6)))
                || !(InetAddresses.parse(v4) instanceof Inet4Address)
                || (!v6.isEmpty() && !(InetAddresses.parse(v6) instanceof Inet6Address))) {
            throw new IllegalArgumentException("Некорректный адрес WARP");
        }
    }

    static File path(Context context) {
        return new File(context.getNoBackupFilesDir(), "warp-account.json");
    }

    static void validate(JSONObject data) throws Exception { new WarpAccount(data); }

    static WarpAccount load(Context context) throws Exception {
        return new WarpAccount(SecretStore.account(path(context)));
    }

    static void importFrom(Context context, Uri uri) throws Exception {
        try (InputStream input = context.getContentResolver().openInputStream(uri)) {
            if (input == null) throw new IllegalArgumentException("Файл не удалось открыть");
            JSONObject json = readJson(input);
            JSONObject masque = json.optJSONObject("masque");
            WarpAccount account = json.has("private_key") || json.has("peer_public_key") ? new WarpAccount(json) : null;
            if (account == null && masque == null) throw new IllegalArgumentException("Файл не содержит профиля WARP");
            if (masque != null) MasqueProfile.save(context, masque);
            if (account != null) account.save(context);
        }
    }

    private static WarpAccount parse(InputStream input) throws Exception {
        return new WarpAccount(readJson(input));
    }

    static JSONObject readJson(InputStream input) throws Exception {
        var bytes = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int length;
        while ((length = input.read(buffer)) != -1) {
            if (bytes.size() + length > MAX_ACCOUNT_BYTES) {
                throw new IllegalArgumentException("Файл WARP слишком большой");
            }
            bytes.write(buffer, 0, length);
        }
        return new JSONObject(bytes.toString("UTF-8"));
    }

    // Direct WireGuard registration flow used by Warpscout.
    static WarpAccount register(Context context) throws Exception {
        var keys = new KeyPair();
        String body = request(REG, "POST", new JSONObject().put("key", keys.getPublicKey().toBase64()), "");
        var registration = new JSONObject(body);
        String id = registration.getString("id");
        String token = registration.getString("token");
        if (id.isEmpty() || token.isEmpty()) throw new IllegalStateException("WARP вернул неполный профиль");
        var config = registration.getJSONObject("config");
        var addresses = config.getJSONObject("interface").getJSONObject("addresses");
        var account = new WarpAccount(new JSONObject()
                .put("private_key", keys.getPrivateKey().toBase64())
                .put("peer_public_key", config.getJSONArray("peers").getJSONObject(0).getString("public_key"))
                .put("ipv4", addresses.getString("v4"))
                .put("ipv6", addresses.optString("v6", "")));
        request(REG.newBuilder().addPathSegment(id).build(), "PATCH", new JSONObject().put("warp_enabled", true), token);
        account.save(context);
        return account;
    }

    private static String request(HttpUrl url, String method, JSONObject body, String token) throws Exception {
        return request(url, method, body, token, "okhttp/3.12.1", "a-6.11-2223");
    }

    static String request(HttpUrl url, String method, JSONObject body, String token,
                          String userAgent, String clientVersion) throws Exception {
        var request = new Request.Builder().url(url)
                .header("User-Agent", userAgent)
                .header("CF-Client-Version", clientVersion)
                .method(method, RequestBody.create(body.toString(), JSON));
        if (!token.isEmpty()) request.header("Authorization", "Bearer " + token);
        try (Response response = HTTP.newCall(request.build()).execute()) {
            if (!response.isSuccessful()) throw new IllegalStateException("Регистрация WARP: HTTP " + response.code());
            try (var data = response.peekBody(MAX_ACCOUNT_BYTES + 1)) {
                if (data.contentLength() > MAX_ACCOUNT_BYTES) throw new IllegalStateException("Слишком большой ответ WARP");
                return data.string();
            }
        }
    }

    private void save(Context context) throws Exception {
        var data = new JSONObject().put("private_key", privateKey).put("peer_public_key", peer)
                .put("ipv4", v4).put("ipv6", v6);
        saveJson(path(context), data);
    }

    static void saveJson(File path, JSONObject data) throws Exception {
        synchronized (SecretStore.class) {
        var file = new AtomicFile(path);
        FileOutputStream output = file.startWrite();
        try {
            output.write(SecretStore.seal(path.getName(), data.toString()).getBytes(StandardCharsets.UTF_8));
            file.finishWrite(output);
        } catch (Exception error) {
            file.failWrite(output);
            throw error;
        }
        }
    }
}
