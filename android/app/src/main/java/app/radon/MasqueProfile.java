package app.radon;

import android.content.Context;
import android.util.AtomicFile;
import android.util.Base64;

import com.wireguard.config.InetAddresses;

import org.json.JSONObject;

import java.io.File;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import okhttp3.HttpUrl;

record MasqueProfile(String v4, String v6) {
    private static final HttpUrl REG = HttpUrl.get("https://api.devices.cloudflare.com/v0a4471/reg");
    private static final String USER_AGENT = "WARP for Android";
    private static final String CLIENT_VERSION = "a-6.35-4471";

    static File path(Context context) {
        return new File(context.getNoBackupFilesDir(), "masque-account.json");
    }

    static MasqueProfile load(Context context) throws Exception {
        return parse(SecretStore.account(path(context)));
    }

    static MasqueProfile parse(JSONObject json) throws Exception {
        String v4 = json.getString("ipv4"), v6 = json.optString("ipv6", "");
        if (v4.contains("%") || v6.contains("%") || !AddressPolicy.profile(InetAddresses.parse(v4))
                || (!v6.isEmpty() && !AddressPolicy.profile(InetAddresses.parse(v6)))
                || !(InetAddresses.parse(v4) instanceof Inet4Address)
                || (!v6.isEmpty() && !(InetAddresses.parse(v6) instanceof Inet6Address))) {
            throw new IllegalArgumentException("Некорректный адрес профиля MASQUE");
        }
        var factory = java.security.KeyFactory.getInstance("EC");
        var privateKey = (java.security.interfaces.ECPrivateKey)factory.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(
                Base64.decode(json.getString("private_key"), Base64.DEFAULT)));
        String pem = json.getString("peer_public_key").trim();
        if (!pem.startsWith("-----BEGIN PUBLIC KEY-----") || !pem.endsWith("-----END PUBLIC KEY-----"))
            throw new IllegalArgumentException("Ожидается PEM ключ MASQUE");
        var publicKey = (java.security.interfaces.ECPublicKey)factory.generatePublic(new java.security.spec.X509EncodedKeySpec(
                Base64.decode(pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", ""), Base64.DEFAULT)));
        var params = java.security.AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        var order = params.getParameterSpec(java.security.spec.ECParameterSpec.class).getOrder();
        if (!order.equals(privateKey.getParams().getOrder()) || !order.equals(publicKey.getParams().getOrder()))
            throw new IllegalArgumentException("Требуются ключи MASQUE P-256");
        return new MasqueProfile(v4, v6);
    }

    static MasqueProfile save(Context context, JSONObject credentials) throws Exception {
        var profile = parse(credentials);
        var data = new JSONObject().put("private_key", credentials.getString("private_key"))
                .put("peer_public_key", credentials.getString("peer_public_key"))
                .put("ipv4", profile.v4()).put("ipv6", profile.v6());
        WarpAccount.saveJson(path(context), data);
        return profile;
    }

    static MasqueProfile register(Context context) throws Exception {
        var placeholder = new byte[32];
        var serial = new byte[8];
        var random = new SecureRandom();
        random.nextBytes(placeholder);
        random.nextBytes(serial);
        var request = new JSONObject()
                .put("key", Base64.encodeToString(placeholder, Base64.NO_WRAP))
                .put("install_id", "").put("fcm_token", "")
                .put("tos", Instant.now().truncatedTo(ChronoUnit.MILLIS).toString())
                .put("model", "PC").put("serial_number", Base64.encodeToString(serial, Base64.NO_WRAP))
                .put("os_version", "10").put("key_type", "curve25519")
                .put("tunnel_type", "wireguard").put("locale", "en_US");
        var created = new JSONObject(WarpAccount.request(REG, "POST", request, "", USER_AGENT, CLIENT_VERSION));
        var id = created.getString("id");
        var token = created.getString("token");
        if (id.isEmpty() || token.isEmpty()) throw new IllegalStateException("Регистрация WARP: неполный профиль MASQUE");

        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var key = generator.generateKeyPair();
        var enroll = new JSONObject().put("key", Base64.encodeToString(key.getPublic().getEncoded(), Base64.NO_WRAP))
                .put("key_type", "secp256r1").put("tunnel_type", "masque").put("name", "Radon");
        var reply = new JSONObject(WarpAccount.request(REG.newBuilder().addPathSegment(id).build(),
                "PATCH", enroll, token, USER_AGENT, CLIENT_VERSION));
        var config = reply.getJSONObject("config");
        var addresses = config.getJSONObject("interface").getJSONObject("addresses");
        return save(context, new JSONObject()
                .put("private_key", Base64.encodeToString(key.getPrivate().getEncoded(), Base64.NO_WRAP))
                .put("peer_public_key", config.getJSONArray("peers").getJSONObject(0).getString("public_key"))
                .put("ipv4", addresses.getString("v4")).put("ipv6", addresses.optString("v6", "")));
    }
}
