package app.radon;

import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.util.AtomicFile;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

final class ConfigExport {
    record Request(Transport transport, AwgPreset preset, String endpoint, int mtu, boolean defaultDns) {
        boolean tunnel() { return !endpoint.isEmpty(); }
        String title() { return tunnel() ? "radon-warp-" + transport.tag + ".conf" : "warpscout-account.json"; }
        String mime() { return tunnel() ? "application/octet-stream" : "application/json"; }

        Bundle metadata() {
            var bundle = new Bundle();
            bundle.putString("transport", transport.tag);
            bundle.putString("preset", preset.id);
            bundle.putString("endpoint", endpoint);
            bundle.putInt("mtu", mtu);
            bundle.putBoolean("default-dns", defaultDns);
            return bundle;
        }

        static Request restore(Bundle bundle) {
            return bundle == null ? null : new Request(Transport.parse(bundle.getString("transport")),
                    AwgPreset.parse(bundle.getString("preset")), bundle.getString("endpoint", ""),
                    bundle.getInt("mtu"), bundle.getBoolean("default-dns"));
        }
    }

    static void write(Context context, Uri destination, Request request) throws Exception {
        byte[] file = request.tunnel() ? wireGuard(context, request) : accounts(context);
        try (var output = context.getContentResolver().openOutputStream(destination, "w")) {
            if (output == null) throw new IOException("Destination unavailable");
            output.write(file);
        }
    }

    private static byte[] accounts(Context context) throws Exception {
        var wireGuard = new AtomicFile(WarpAccount.path(context));
        var masque = new AtomicFile(MasqueProfile.path(context));
        JSONObject data = new JSONObject();
        if (wireGuard.getBaseFile().isFile()) {
            data = SecretStore.account(wireGuard.getBaseFile());
        }
        if (masque.getBaseFile().isFile()) {
            data.put("masque", SecretStore.account(masque.getBaseFile()));
        }
        if (data.length() == 0) throw new IOException("No stored WARP profile");
        return (data.toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] wireGuard(Context context, Request request) throws Exception {
        int mtu = request.mtu();
        if (mtu == 0) {
            var profile = WarpAccount.load(context);
            mtu = TunnelMtu.resolve(context, true, request.transport(), !profile.v6.isEmpty(), null).tun();
        }
        var command = new ArrayList<>(List.of(WarpScanner.binary(context), "-export-wireguard",
                "-account", "-", "-protocol", request.transport().tag,
                "-endpoint", WarpEndpoints.resolve(request.endpoint()), "-awg-preset", request.preset().id,
                "-export-mtu", Integer.toString(mtu)));
        if (request.defaultDns()) command.add("-export-default-dns");
        var process = new ProcessBuilder(command).redirectError(new File("/dev/null")).start();
        try (var input = process.getInputStream()) {
            SecretStore.send(process, WarpAccount.path(context));
            if (!process.waitFor(4, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("Could not export WireGuard config");
            }
            byte[] data = RoutingSettings.readOutput(input, 4096);
            if (data.length == 0 || data.length == 4096) throw new IOException("Invalid WireGuard config size");
            return data;
        } finally {
            process.destroyForcibly();
        }
    }
}
