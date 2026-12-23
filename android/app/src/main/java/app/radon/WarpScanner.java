package app.radon;

import android.content.Context;
import android.os.SystemClock;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

final class WarpScanner {
    record Endpoint(String address, double rtt, String variant, String label) {
        Endpoint(String address, double rtt, String variant) {
            this(address, rtt, variant, "");
        }
        String display() {
            return label.isEmpty() ? address : label;
        }
        String transportLabel() {
            return switch (variant) {
                case "h2" -> "HTTP/2";
                case "h3" -> "QUIC";
                default -> "";
            };
        }
    }
    record Result(List<Endpoint> endpoints, long elapsedMillis, String failure) {}
    record PresetResult(AwgPreset preset, int success, int attempts, double medianMs) {}

    static String binary(Context context) {
        return new File(context.getApplicationInfo().nativeLibraryDir, "libradon_scan.so").getAbsolutePath();
    }

    static Result scan(Context context, Transport transport, boolean expanded, AwgPreset preset,
                       Consumer<String> trace) throws Exception {
        return scan(context, transport, expanded, preset, "", trace);
    }

    static Result scan(Context context, Transport transport, boolean expanded, AwgPreset preset,
                       String protector, Consumer<String> trace) throws Exception {
        long start = SystemClock.elapsedRealtime();
        var options = new ArrayList<>(List.of("-hits-only"));
        if (transport == Transport.AMNEZIA) {
            options.addAll(List.of("-awg-preset", preset.id));
        }
        if (expanded) options.add("-expanded");
        if (!protector.isEmpty()) options.addAll(List.of("-protect-sockets", protector));
        var summary = run(context, transport, transport == Transport.MASQUE ? 12 : 5, options, trace);
        long elapsed = SystemClock.elapsedRealtime() - start;
        if (summary == null) return new Result(List.of(), elapsed, "Ни один эндпоинт не подтвердил UDP-хендшейк");

        var hits = new JSONObject(summary).getJSONArray("hits");
        var endpoints = new ArrayList<Endpoint>();
        for (int i = 0; i < hits.length(); i++) {
            var hit = hits.getJSONObject(i);
            endpoints.add(new Endpoint(hit.getString("address"), hit.getDouble("rttMS"), hit.optString("variant")));
        }
        String failure = endpoints.isEmpty() ? masqueFailure(new JSONObject(summary)) : "";
        return new Result(List.copyOf(endpoints), elapsed, failure);
    }

    static List<PresetResult> comparePresets(Context context, List<String> endpoints, Consumer<String> trace) throws Exception {
        var output = run(context, Transport.AMNEZIA, 13,
                List.of("-compare-awg", "-sample-endpoints", String.join(",", endpoints)), trace);
        if (output == null) return List.of();
        var report = new org.json.JSONArray(output);
        var results = new ArrayList<PresetResult>();
        for (int i = 0; i < report.length(); i++) {
            var row = report.getJSONObject(i);
            results.add(new PresetResult(AwgPreset.parse(row.getString("id")), row.getInt("success"),
                    row.getInt("attempts"), row.getDouble("medianMs")));
        }
        return List.copyOf(results);
    }

    private static String run(Context context, Transport transport, int seconds, List<String> options,
                              Consumer<String> trace) throws Exception {
        File work = Files.createTempDirectory(context.getCacheDir().toPath(), "scan-").toFile();
        File report = new File(work, "hits.json");
        File account = transport == Transport.MASQUE ? MasqueProfile.path(context) : WarpAccount.path(context);
        Process process = null;
        try {
            var command = new ArrayList<>(List.of(binary(context), "-diagnostics", "-protocol", transport.tag,
                    "-account", "-", "-output", report.getAbsolutePath()));
            command.addAll(options);
            process = new ProcessBuilder(command).redirectError(new File("/dev/null")).start();
            SecretStore.send(process, account);
            var events = process.getInputStream();
            var reader = new Thread(() -> {
                try (var lines = new BufferedReader(new InputStreamReader(events, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = lines.readLine()) != null) {
                        if (line.startsWith("TRACE ")) trace.accept(line.substring(6));
                    }
                } catch (IOException ignored) { }
            }, "radon-scan-trace");
            reader.start();
            if (!process.waitFor(seconds, TimeUnit.SECONDS)) throw new IOException("Сканер не завершился вовремя");
            reader.join(1_000);
            if (process.exitValue() == 2) return null;
            if (process.exitValue() != 0 || !report.isFile()) {
                throw new IOException("Не удалось выполнить сканирование · код " + process.exitValue());
            }

            return new String(Files.readAllBytes(report.toPath()), StandardCharsets.UTF_8);
        } finally {
            if (process != null) {
                if (process.isAlive()) {
                    process.destroyForcibly();
                    try {
                        process.waitFor(1, TimeUnit.SECONDS);
                    } catch (InterruptedException cancelled) {
                        Thread.currentThread().interrupt();
                    }
                }
                process.getInputStream().close();
                process.getOutputStream().close();
                process.getErrorStream().close();
            }
            Files.deleteIfExists(report.toPath());
            Files.deleteIfExists(work.toPath());
        }
    }

    private static String masqueFailure(JSONObject report) throws org.json.JSONException {
        var quic = report.getJSONObject("quic");
        var h2 = report.getJSONObject("h2");
        int secured = quic.getInt("secured") + h2.getInt("secured");
        int connected = quic.getInt("connected") + h2.getInt("connected");
        String detail;
        if (connected > 0) detail = "CONNECT-IP открылся, но DNS-пробы внутри туннеля остались без ответа";
        else if (secured > 0) detail = "Защищённое соединение установилось, но Cloudflare не открыл CONNECT-IP";
        else detail = "Ни один адрес не завершил QUIC или TLS по HTTP/2";
        return detail + " (QUIC: " + quic.getInt("attempts") + " попыток, HTTP/2: "
                + h2.getInt("attempts") + ").";
    }

}
