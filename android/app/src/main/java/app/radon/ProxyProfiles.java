package app.radon;

import android.content.SharedPreferences;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

final class ProxyProfiles {
    record Profile(String id, String uri, String host, int port) {
        String protocol() {
            String scheme = Uri.parse(uri).getScheme();
            return switch (scheme == null ? "" : scheme.toLowerCase(Locale.ROOT)) {
                case "ss" -> "Shadowsocks";
                case "vless" -> "VLESS";
                case "socks", "socks5" -> "SOCKS5";
                default -> "Прокси";
            };
        }

        String title() {
            String tag = Uri.parse(uri).getFragment();
            if (tag != null && !tag.trim().isEmpty()) {
                String visible = tag.replaceAll("[\\p{Cntrl}\\p{Cf}]", " ").trim();
                if (!visible.isEmpty()) {
                    int limit = Math.min(72, visible.codePointCount(0, visible.length()));
                    return visible.substring(0, visible.offsetByCodePoints(0, limit));
                }
            }
            return host.isEmpty() ? protocol() : host;
        }

        String address() {
            if (host.isEmpty() || port == 0) return "";
            return (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
        }
    }

    record Endpoint(String host, int port) {}
    record Validated(String uri, Endpoint endpoint) {}

    private final SharedPreferences preferences;
    private final ArrayList<Profile> profiles = new ArrayList<>();
    private String selected;

    private boolean unavailable;
    synchronized boolean unavailable() { return unavailable; }

    ProxyProfiles(SharedPreferences preferences) {
        this.preferences = preferences;
        selected = preferences.getString("proxy_selected", "");
        try {
            String saved = preferences.getString("proxy_profiles", "[]");
            var items = new JSONArray(SecretStore.open("proxy_profiles", saved));
            if (preferences.contains("proxy_profiles") && !SecretStore.encrypted(saved))
                if (!preferences.edit().remove("uri").putString("proxy_profiles", SecretStore.seal("proxy_profiles", saved)).commit())
                    throw new IllegalStateException("Не удалось сохранить профили");
            for (int i = 0; i < items.length(); i++) {
                var item = items.optJSONObject(i);
                if (item == null) continue;
                String id = item.optString("id"), uri = item.optString("uri");
                if (!id.isEmpty() && !uri.isEmpty()) {
                    profiles.add(new Profile(id, uri, item.optString("host"), item.optInt("port")));
                }
            }
        } catch (JSONException | IllegalStateException invalid) {
            // Do not replace the existing database with an empty one if the keystore is unavailable.
            unavailable = true;
            profiles.clear();
            return;
        }
        if (profiles.isEmpty()) {
            String legacy = preferences.getString("uri", "");
            if (!legacy.isEmpty()) {
                var previous = new Profile(UUID.randomUUID().toString(), legacy, "", 0);
                profiles.add(previous);
                selected = previous.id();
                persist();
            }
        }
        if (active() == null && !profiles.isEmpty()) {
            selected = profiles.get(0).id();
            persist();
        }
    }

    synchronized List<Profile> list() { return List.copyOf(profiles); }

    synchronized Profile active() {
        for (var profile : profiles) if (profile.id().equals(selected)) return profile;
        return null;
    }

    synchronized void select(String id) {
        if (find(id) < 0) return;
        selected = id;
        persist();
    }

    synchronized List<Profile> save(String id, List<Validated> additions) {
        if (unavailable) return List.of();
        int editing = id == null ? -1 : find(id);
        if (id != null && (editing < 0 || additions.size() != 1)) return List.of();
        var saved = new ArrayList<Profile>();
        for (var addition : additions) {
            int index = editing;
            if (index < 0) {
                for (int i = 0; i < profiles.size(); i++) {
                    if (profiles.get(i).uri().equals(addition.uri())) { index = i; break; }
                }
            }
            var profile = new Profile(index < 0 ? UUID.randomUUID().toString() : profiles.get(index).id(),
                    addition.uri(), addition.endpoint().host(), addition.endpoint().port());
            if (index < 0) profiles.add(profile);
            else profiles.set(index, profile);
            if (selected.isEmpty()) selected = profile.id();
            saved.add(profile);
        }
        if (!saved.isEmpty()) persist();
        return List.copyOf(saved);
    }

    synchronized void identify(Profile original, Endpoint endpoint) {
        int index = find(original.id());
        if (index < 0 || !profiles.get(index).equals(original)) return;
        profiles.set(index, new Profile(original.id(), original.uri(), endpoint.host(), endpoint.port()));
        persist();
    }

    synchronized void remove(String id) {
        int index = find(id);
        if (index < 0) return;
        profiles.remove(index);
        if (id.equals(selected)) selected = profiles.isEmpty() ? "" : profiles.get(Math.min(index, profiles.size() - 1)).id();
        persist();
    }

    private int find(String id) {
        for (int i = 0; i < profiles.size(); i++) if (profiles.get(i).id().equals(id)) return i;
        return -1;
    }

    private void persist() {
        var data = new JSONArray();
        try {
            for (var profile : profiles) {
                data.put(new JSONObject().put("id", profile.id()).put("uri", profile.uri())
                        .put("host", profile.host()).put("port", profile.port()));
            }
        } catch (JSONException invalidData) {
            throw new IllegalStateException("Не удалось сохранить прокси", invalidData);
        }
        var edit = preferences.edit().remove("uri").putString("proxy_selected", selected)
                .putString("proxy_profiles", SecretStore.seal("proxy_profiles", data.toString()));
        if (profiles.isEmpty()) edit.putBoolean("multi_hop", false);
        edit.apply();
    }
}
