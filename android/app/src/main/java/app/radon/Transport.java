package app.radon;

enum Transport {
    WIREGUARD("wg", "WireGuard", "Стандартный UDP"),
    AMNEZIA("awg", "AmneziaWG", "WireGuard с обфускацией"),
    MASQUE("masque", "MASQUE", "CONNECT-IP через QUIC или HTTP/2");

    final String tag;
    final String label;
    final String detail;

    Transport(String tag, String label, String detail) {
        this.tag = tag;
        this.label = label;
        this.detail = detail;
    }

    static Transport parse(String tag) {
        for (var transport : values()) if (transport.tag.equals(tag)) return transport;
        return WIREGUARD;
    }
}
