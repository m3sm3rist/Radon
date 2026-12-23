package app.radon;

/** Keeps a capture-only IPv6 address out of the live route settings. */
record RadonVpnNetwork(String tunnelIPv6, String tunIPv6) {
    private static final String CAPTURE_ONLY = "fd71:6164:6f6e::1";

    static RadonVpnNetwork of(String protocol, String warpIPv6) {
        String ipv6 = warpIPv6 == null ? "" : warpIPv6.trim();
        if ("masque".equals(protocol) || "masque-h2".equals(protocol)) ipv6 = "";
        return new RadonVpnNetwork(ipv6, ipv6.isEmpty() ? CAPTURE_ONLY : ipv6);
    }

    boolean hasIPv6() { return !tunnelIPv6.isEmpty(); }
}
