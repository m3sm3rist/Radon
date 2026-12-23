package app.radon;

public final class RadonVpnNetworkCheck {
    public static void main(String[] args) {
        check("masque", "2606:4700::1", false);
        check("masque-h2", "2606:4700::1", false);
        check("masque", null, false);
        check("wg", null, false);
        check("awg", "2606:4700::1", true);
        check("wg", "2606:4700::1", true);
    }

    private static void check(String transport, String input, boolean live) {
        var plan = RadonVpnNetwork.of(transport, input);
        if (plan.tunIPv6().isEmpty() || live != plan.hasIPv6()) throw new AssertionError(transport);
        if (live && !(plan.tunnelIPv6().equals(input) && plan.tunIPv6().equals(input))) {
            throw new AssertionError("Live IPv6 changed: " + transport);
        }
        if (!live && (!plan.tunnelIPv6().isEmpty() || !plan.tunIPv6().startsWith("fd"))) {
            throw new AssertionError("IPv4-only sessions must capture IPv6 without routing it: " + transport);
        }
    }
}
