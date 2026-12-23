package app.radon;
import java.net.*;
final class AddressPolicy {
    static boolean profile(InetAddress a) {
        return !a.isAnyLocalAddress() && !a.isLoopbackAddress() && !a.isLinkLocalAddress() && !a.isMulticastAddress()
            && (a instanceof Inet6Address || ((a.getAddress()[0]&255)>0 && (a.getAddress()[0]&255)<224));
    }
    static boolean external(InetAddress a) {
        if (!profile(a) || a.isSiteLocalAddress()) return false;
        byte[] b = a.getAddress(); int x=b[0]&255, y=b[1]&255, z=b[2]&255;
        if (a instanceof Inet6Address) return (x & 224)==32 && !(x==32 && ((y==1 && z==13 && (b[3]&255)==184) || y==2));
        return !(x==100 && y>=64 && y<128 || x==198 && (y==18 || y==19 || y==51 && z==100)
            || x==192 && (y==0 && (z==0 || z==2) || y==88 && z==99) || x==203 && y==0 && z==113);
    }
}
