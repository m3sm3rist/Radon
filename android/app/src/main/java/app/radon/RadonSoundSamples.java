package app.radon;

/** PCM synthesis shared by the Android player and CPU-only regression checks. */
final class RadonSoundSamples {
    static final int RATE = 44100;
    private RadonSoundSamples() { }
    static final short[] GEIGER = geiger();
    static final short[] SOS = sos();

    private static short pcm(double n) {
        return (short) Math.round(Math.min(0.98, Math.max(-0.98, n)) * Short.MAX_VALUE);
    }

    private static short[] geiger() {
        short[] out = new short[(int) (0.74 * RATE)];
        double[] when = {.015, .072, .118, .195, .248, .325, .435, .575};
        double[] strength = {.24, .19, .27, .22, .17, .26, .21, .18};
        double[] pitch = {1, 1.12, .94, 1.08, 1.18, .97, 1.05, .92};
        for (int k = 0; k < when.length; k++) {
            int start = (int) (when[k] * RATE);
            for (int i = 0; i < .008 * RATE; i++) {
                double t = i / (double) RATE;
                double envelope = Math.min(1, t / .00035) * Math.exp(-t / .00125);
                double wave = .68 * Math.sin(2 * Math.PI * 1580 * pitch[k] * t)
                            + .32 * Math.sin(2 * Math.PI * 2420 * pitch[k] * t);
                out[start + i] = pcm(strength[k] * envelope * wave);
            }
        }
        return out;
    }

    private static short[] sos() {
        double dot = .062, dash = 3 * dot, gap = .055, letterGap = .125, ramp = .010;
        short[] out = new short[(int) ((.020 + 6 * dot + 3 * dash + 6 * gap + 2 * letterGap + .060) * RATE)];
        double when = .020;
        for (int letter = 0; letter < 3; letter++) {
            double duration = letter == 1 ? dash : dot;
            for (int mark = 0; mark < 3; mark++) {
                int start = (int) (when * RATE), length = (int) (duration * RATE);
                for (int i = 0; i < length; i++) {
                    double t = i / (double) RATE;
                    double fraction = Math.min(1, Math.min(t, duration - t) / ramp);
                    double envelope = .5 * (1 - Math.cos(Math.PI * fraction));
                    double tone = .88 * Math.sin(2 * Math.PI * 660 * t) + .12 * Math.sin(2 * Math.PI * 1320 * t);
                    out[start + i] = pcm(.15 * envelope * tone);
                }
                when += duration + (mark < 2 ? gap : 0);
            }
            when += letterGap;
        }
        return out;
    }
}
