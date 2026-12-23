package app.radon;

/** CPU-only check; does not create an AudioTrack. */
public final class RadonSamplesCheck {
    public static void main(String[] args) {
        check(RadonSoundSamples.GEIGER, 32634, 8);
        check(RadonSoundSamples.SOS, 70119, 9);
    }

    private static void check(short[] samples, int length, int bursts) {
        if (Math.abs(samples.length - length) > 3) throw new AssertionError("Unexpected duration: " + samples.length);
        int last = -1, observed = 0, peak = 0;
        for (int i = 0; i < samples.length; i++) {
            int amplitude = Math.abs((int) samples[i]);
            peak = Math.max(peak, amplitude);
            if (amplitude > 20) {
                if (last < 0 || i - last > 500) observed++;
                last = i;
            }
        }
        if (observed != bursts || peak < 500 || peak > 8192) {
            throw new AssertionError("Unexpected envelope: " + observed + " bursts, peak " + peak);
        }
    }
}
