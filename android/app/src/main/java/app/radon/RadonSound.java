package app.radon;

import android.app.NotificationManager;
import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTrack;
import android.os.Handler;
import android.os.Looper;

/** One quiet cue per VPN state transition. Call only from the current session's event path. */
final class RadonSound {
    private enum State { IDLE, CONNECTING, CONNECTED, FAILED }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AudioManager audio;
    private final NotificationManager notifications;
    private State state = State.IDLE;
    private AudioTrack active;
    private boolean enabled;

    RadonSound(Context context, boolean enabled) {
        audio = (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
        notifications = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        this.enabled = enabled;
    }

    void setEnabled(boolean value) {
        main.post(() -> {
            enabled = value;
            if (!enabled) release();
        });
    }

    void connecting() { main.post(() -> { release(); state = State.CONNECTING; }); }

    void connected() {
        main.post(() -> {
            if (state != State.CONNECTING) return;
            state = State.CONNECTED;
            if (mayPlay()) play(RadonSoundSamples.GEIGER);
        });
    }

    void failed() {
        main.post(() -> {
            if (state != State.CONNECTING && state != State.CONNECTED) return;
            state = State.FAILED;
            if (mayPlay()) play(RadonSoundSamples.SOS);
            else release();
        });
    }

    void stopped() { main.post(() -> { state = State.IDLE; release(); }); }

    private boolean mayPlay() {
        return enabled && audio != null && audio.getRingerMode() == AudioManager.RINGER_MODE_NORMAL &&
                notifications != null && notifications.getCurrentInterruptionFilter()
                        == NotificationManager.INTERRUPTION_FILTER_ALL;
    }

    private void play(short[] samples) {
        release();
        try {
            active = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_ASSISTANCE_SONIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
                    .setAudioFormat(new AudioFormat.Builder().setSampleRate(RadonSoundSamples.RATE)
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
                    .setTransferMode(AudioTrack.MODE_STATIC)
                    .setBufferSizeInBytes(samples.length * 2).build();
            if (active.write(samples, 0, samples.length) != samples.length ||
                    active.getState() != AudioTrack.STATE_INITIALIZED) {
                release();
                return;
            }
            active.setVolume(0.55f);
            AudioTrack playing = active;
            playing.play();
            main.postDelayed(() -> { if (active == playing) release(); }, samples.length * 1000L / RadonSoundSamples.RATE + 250);
        } catch (RuntimeException unavailable) {
            release(); // Audio must never affect VPN state or failure handling.
        }
    }

    private void release() {
        AudioTrack track = active;
        active = null;
        if (track == null) return;
        try { track.stop(); } catch (RuntimeException ignored) { }
        try { track.release(); } catch (RuntimeException ignored) { }
    }

}
