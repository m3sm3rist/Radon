package app.radon;

import android.animation.ValueAnimator;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.PathInterpolator;
import android.widget.TextView;

final class RadonMotion {
    static final PathInterpolator EASE = new PathInterpolator(.2f, 0f, 0f, 1f);

    static float lerp(float from, float to, float fraction) { return from + (to - from) * fraction; }

    /** A property animator owned by the view, with one listener for its lifetime. */
    static final class Scalar {
        private final ValueAnimator animator = new ValueAnimator();
        private final Runnable changed;
        private float value;
        private float target;

        Scalar(float initial, Runnable changed) {
            value = target = initial;
            this.changed = changed;
            animator.setInterpolator(EASE);
            animator.addUpdateListener(frame -> {
                value = (float) frame.getAnimatedValue();
                changed.run();
            });
        }

        float value() { return value; }

        void moveTo(float next, long duration) {
            if (next == target) return;
            if (!ValueAnimator.areAnimatorsEnabled()) {
                snapTo(next);
                return;
            }
            animator.cancel();
            target = next;
            animator.setFloatValues(value, next);
            animator.setDuration(duration);
            animator.start();
        }

        void snapTo(float next) {
            animator.cancel();
            value = target = next;
            changed.run();
        }

        void finish() { snapTo(target); }
    }

    record Heading(Bitmap image, float left, float baseline, float textSize, int localBaseline, String title) {}

    static Heading captureHeading(ViewGroup host, TextView view, int topInset) {
        if (view == null || !ValueAnimator.areAnimatorsEnabled() || !view.isShown() || view.getAlpha() < .9f) return null;
        var visible = new Rect();
        int width = view.getWidth(), height = view.getHeight();
        if (!view.getLocalVisibleRect(visible) || visible.width() != width || visible.height() != height
                || width <= 0 || height <= 0 || (long) width * height > 400_000 || view.getLineCount() != 1) return null;
        int[] local = new int[2], origin = new int[2];
        view.getLocationInWindow(local);
        host.getLocationInWindow(origin);
        float y = local[1] - origin[1];
        if (y < topInset || y + height > host.getHeight()) return null;
        var image = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
        view.draw(new Canvas(image));
        return new Heading(image, local[0] - origin[0], y + view.getBaseline(), view.getTextSize(),
                view.getBaseline(), view.getText().toString());
    }

    static final class Page {
        private final ViewGroup host;
        private final ValueAnimator headingMotion = new ValueAnimator();
        private View entering;
        private TextView heading;
        private HeadingOverlay lift;

        Page(ViewGroup host) {
            this.host = host;
            headingMotion.setDuration(330);
            headingMotion.setInterpolator(EASE);
            headingMotion.addUpdateListener(frame -> {
                if (lift == null || heading == null) return;
                float fraction = (float) frame.getAnimatedValue();
                lift.fraction = fraction;
                lift.invalidateSelf();
                heading.setAlpha(handoff(fraction));
            });
            headingMotion.addListener(new android.animation.AnimatorListenerAdapter() {
                @Override public void onAnimationEnd(android.animation.Animator animation) { clearHeading(); }
            });
        }

        void enter(View page, TextView title, Heading source, int inset, float distance, boolean initial) {
            stop();
            if (!ValueAnimator.areAnimatorsEnabled()) return;
            if (source != null && title != null && source.title().contentEquals(title.getText())
                    && title.getLineCount() == 1) {
                startHeading(title, source, inset);
            }
            entering = page;
            page.setAlpha(initial ? .8f : .45f);
            page.setTranslationY(distance);
            page.animate().alpha(1f).translationY(0f).setDuration(250).setInterpolator(EASE)
                    .withEndAction(() -> { if (entering == page) entering = null; }).start();
        }

        private void startHeading(TextView title, Heading source, int inset) {
            int[] local = new int[2], origin = new int[2];
            title.getLocationInWindow(local);
            host.getLocationInWindow(origin);
            float baseline = local[1] - origin[1] + title.getBaseline();
            lift = new HeadingOverlay(source, local[0] - origin[0], baseline, title.getTextSize(), inset);
            lift.setBounds(0, 0, host.getWidth(), host.getHeight());
            host.getOverlay().add(lift);
            heading = title;
            title.setAlpha(0f);
            headingMotion.setFloatValues(0f, 1f);
            headingMotion.start();
        }

        void stop() {
            if (entering != null) {
                entering.animate().withEndAction(null).cancel();
                entering.setAlpha(1f);
                entering.setTranslationY(0f);
                entering = null;
            }
            headingMotion.cancel();
            clearHeading();
        }

        private void clearHeading() {
            if (lift != null) host.getOverlay().remove(lift);
            if (heading != null) heading.setAlpha(1f);
            lift = null;
            heading = null;
        }
    }

    private static float handoff(float fraction) { return Math.max(0f, (fraction - .65f) / .35f); }

    private static final class HeadingOverlay extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
        private final Heading source;
        private final float endX, endBaseline, endScale;
        private final int inset;
        private float fraction;

        HeadingOverlay(Heading source, float x, float baseline, float size, int inset) {
            this.source = source;
            endX = x;
            endBaseline = baseline;
            endScale = size / source.textSize();
            this.inset = inset;
        }

        @Override public void draw(Canvas canvas) {
            float scale = lerp(1, endScale, fraction);
            float x = lerp(source.left(), endX, fraction);
            float y = lerp(source.baseline(), endBaseline, fraction) - source.localBaseline() * scale;
            canvas.save();
            canvas.clipRect(0, inset, getBounds().width(), getBounds().height());
            canvas.translate(x, y);
            canvas.scale(scale, scale);
            paint.setAlpha(Math.round(255f * (1f - handoff(fraction))));
            canvas.drawBitmap(source.image(), 0, 0, paint);
            canvas.restore();
        }

        @Override public void setAlpha(int alpha) {}
        @Override public void setColorFilter(ColorFilter filter) {}
        @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
}
