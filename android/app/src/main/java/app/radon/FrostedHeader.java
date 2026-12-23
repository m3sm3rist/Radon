package app.radon;

import android.annotation.TargetApi;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Rect;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.RenderEffect;
import android.graphics.RenderNode;
import android.graphics.Shader;
import android.os.Build;
import android.view.View;
import android.widget.ScrollView;

final class FrostedHeader extends View {
    private final Paint tint = new Paint();
    private final Paint separator = new Paint();
    private final float density;
    private final BackdropBlur blur;
    private final RasterBlur raster = new RasterBlur();
    private final int[] headerPosition = new int[2];
    private final int[] sourcePosition = new int[2];
    private View background;
    private ScrollView scroll;
    private boolean dirty = true;

    FrostedHeader(Context context) {
        super(context);
        density = getResources().getDisplayMetrics().density;
        blur = Build.VERSION.SDK_INT >= 31 ? new BackdropBlur(density) : null;
        separator.setColor(0x38cbdcda);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    void behind(View background, ScrollView scroll) {
        this.background = background;
        this.scroll = scroll;
        refreshBackdrop();
    }

    void refreshBackdrop() {
        dirty = true;
        postInvalidateOnAnimation();
    }

    @Override protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
        dirty = true;
        if (height > 0) tint.setShader(new LinearGradient(0, 0, 0, height,
                0xba172122, 0x99161d1e,
                Shader.TileMode.CLAMP));
    }

    @Override protected void onDraw(Canvas canvas) {
        if (background != null && scroll != null && getWidth() > 0 && getHeight() > 0) {
            if (dirty) {
                getLocationInWindow(headerPosition);
                scroll.getLocationInWindow(sourcePosition);
            }
            int x = sourcePosition[0] - headerPosition[0], y = sourcePosition[1] - headerPosition[1];
            int clip = canvas.save();
            canvas.clipRect(0, 0, getWidth(), getHeight());
            if (Build.VERSION.SDK_INT >= 31 && blur != null && canvas.isHardwareAccelerated()) {
                blur.draw(canvas, background, scroll, getWidth(), getHeight(), x, y, dirty);
            } else {
                raster.draw(canvas, background, scroll, getWidth(), getHeight() + Math.round(22 * density), x, y, dirty);
            }
            canvas.restoreToCount(clip);
            dirty = false;
        }
        canvas.drawRect(0, 0, getWidth(), getHeight(), tint);
        float line = Math.max(1, density / 2);
        canvas.drawRect(0, getHeight() - line, getWidth(), getHeight(), separator);
    }

    private static void drawSources(Canvas canvas, View background, ScrollView source, int x, int y) {
        background.draw(canvas);
        View content = source.getChildAt(0);
        if (content == null) return;
        int save = canvas.save();
        canvas.clipRect(x, y, x + source.getWidth(), y + source.getHeight());
        int viewportHeight = source.getHeight() - source.getPaddingTop() - source.getPaddingBottom();
        int scrollY = Math.max(0, Math.min(source.getScrollY(), content.getHeight() - viewportHeight));
        canvas.translate(x + content.getLeft() - source.getScrollX(), y + content.getTop() - scrollY);
        // Drawing ScrollView itself also draws its EdgeEffect and advances the stretch animation.
        content.draw(canvas);
        canvas.restoreToCount(save);
    }

    private static final class RasterBlur {
        private final Paint filtered = new Paint(Paint.FILTER_BITMAP_FLAG);
        private final Rect output = new Rect();
        private Bitmap bitmap;
        private Canvas recording;
        private int[] pixels, scratch;

        void draw(Canvas destination, View background, ScrollView source, int width, int height, int x, int y, boolean dirty) {
            int sampleWidth = Math.max(1, width / 6), sampleHeight = Math.max(1, height / 6);
            if (bitmap == null || bitmap.getWidth() != sampleWidth || bitmap.getHeight() != sampleHeight) {
                bitmap = Bitmap.createBitmap(sampleWidth, sampleHeight, Bitmap.Config.ARGB_8888);
                recording = new Canvas(bitmap);
                pixels = new int[sampleWidth * sampleHeight];
                scratch = new int[pixels.length];
                dirty = true;
            }
            if (dirty) {
                recording.save();
                recording.scale((float) sampleWidth / width, (float) sampleHeight / height);
                drawSources(recording, background, source, x, y);
                recording.restore();
                bitmap.getPixels(pixels, 0, sampleWidth, 0, 0, sampleWidth, sampleHeight);
                blurPass(pixels, scratch, sampleHeight, sampleWidth, sampleWidth, 1);
                blurPass(scratch, pixels, sampleWidth, sampleHeight, 1, sampleWidth);
                blurPass(pixels, scratch, sampleHeight, sampleWidth, sampleWidth, 1);
                blurPass(scratch, pixels, sampleWidth, sampleHeight, 1, sampleWidth);
                bitmap.setPixels(pixels, 0, sampleWidth, 0, 0, sampleWidth, sampleHeight);
            }
            output.set(0, 0, width, height);
            destination.drawBitmap(bitmap, null, output, filtered);
        }

        private static void blurPass(int[] from, int[] to, int rows, int length, int rowStep, int step) {
            final int radius = 3;
            for (int row = 0; row < rows; row++) {
                int first = row * rowStep;
                int red = 0, green = 0, blue = 0;
                for (int i = -radius; i <= radius; i++) {
                    int pixel = from[first + Math.min(length - 1, Math.max(0, i)) * step];
                    red += pixel >>> 16 & 255;
                    green += pixel >>> 8 & 255;
                    blue += pixel & 255;
                }
                for (int i = 0; i < length; i++) {
                    to[first + i * step] = 0xff000000 | (red / 7 << 16) | (green / 7 << 8) | blue / 7;
                    int remove = from[first + Math.max(0, i - radius) * step];
                    int add = from[first + Math.min(length - 1, i + radius + 1) * step];
                    red += (add >>> 16 & 255) - (remove >>> 16 & 255);
                    green += (add >>> 8 & 255) - (remove >>> 8 & 255);
                    blue += (add & 255) - (remove & 255);
                }
            }
        }
    }

    @TargetApi(31)
    private static final class BackdropBlur {
        private final RenderNode node = new RenderNode("Radon header backdrop");
        private final int extra;

        BackdropBlur(float density) {
            extra = Math.round(26 * density);
            node.setRenderEffect(RenderEffect.createBlurEffect(17 * density, 17 * density, Shader.TileMode.CLAMP));
        }

        void draw(Canvas destination, View background, ScrollView source, int width, int height, int x, int y, boolean dirty) {
            if (dirty || !node.hasDisplayList()) {
                int recordHeight = height + extra;
                node.setPosition(0, 0, width, recordHeight);
                Canvas recording = node.beginRecording(width, recordHeight);
                try {
                    drawSources(recording, background, source, x, y);
                } finally {
                    node.endRecording();
                }
            }
            destination.drawRenderNode(node);
        }
    }
}
