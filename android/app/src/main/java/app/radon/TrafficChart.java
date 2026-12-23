package app.radon;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Shader;
import android.text.format.Formatter;
import android.view.View;

import java.util.ArrayDeque;
import java.util.List;

final class TrafficChart extends View {
    static final int UPLOAD = 0xff8bcfdf;
    private static final int DOWNLOAD = 0xff87ef9b;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path line = new Path();
    private final Path fill = new Path();
    private final float density;
    private List<RadonSession.TrafficSample> samples = List.of();
    private long topRate = 1024;
    private String scale = "";
    private Shader incomingFill;
    private Shader outgoingFill;

    TrafficChart(Context context) {
        super(context);
        density = getResources().getDisplayMetrics().density;
    }

    void update(ArrayDeque<RadonSession.TrafficSample> values) {
        samples = List.copyOf(values);
        long peak = 1024;
        for (var sample : samples) peak = Math.max(peak, Math.max(sample.download(), sample.upload()));
        topRate = peak + peak / 5;
        scale = Formatter.formatShortFileSize(getContext(), topRate) + "/с";
        var latest = samples.isEmpty() ? new RadonSession.TrafficSample(0, 0) : samples.get(samples.size() - 1);
        setContentDescription("Скорость. Получение " + Formatter.formatShortFileSize(getContext(), latest.download())
                + "/с. Отправка " + Formatter.formatShortFileSize(getContext(), latest.upload()) + "/с.");
        invalidate();
    }

    @Override protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
        float top = density * 25;
        float bottom = height - density * 3;
        if (bottom <= top) return;
        incomingFill = gradient(DOWNLOAD, top, bottom);
        outgoingFill = gradient(UPLOAD, top, bottom);
    }

    private static Shader gradient(int color, float top, float bottom) {
        return new LinearGradient(0, top, 0, bottom,
                0x5e000000 | (color & 0xffffff), color & 0xffffff, Shader.TileMode.CLAMP);
    }

    @Override protected void onDraw(Canvas canvas) {
        float inset = density * 3;
        float top = density * 25;
        float bottom = getHeight() - inset;
        float right = getWidth() - inset;
        if (bottom <= top || right <= inset) return;
        paint.setShader(null);
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0xffaeb9ba);
        paint.setTextSize(11 * density);
        canvas.drawText(scale, inset, 14 * density, paint);
        paint.setColor(0xff394043);
        paint.setStrokeWidth(density * .65f);
        for (int i = 0; i < 4; i++) {
            float y = top + (bottom - top) * i / 3;
            canvas.drawLine(inset, y, right, y, paint);
        }
        for (int i = 0; i <= 6; i++) {
            float x = inset + (right - inset) * i / 6;
            canvas.drawLine(x, top, x, bottom, paint);
        }
        drawSeries(canvas, inset, right, top, bottom, DOWNLOAD, true);
        drawSeries(canvas, inset, right, top, bottom, UPLOAD, false);
    }

    private void drawSeries(Canvas canvas, float left, float right, float top, float bottom,
                            int color, boolean download) {
        if (samples.isEmpty()) return;
        line.reset();
        float stride = (right - left) / 59;
        float start = right - (samples.size() - 1) * stride;
        float x = start, y = bottom;
        for (int i = 0; i < samples.size(); i++) {
            var sample = samples.get(i);
            double rate = download ? sample.download() : sample.upload();
            float nextX = start + i * stride;
            float nextY = bottom - (float) ((bottom - top) * rate / topRate);
            if (i == 0) line.moveTo(nextX, nextY);
            else {
                float mid = (x + nextX) / 2f;
                line.cubicTo(mid, y, mid, nextY, nextX, nextY);
            }
            x = nextX;
            y = nextY;
        }
        fill.set(line);
        fill.lineTo(x, bottom);
        fill.lineTo(start, bottom);
        fill.close();
        paint.setShader(download ? incomingFill : outgoingFill);
        paint.setStyle(Paint.Style.FILL);
        canvas.drawPath(fill, paint);
        paint.setShader(null);
        paint.setColor(color);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(2 * density);
        paint.setStrokeCap(Paint.Cap.ROUND);
        canvas.drawPath(line, paint);
        paint.setStyle(Paint.Style.FILL);
        canvas.drawCircle(x, y, 2.5f * density, paint);
    }
}
