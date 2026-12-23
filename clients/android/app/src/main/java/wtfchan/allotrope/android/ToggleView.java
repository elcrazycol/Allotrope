package wtfchan.allotrope.android;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

/** Minimal animated iOS-style switch (no AndroidX dependencies). */
public class ToggleView extends View {
    public interface Listener {
        void onToggle(boolean checked);
    }

    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean checked = false;
    private float anim = 0f;
    private ValueAnimator animator;
    private Listener listener;
    private final float density;

    public ToggleView(Context context) {
        this(context, null);
    }

    public ToggleView(Context context, AttributeSet attrs) {
        super(context, attrs);
        density = getResources().getDisplayMetrics().density;
        trackPaint.setColor(0xFF202938);
        thumbPaint.setColor(0xFFFFFFFF);
        setLayerType(LAYER_TYPE_SOFTWARE, null);
        setClickable(true);
        setFocusable(true);
        setContentDescription("VPN");
    }

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    public boolean isChecked() {
        return checked;
    }

    public void setChecked(boolean value) {
        if (checked == value) {
            return;
        }
        checked = value;
        animateTo(value ? 1f : 0f);
    }

    private void animateTo(float target) {
        if (animator != null) {
            animator.cancel();
        }
        animator = ValueAnimator.ofFloat(anim, target);
        animator.setDuration(180);
        animator.setInterpolator(new DecelerateInterpolator());
        animator.addUpdateListener(a -> {
            anim = (float) a.getAnimatedValue();
            invalidate();
        });
        animator.start();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int desiredW = Math.round(168 * density);
        int desiredH = Math.round(92 * density);
        setMeasuredDimension(
                resolveSize(desiredW, widthMeasureSpec),
                resolveSize(desiredH, heightMeasureSpec));
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        float trackW = 136 * density;
        float trackH = 68 * density;
        float left = (w - trackW) / 2f;
        float top = (h - trackH) / 2f;

        int blended = blend(0xFF202938, 0xFF4F8CFF, anim);
        trackPaint.setColor(blended);
        trackPaint.setShadowLayer(16 * density, 0, 6 * density, 0x40000000);
        canvas.drawRoundRect(left, top, left + trackW, top + trackH, trackH / 2f, trackH / 2f, trackPaint);

        float radius = trackH / 2f - 6 * density;
        float cx = left + trackH / 2f + anim * (trackW - trackH);
        thumbPaint.setColor(0xFFFFFFFF);
        thumbPaint.setShadowLayer(4 * density, 0, 2 * density, 0x33000000);
        canvas.drawCircle(cx, top + trackH / 2f, radius, thumbPaint);
    }

    private static int blend(int from, int to, float t) {
        t = Math.max(0f, Math.min(1f, t));
        int a = (int) (Color.alpha(from) + (Color.alpha(to) - Color.alpha(from)) * t);
        int r = (int) (Color.red(from) + (Color.red(to) - Color.red(from)) * t);
        int g = (int) (Color.green(from) + (Color.green(to) - Color.green(from)) * t);
        int b = (int) (Color.blue(from) + (Color.blue(to) - Color.blue(from)) * t);
        return Color.argb(a, r, g, b);
    }

    @Override
    public boolean onTouchEvent(android.view.MotionEvent event) {
        if (!isEnabled()) {
            return false;
        }
        switch (event.getActionMasked()) {
            case android.view.MotionEvent.ACTION_DOWN:
                setPressed(true);
                return true;
            case android.view.MotionEvent.ACTION_CANCEL:
                setPressed(false);
                return true;
            case android.view.MotionEvent.ACTION_UP:
                setPressed(false);
                if (event.getX() >= 0 && event.getX() <= getWidth()
                        && event.getY() >= 0 && event.getY() <= getHeight()) {
                    performClick();
                }
                return true;
            default:
                return super.onTouchEvent(event);
        }
    }

    @Override
    public boolean performClick() {
        super.performClick();
        performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        checked = !checked;
        animateTo(checked ? 1f : 0f);
        if (listener != null) {
            listener.onToggle(checked);
        }
        return true;
    }
}
