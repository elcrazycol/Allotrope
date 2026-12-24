package wtfchan.allotrope.android;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

/** Compact iOS-style switch used in settings rows. */
public class MiniSwitch extends View {
    public interface Listener {
        void onChanged(boolean checked);
    }

    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean checked = false;
    private float anim = 0f;
    private ValueAnimator animator;
    private Listener listener;
    private final float density;

    public MiniSwitch(Context context) {
        super(context);
        density = getResources().getDisplayMetrics().density;
        trackPaint.setColor(0xFF1E293B);
        thumbPaint.setColor(0xFFFFFFFF);
        setClickable(true);
        setFocusable(true);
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
        if (animator != null) {
            animator.cancel();
        }
        anim = value ? 1f : 0f;
        invalidate();
    }

    public void toggle() {
        checked = !checked;
        if (animator != null) {
            animator.cancel();
        }
        animator = ValueAnimator.ofFloat(anim, checked ? 1f : 0f);
        animator.setDuration(150);
        animator.setInterpolator(new DecelerateInterpolator());
        animator.addUpdateListener(a -> {
            anim = (float) a.getAnimatedValue();
            invalidate();
        });
        animator.start();
        if (listener != null) {
            listener.onChanged(checked);
        }
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        setMeasuredDimension(
                resolveSize(Math.round(44 * density), widthMeasureSpec),
                resolveSize(Math.round(30 * density), heightMeasureSpec));
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        float trackW = 42 * density;
        float trackH = 24 * density;
        float left = (w - trackW) / 2f;
        float top = (h - trackH) / 2f;
        trackPaint.setColor(blend(0xFF1E293B, 0xFF4F8CFF, anim));
        canvas.drawRoundRect(left, top, left + trackW, top + trackH, trackH / 2f, trackH / 2f, trackPaint);
        float radius = trackH / 2f - 3 * density;
        float cx = left + trackH / 2f + anim * (trackW - trackH);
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
        toggle();
        return true;
    }
}
