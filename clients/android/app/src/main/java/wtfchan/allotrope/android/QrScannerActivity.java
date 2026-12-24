package wtfchan.allotrope.android;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Size;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Camera2 + ZXing QR scanner for subscription keys (no Play Services). */
public class QrScannerActivity extends Activity {
    public static final String EXTRA_TEXT = "text";
    private static final int REQ_CAMERA = 2101;

    private static final int COLOR_BG = 0xFF0B0F14;
    private static final int COLOR_TEXT = 0xFFF2F5F9;
    private static final int COLOR_SECONDARY = 0xFF8A94A6;
    private static final int COLOR_ACCENT = 0xFF4F8CFF;

    private TextureView textureView;
    private TextView hintView;
    private TextView torchButton;
    private TextView cancelButton;

    private CameraManager cameraManager;
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private Surface previewSurface;
    private Size previewSize;
    private String cameraId;
    private int sensorOrientation = 90;
    private boolean frontCamera = false;
    private boolean torchOn = false;
    private boolean decoded = false;
    private boolean opening = false;

    private HandlerThread backgroundThread;
    private Handler backgroundHandler;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService decodeExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean decodeBusy = new AtomicBoolean(false);
    private volatile long lastDecodeAt = 0;

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(COLOR_BG);
        getWindow().setNavigationBarColor(COLOR_BG);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COLOR_BG);
        root.setFitsSystemWindows(true);

        textureView = new TextureView(this);
        textureView.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
            @Override
            public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                startCameraIfPermitted();
            }

            @Override
            public void onSurfaceTextureSizeChanged(SurfaceTexture surface, int width, int height) {
                configureTransform(width, height);
            }

            @Override
            public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                return true;
            }

            @Override
            public void onSurfaceTextureUpdated(SurfaceTexture surface) {
            }
        });
        root.addView(textureView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        LinearLayout overlay = new LinearLayout(this);
        overlay.setOrientation(LinearLayout.VERTICAL);
        overlay.setGravity(Gravity.CENTER_HORIZONTAL);
        overlay.setPadding(dp(24), dp(54), dp(24), dp(32));

        hintView = new TextView(this);
        hintView.setText("Наведи камеру на QR-код подписки");
        hintView.setTextColor(COLOR_TEXT);
        hintView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        hintView.setGravity(Gravity.CENTER);
        hintView.setPadding(dp(16), dp(10), dp(16), dp(10));
        overlay.addView(hintView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        View spacer = new View(this);
        overlay.addView(spacer, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setGravity(Gravity.CENTER_VERTICAL);

        cancelButton = new TextView(this);
        cancelButton.setText("Отмена");
        cancelButton.setTextColor(COLOR_SECONDARY);
        cancelButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        cancelButton.setGravity(Gravity.CENTER);
        cancelButton.setPadding(dp(22), dp(14), dp(22), dp(14));
        cancelButton.setClickable(true);
        cancelButton.setFocusable(true);
        cancelButton.setOnClickListener(v -> finish());
        buttons.addView(cancelButton);

        torchButton = new TextView(this);
        torchButton.setText("Фонарик");
        torchButton.setTextColor(COLOR_ACCENT);
        torchButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        torchButton.setGravity(Gravity.CENTER);
        torchButton.setPadding(dp(22), dp(14), dp(22), dp(14));
        torchButton.setClickable(true);
        torchButton.setFocusable(true);
        torchButton.setOnClickListener(v -> toggleTorch());
        buttons.addView(torchButton);

        overlay.addView(buttons, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(overlay, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        setContentView(root);
    }

    private boolean hasCameraPermission() {
        return checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
    }

    private void startCameraIfPermitted() {
        if (decoded || cameraDevice != null || opening) {
            return;
        }
        if (!hasCameraPermission()) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
            return;
        }
        openCamera();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQ_CAMERA) {
            return;
        }
        if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            startCameraIfPermitted();
        } else {
            hintView.setText("Нужно разрешение на камеру");
        }
    }

    private void openCamera() {
        if (opening || cameraDevice != null) {
            return;
        }
        try {
            cameraManager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            if (cameraManager == null) {
                hintView.setText("Камера недоступна");
                return;
            }
            CameraCharacteristics chosen = null;
            String chosenId = null;
            boolean chosenFront = false;
            for (String id : cameraManager.getCameraIdList()) {
                CameraCharacteristics c = cameraManager.getCameraCharacteristics(id);
                Integer facing = c.get(CameraCharacteristics.LENS_FACING);
                if (chosen == null) {
                    chosen = c;
                    chosenId = id;
                    chosenFront = facing != null && facing == CameraCharacteristics.LENS_FACING_FRONT;
                }
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    chosen = c;
                    chosenId = id;
                    chosenFront = false;
                    break;
                }
            }
            if (chosen == null || chosenId == null) {
                hintView.setText("Камера не найдена");
                return;
            }
            cameraId = chosenId;
            frontCamera = chosenFront;
            Integer orientation = chosen.get(CameraCharacteristics.SENSOR_ORIENTATION);
            sensorOrientation = orientation == null ? 90 : orientation;

            StreamConfigurationMap map =
                    chosen.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map == null) {
                hintView.setText("Камера недоступна");
                return;
            }
            Size[] previewSizes = map.getOutputSizes(SurfaceTexture.class);
            Size[] yuvSizes = map.getOutputSizes(ImageFormatCompat.YUV_420_888);
            if (previewSizes == null || previewSizes.length == 0
                    || yuvSizes == null || yuvSizes.length == 0) {
                hintView.setText("Камера недоступна");
                return;
            }
            previewSize = chooseSize(previewSizes);
            Size imageSize = chooseSize(yuvSizes);

            if (backgroundThread == null) {
                backgroundThread = new HandlerThread("atp-qr-camera");
                backgroundThread.start();
                backgroundHandler = new Handler(backgroundThread.getLooper());
            }

            imageReader = ImageReader.newInstance(
                    imageSize.getWidth(), imageSize.getHeight(), ImageFormatCompat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(this::onImageAvailable, backgroundHandler);

            opening = true;
            cameraManager.openCamera(chosenId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    opening = false;
                    cameraDevice = camera;
                    startPreview();
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    opening = false;
                    camera.close();
                    cameraDevice = null;
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    opening = false;
                    camera.close();
                    cameraDevice = null;
                    mainHandler.post(() -> hintView.setText("Ошибка камеры"));
                }
            }, backgroundHandler);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            opening = false;
            hintView.setText("Не удалось открыть камеру");
        }
    }

    private static final class ImageFormatCompat {
        static final int YUV_420_888 = android.graphics.ImageFormat.YUV_420_888;
    }

    private Size chooseSize(Size[] sizes) {
        long target = 1280L * 720L;
        Size best = null;
        long bestDiff = Long.MAX_VALUE;
        for (Size size : sizes) {
            int w = size.getWidth();
            int h = size.getHeight();
            if (w < 640 || h < 480 || w > 1920 || h > 1920) {
                continue;
            }
            long area = (long) w * h;
            long diff = Math.abs(area - target);
            if (diff < bestDiff) {
                bestDiff = diff;
                best = size;
            }
        }
        return best != null ? best : sizes[0];
    }

    private void startPreview() {
        final CameraDevice camera = cameraDevice;
        if (camera == null || previewSize == null || imageReader == null) {
            return;
        }
        SurfaceTexture texture = textureView.getSurfaceTexture();
        if (texture == null) {
            return;
        }
        texture.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
        if (previewSurface != null) {
            previewSurface.release();
        }
        previewSurface = new Surface(texture);
        try {
            final CaptureRequest.Builder builder =
                    camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            builder.addTarget(previewSurface);
            builder.addTarget(imageReader.getSurface());
            builder.set(CaptureRequest.CONTROL_AF_MODE,
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            builder.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON);
            builder.set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO);

            List<Surface> surfaces = new ArrayList<>();
            surfaces.add(previewSurface);
            surfaces.add(imageReader.getSurface());
            camera.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession session) {
                    if (cameraDevice == null) {
                        return;
                    }
                    captureSession = session;
                    try {
                        session.setRepeatingRequest(builder.build(), null, backgroundHandler);
                        mainHandler.post(() -> configureTransform(
                                textureView.getWidth(), textureView.getHeight()));
                    } catch (CameraAccessException | IllegalStateException ignored) {
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession session) {
                    mainHandler.post(() -> hintView.setText("Не удалось запустить камеру"));
                }
            }, backgroundHandler);
        } catch (CameraAccessException | IllegalStateException e) {
            hintView.setText("Не удалось запустить камеру");
        }
    }

    private int displayRotationDegrees() {
        switch (getWindowManager().getDefaultDisplay().getRotation()) {
            case Surface.ROTATION_90:
                return 90;
            case Surface.ROTATION_180:
                return 180;
            case Surface.ROTATION_270:
                return 270;
            default:
                return 0;
        }
    }

    /** Upright orientation for YUV frames (back camera: sensor - display). */
    private int frameRotationDegrees() {
        int display = displayRotationDegrees();
        return frontCamera
                ? (sensorOrientation + display) % 360
                : (sensorOrientation - display + 360) % 360;
    }

    private void configureTransform(int viewWidth, int viewHeight) {
        if (textureView == null || previewSize == null || viewWidth == 0 || viewHeight == 0) {
            return;
        }
        // Standard Camera2 TextureView transform: SurfaceTexture already carries
        // the camera sensor transform, so only compensate for display rotation.
        int rotation = getWindowManager().getDefaultDisplay().getRotation();
        Matrix matrix = new Matrix();
        android.graphics.RectF viewRect = new android.graphics.RectF(0, 0, viewWidth, viewHeight);
        float centerX = viewRect.centerX();
        float centerY = viewRect.centerY();
        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            android.graphics.RectF bufferRect = new android.graphics.RectF(
                    0, 0, previewSize.getHeight(), previewSize.getWidth());
            bufferRect.offset(centerX - bufferRect.centerX(), centerY - bufferRect.centerY());
            matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL);
            float scale = Math.max(
                    (float) viewHeight / previewSize.getHeight(),
                    (float) viewWidth / previewSize.getWidth());
            matrix.postScale(scale, scale, centerX, centerY);
            matrix.postRotate(90 * (rotation - 2), centerX, centerY);
        } else if (rotation == Surface.ROTATION_180) {
            matrix.postRotate(180, centerX, centerY);
        }
        textureView.setTransform(matrix);
    }

    private byte[] rotateLuma(byte[] data, int width, int height, int degrees) {
        degrees = ((degrees % 360) + 360) % 360;
        if (degrees == 0) {
            return data;
        }
        byte[] out = new byte[width * height];
        if (degrees == 90) {
            // 90° clockwise: (x, y) -> (height - 1 - y, x)
            for (int y = 0; y < height; y++) {
                int srcRow = y * width;
                for (int x = 0; x < width; x++) {
                    out[x * height + (height - 1 - y)] = data[srcRow + x];
                }
            }
        } else if (degrees == 180) {
            for (int i = 0; i < data.length; i++) {
                out[data.length - 1 - i] = data[i];
            }
        } else {
            // 270° clockwise: (x, y) -> (y, width - 1 - x)
            for (int y = 0; y < height; y++) {
                int srcRow = y * width;
                for (int x = 0; x < width; x++) {
                    out[(width - 1 - x) * height + y] = data[srcRow + x];
                }
            }
        }
        return out;
    }

    private void onImageAvailable(ImageReader reader) {
        Image image;
        try {
            image = reader.acquireLatestImage();
        } catch (IllegalStateException e) {
            return;
        }
        if (image == null) {
            return;
        }
        try {
            if (decoded) {
                return;
            }
            long now = SystemClock.elapsedRealtime();
            if (now - lastDecodeAt < 140 || !decodeBusy.compareAndSet(false, true)) {
                return;
            }
            lastDecodeAt = now;
            int width = image.getWidth();
            int height = image.getHeight();
            byte[] frame = copyLuma(image, width, height);
            if (frame == null) {
                decodeBusy.set(false);
                return;
            }
            decodeExecutor.execute(() -> decodeFrame(frame, width, height));
        } finally {
            image.close();
        }
    }

    private byte[] copyLuma(Image image, int width, int height) {
        Image.Plane plane = image.getPlanes()[0];
        ByteBuffer buffer = plane.getBuffer();
        int rowStride = plane.getRowStride();
        int pixelStride = plane.getPixelStride();
        byte[] data = new byte[width * height];
        try {
            ByteBuffer buf = buffer.duplicate();
            if (pixelStride == 1) {
                for (int row = 0; row < height; row++) {
                    buf.position(row * rowStride);
                    buf.get(data, row * width, width);
                }
            } else {
                for (int row = 0; row < height; row++) {
                    int rowOffset = row * rowStride;
                    int dst = row * width;
                    for (int col = 0; col < width; col++) {
                        data[dst + col] = buf.get(rowOffset + col * pixelStride);
                    }
                }
            }
            return data;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Result decodeLuma(byte[] data, int width, int height) {
        try {
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    data, width, height, 0, 0, width, height, false);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
            hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
            hints.put(DecodeHintType.POSSIBLE_FORMATS, EnumSet.of(BarcodeFormat.QR_CODE));
            return new MultiFormatReader().decode(bitmap, hints);
        } catch (NotFoundException | RuntimeException ignored) {
            return null;
        }
    }

    private void decodeFrame(byte[] data, int width, int height) {
        try {
            if (decoded) {
                return;
            }
            int rotation = frameRotationDegrees();
            Result result = null;
            if (rotation == 0) {
                result = decodeLuma(data, width, height);
            } else {
                byte[] upright = rotateLuma(data, width, height, rotation);
                int newWidth = height;
                int newHeight = width;
                result = decodeLuma(upright, newWidth, newHeight);
                if (result == null) {
                    // ZXing can often detect rotated patterns; keep raw as fallback.
                    result = decodeLuma(data, width, height);
                }
            }
            if (result != null && result.getText() != null
                    && !result.getText().trim().isEmpty()) {
                final String text = result.getText().trim();
                mainHandler.post(() -> onDecoded(text));
            }
        } finally {
            decodeBusy.set(false);
        }
    }

    private void onDecoded(String text) {
        if (decoded || isFinishing()) {
            return;
        }
        decoded = true;
        textureView.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        Intent out = new Intent();
        out.putExtra(EXTRA_TEXT, text);
        setResult(RESULT_OK, out);
        finish();
    }

    private void toggleTorch() {
        if (cameraManager == null || cameraId == null) {
            return;
        }
        try {
            torchOn = !torchOn;
            cameraManager.setTorchMode(cameraId, torchOn);
            torchButton.setText(torchOn ? "Фонарик вкл" : "Фонарик");
            torchButton.setTextColor(torchOn ? COLOR_TEXT : COLOR_ACCENT);
        } catch (CameraAccessException | RuntimeException e) {
            torchOn = false;
            torchButton.setText("Фонарик");
        }
    }

    private void closeCamera() {
        if (captureSession != null) {
            try {
                captureSession.close();
            } catch (RuntimeException ignored) {
            }
            captureSession = null;
        }
        if (cameraDevice != null) {
            try {
                cameraDevice.close();
            } catch (RuntimeException ignored) {
            }
            cameraDevice = null;
        }
        if (imageReader != null) {
            try {
                imageReader.close();
            } catch (RuntimeException ignored) {
            }
            imageReader = null;
        }
        if (previewSurface != null) {
            previewSurface.release();
            previewSurface = null;
        }
        opening = false;
        torchOn = false;
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (textureView.isAvailable()) {
            startCameraIfPermitted();
        }
    }

    @Override
    protected void onPause() {
        closeCamera();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        closeCamera();
        if (backgroundThread != null) {
            backgroundThread.quitSafely();
            try {
                backgroundThread.join(500);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            backgroundThread = null;
            backgroundHandler = null;
        }
        decodeExecutor.shutdownNow();
        super.onDestroy();
    }
}
