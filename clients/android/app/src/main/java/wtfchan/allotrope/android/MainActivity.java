package wtfchan.allotrope.android;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.Locale;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1001;

    private static final int COLOR_BG = 0xFF0B0F14;
    private static final int COLOR_TEXT = 0xFFF2F5F9;
    private static final int COLOR_SECONDARY = 0xFF8A94A6;
    private static final int COLOR_ACCENT = 0xFF4F8CFF;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_FIELD_BG = 0xFF111823;
    private static final int COLOR_FIELD_STROKE = 0xFF1E293B;
    private static final int COLOR_SEGMENT_SELECTED = 0xFF1F2A3A;

    private static final String[] PROTOCOL_LABELS = {"Как в ключе", "TLS", "Media"};
    private static final String[] PROTOCOL_VALUES = {"", "tls", "media"};

    private SharedPreferences prefs;
    private Handler handler;

    private LinearLayout mainScreen;
    private LinearLayout setupScreen;
    private ToggleView toggle;
    private TextView statusView;
    private TextView pingView;
    private TextView errorView;
    private TextView settingsButton;

    private EditText keyInput;
    private final TextView[] protocolViews = new TextView[3];
    private TextView setupError;
    private TextView cancelButton;

    private String carrierChoice = "";
    private boolean editingSetup = false;

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            updateUi();
            handler.postDelayed(this, 200);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("atp", MODE_PRIVATE);
        handler = new Handler(Looper.getMainLooper());

        getWindow().setStatusBarColor(COLOR_BG);
        getWindow().setNavigationBarColor(COLOR_BG);
        getWindow().getDecorView().setSystemUiVisibility(0);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COLOR_BG);
        root.setFitsSystemWindows(true);
        buildMain(root);
        buildSetup(root);
        buildSettingsButton(root);
        setContentView(root);

        if (storedKey().isEmpty()) {
            showSetup(false);
        } else {
            showMain();
        }
    }

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private Typeface medium() {
        return Typeface.create("sans-serif-medium", Typeface.NORMAL);
    }

    private GradientDrawable rounded(int color, float radiusDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radiusDp));
        return drawable;
    }

    private GradientDrawable rounded(int color, float radiusDp, int strokeColor) {
        GradientDrawable drawable = rounded(color, radiusDp);
        drawable.setStroke(dp(1), strokeColor);
        return drawable;
    }

    private LinearLayout.LayoutParams lp(int width, int height, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width, height);
        params.topMargin = dp(topMargin);
        return params;
    }

    private int rippleBackground() {
        TypedValue value = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, value, true);
        return value.resourceId;
    }

    private void buildMain(FrameLayout root) {
        mainScreen = new LinearLayout(this);
        mainScreen.setOrientation(LinearLayout.VERTICAL);
        mainScreen.setGravity(Gravity.CENTER);

        toggle = new ToggleView(this);
        mainScreen.addView(toggle, new LinearLayout.LayoutParams(dp(168), dp(92)));
        toggle.setListener(checked -> {
            if (checked) {
                beginConnect();
            } else {
                stopVpn();
            }
        });

        statusView = new TextView(this);
        statusView.setTextColor(COLOR_TEXT);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        statusView.setTypeface(medium());
        statusView.setGravity(Gravity.CENTER);
        mainScreen.addView(statusView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 16));

        pingView = new TextView(this);
        pingView.setTextColor(COLOR_SECONDARY);
        pingView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        pingView.setTypeface(Typeface.MONOSPACE);
        pingView.setGravity(Gravity.CENTER);
        pingView.setPadding(dp(14), dp(9), dp(14), dp(9));
        pingView.setBackgroundResource(rippleBackground());
        pingView.setClickable(true);
        pingView.setFocusable(true);
        pingView.setVisibility(View.GONE);
        pingView.setOnClickListener(v -> requestPing());
        mainScreen.addView(pingView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 6));

        errorView = new TextView(this);
        errorView.setTextColor(COLOR_ERROR);
        errorView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        errorView.setGravity(Gravity.CENTER);
        errorView.setMaxWidth(dp(310));
        errorView.setVisibility(View.GONE);
        mainScreen.addView(errorView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 10));

        root.addView(mainScreen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
    }

    private void buildSettingsButton(FrameLayout root) {
        settingsButton = new TextView(this);
        settingsButton.setText("Настройки");
        settingsButton.setTextColor(COLOR_SECONDARY);
        settingsButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        settingsButton.setPadding(dp(16), dp(12), dp(16), dp(12));
        settingsButton.setClickable(true);
        settingsButton.setFocusable(true);
        settingsButton.setBackgroundResource(rippleBackground());
        settingsButton.setOnClickListener(v -> showSetup(true));
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        params.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        params.bottomMargin = dp(38);
        root.addView(settingsButton, params);
    }

    private void buildSetup(FrameLayout root) {
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(COLOR_BG);
        screen.setPadding(dp(24), dp(12), dp(24), dp(20));
        screen.setVisibility(View.GONE);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        screen.addView(scroll, scrollParams);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(0, dp(30), 0, dp(16));

        TextView keyLabel = new TextView(this);
        keyLabel.setText("Ключ подписки");
        keyLabel.setTextColor(COLOR_SECONDARY);
        keyLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        keyLabel.setTypeface(medium());
        column.addView(keyLabel, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        LinearLayout keyRow = new LinearLayout(this);
        keyRow.setOrientation(LinearLayout.HORIZONTAL);
        keyRow.setGravity(Gravity.CENTER_VERTICAL);
        keyRow.setBackground(rounded(COLOR_FIELD_BG, 14, COLOR_FIELD_STROKE));
        keyRow.setPadding(dp(14), 0, dp(4), 0);
        column.addView(keyRow, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(54), 10));

        keyInput = new EditText(this);
        keyInput.setHint("ATP1-…");
        keyInput.setHintTextColor(0xFF4B5567);
        keyInput.setTextColor(COLOR_TEXT);
        keyInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        keyInput.setTypeface(Typeface.MONOSPACE);
        keyInput.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        keyInput.setSingleLine(true);
        keyInput.setHorizontallyScrolling(true);
        keyInput.setGravity(Gravity.CENTER_VERTICAL);
        keyInput.setBackground(null);
        keyInput.setPadding(0, 0, 0, 0);
        keyInput.setImeOptions(EditorInfo.IME_ACTION_DONE);
        keyInput.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                saveSetup();
                return true;
            }
            return false;
        });
        LinearLayout.LayoutParams inputParams = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        keyRow.addView(keyInput, inputParams);

        ImageView pasteButton = new ImageView(this);
        pasteButton.setImageResource(R.drawable.ic_clipboard);
        pasteButton.setScaleType(ImageView.ScaleType.FIT_CENTER);
        pasteButton.setPadding(dp(11), dp(11), dp(11), dp(11));
        pasteButton.setBackgroundResource(rippleBackground());
        pasteButton.setClickable(true);
        pasteButton.setFocusable(true);
        pasteButton.setContentDescription("Вставить из буфера обмена");
        pasteButton.setOnClickListener(v -> pasteFromClipboard());
        keyRow.addView(pasteButton, new LinearLayout.LayoutParams(dp(48), dp(48)));

        TextView protocolLabel = new TextView(this);
        protocolLabel.setText("Протокол");
        protocolLabel.setTextColor(COLOR_SECONDARY);
        protocolLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        protocolLabel.setTypeface(medium());
        column.addView(protocolLabel, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 24));

        LinearLayout protocolRow = new LinearLayout(this);
        protocolRow.setOrientation(LinearLayout.HORIZONTAL);
        protocolRow.setBackground(rounded(COLOR_FIELD_BG, 14, COLOR_FIELD_STROKE));
        protocolRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        column.addView(protocolRow, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 8));

        for (int i = 0; i < PROTOCOL_LABELS.length; i++) {
            final String value = PROTOCOL_VALUES[i];
            TextView option = new TextView(this);
            option.setText(PROTOCOL_LABELS[i]);
            option.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
            option.setGravity(Gravity.CENTER);
            option.setPadding(0, dp(10), 0, dp(10));
            option.setClickable(true);
            option.setFocusable(true);
            option.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                selectProtocol(value);
            });
            LinearLayout.LayoutParams optionParams = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            protocolRow.addView(option, optionParams);
            protocolViews[i] = option;
        }

        scroll.addView(column, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        setupError = new TextView(this);
        setupError.setTextColor(COLOR_ERROR);
        setupError.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        setupError.setGravity(Gravity.CENTER);
        setupError.setVisibility(View.GONE);
        LinearLayout.LayoutParams errorParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        errorParams.bottomMargin = dp(10);
        screen.addView(setupError, errorParams);

        LinearLayout bottomRow = new LinearLayout(this);
        bottomRow.setOrientation(LinearLayout.HORIZONTAL);
        bottomRow.setGravity(Gravity.CENTER_VERTICAL);

        cancelButton = new TextView(this);
        cancelButton.setText("Отмена");
        cancelButton.setTextColor(COLOR_SECONDARY);
        cancelButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        cancelButton.setGravity(Gravity.CENTER);
        cancelButton.setPadding(dp(14), dp(14), dp(18), dp(14));
        cancelButton.setClickable(true);
        cancelButton.setFocusable(true);
        cancelButton.setBackgroundResource(rippleBackground());
        cancelButton.setOnClickListener(v -> showMain());
        cancelButton.setVisibility(View.GONE);
        LinearLayout.LayoutParams cancelParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cancelParams.rightMargin = dp(6);
        bottomRow.addView(cancelButton, cancelParams);

        TextView saveButton = new TextView(this);
        saveButton.setText("Сохранить");
        saveButton.setTextColor(0xFFFFFFFF);
        saveButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        saveButton.setTypeface(medium());
        saveButton.setGravity(Gravity.CENTER);
        saveButton.setBackground(rounded(COLOR_ACCENT, 15));
        saveButton.setClickable(true);
        saveButton.setFocusable(true);
        saveButton.setOnClickListener(v -> saveSetup());
        bottomRow.addView(saveButton, new LinearLayout.LayoutParams(
                0, dp(52), 1f));

        screen.addView(bottomRow, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        root.addView(screen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        setupScreen = screen;
    }

    private void selectProtocol(String value) {
        carrierChoice = value == null ? "" : value;
        for (int i = 0; i < protocolViews.length; i++) {
            TextView option = protocolViews[i];
            boolean selected = PROTOCOL_VALUES[i].equals(carrierChoice);
            option.setTextColor(selected ? COLOR_TEXT : COLOR_SECONDARY);
            option.setTypeface(selected ? medium() : Typeface.create("sans-serif", Typeface.NORMAL));
            if (selected) {
                option.setBackground(rounded(COLOR_SEGMENT_SELECTED, 10));
            } else {
                option.setBackground(null);
            }
        }
    }

    private void pasteFromClipboard() {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        String value = text == null ? "" : text.toString().trim();
        if (value.isEmpty()) {
            showSetupError("Буфер обмена пуст");
            return;
        }
        keyInput.setText(value);
        keyInput.setSelection(0);
        setupError.setVisibility(View.GONE);
        keyInput.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
    }

    private String storedKey() {
        return prefs.getString("key", "");
    }

    private String storedCarrier() {
        return prefs.getString("carrier", "");
    }

    private void showSetup(boolean editing) {
        editingSetup = editing;
        mainScreen.setVisibility(View.GONE);
        settingsButton.setVisibility(View.GONE);
        setupScreen.setVisibility(View.VISIBLE);
        setupError.setVisibility(View.GONE);
        cancelButton.setVisibility(editing ? View.VISIBLE : View.GONE);
        String key = storedKey();
        keyInput.setText(key);
        keyInput.setSelection(0);
        selectProtocol(storedCarrier());
    }

    private void showMain() {
        setupScreen.setVisibility(View.GONE);
        mainScreen.setVisibility(View.VISIBLE);
        settingsButton.setVisibility(View.VISIBLE);
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(keyInput.getWindowToken(), 0);
        }
        updateUi();
    }

    private void showSetupError(String message) {
        setupError.setText(message);
        setupError.setVisibility(View.VISIBLE);
    }

    private void saveSetup() {
        String key = keyInput.getText().toString().trim();
        if (key.isEmpty()) {
            showSetupError("Вставьте ключ подписки");
            return;
        }
        try {
            JSONObject result = new JSONObject(AtpNative.describe(key, carrierChoice));
            if (!result.optBoolean("ok", false)) {
                showSetupError(result.optString("error", "Некорректный ключ подписки"));
                return;
            }
        } catch (Exception e) {
            showSetupError("Не удалось проверить ключ: " + e.getMessage());
            return;
        }
        prefs.edit()
                .putString("key", key)
                .putString("carrier", carrierChoice)
                .apply();
        if (VpnState.isActive()) {
            sendStopIntent();
        }
        VpnState.set("disconnected", -1, -1, "");
        showMain();
    }

    private void beginConnect() {
        if (storedKey().isEmpty()) {
            showSetup(false);
            return;
        }
        toggle.setChecked(true);
        VpnState.set("connecting", -1, -1, "");
        updateUi();
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            sendStartIntent();
        }
    }

    private void sendStartIntent() {
        try {
            Intent intent = new Intent(this, AtpVpnService.class);
            intent.setAction(AtpVpnService.ACTION_START);
            startForegroundService(intent);
        } catch (Exception e) {
            VpnState.set("error", -1, -1, "Не удалось запустить VPN: " + e.getMessage());
            updateUi();
        }
    }

    private void sendStopIntent() {
        try {
            Intent intent = new Intent(this, AtpVpnService.class);
            intent.setAction(AtpVpnService.ACTION_STOP);
            startService(intent);
        } catch (Exception e) {
            stopService(new Intent(this, AtpVpnService.class));
            VpnState.set("disconnected", -1, -1, "");
            updateUi();
        }
    }

    private void stopVpn() {
        toggle.setChecked(false);
        sendStopIntent();
    }

    private void requestPing() {
        if (!"connected".equals(VpnState.state) || VpnState.pingPending) {
            return;
        }
        VpnState.pingPending = true;
        AtpNative.requestPing();
        pingView.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        updateUi();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                sendStartIntent();
            } else {
                VpnState.set("disconnected", -1, -1, "");
                updateUi();
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (setupScreen.getVisibility() == View.VISIBLE && editingSetup) {
            showMain();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.removeCallbacks(uiTick);
        handler.post(uiTick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(uiTick);
    }

    private void updateUi() {
        if (mainScreen.getVisibility() != View.VISIBLE) {
            return;
        }
        String state = VpnState.state;
        boolean active = VpnState.isActive();
        if (toggle.isChecked() != active) {
            toggle.setChecked(active);
        }
        if ("connected".equals(state)) {
            statusView.setText("Подключено");
            pingView.setVisibility(View.VISIBLE);
            if (VpnState.pingPending) {
                pingView.setText("Пинг…");
            } else if (VpnState.rttMs > 0) {
                pingView.setText(String.format(Locale.US, "Пинг %.0f мс", VpnState.rttMs));
            } else {
                pingView.setText("Пинг — нажми");
            }
            errorView.setVisibility(View.GONE);
        } else if ("connecting".equals(state)) {
            String message = VpnState.message;
            if (message != null && !message.isEmpty() && !"connecting".equals(message)) {
                statusView.setText("Переподключение…");
            } else {
                statusView.setText("Подключение…");
            }
            pingView.setVisibility(View.GONE);
            errorView.setVisibility(View.GONE);
        } else if ("error".equals(state)) {
            statusView.setText("Ошибка");
            pingView.setVisibility(View.GONE);
            String message = VpnState.message;
            errorView.setText(message == null || message.isEmpty() ? "Не удалось подключиться" : message);
            errorView.setVisibility(View.VISIBLE);
        } else {
            statusView.setText("Отключено");
            pingView.setVisibility(View.GONE);
            errorView.setVisibility(View.GONE);
        }
    }
}
