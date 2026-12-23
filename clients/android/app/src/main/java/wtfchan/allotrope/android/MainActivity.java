package wtfchan.allotrope.android;

import android.app.Activity;
import android.content.res.ColorStateList;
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
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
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

    private SharedPreferences prefs;
    private Handler handler;

    private LinearLayout mainScreen;
    private ScrollView setupScreen;
    private ToggleView toggle;
    private TextView statusView;
    private TextView pingView;
    private TextView errorView;
    private TextView settingsButton;

    private EditText keyInput;
    private RadioGroup protocolGroup;
    private TextView setupError;
    private TextView cancelButton;

    private String carrierChoice = "";
    private boolean editingSetup = false;

    private final Runnable uiTick = new Runnable() {
        @Override
        public void run() {
            updateUi();
            handler.postDelayed(this, 250);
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

    private float sp(float value) {
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, value,
                getResources().getDisplayMetrics());
    }

    private GradientDrawable rounded(int color, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) {
            drawable.setStroke(dp(strokeDp), strokeColor);
        }
        return drawable;
    }

    private LinearLayout.LayoutParams lp(int width, int height, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(width, height);
        params.topMargin = dp(topMargin);
        return params;
    }

    private void buildMain(FrameLayout root) {
        mainScreen = new LinearLayout(this);
        mainScreen.setOrientation(LinearLayout.VERTICAL);
        mainScreen.setGravity(Gravity.CENTER);

        TextView title = new TextView(this);
        title.setText("ALLOTROPE");
        title.setTextColor(COLOR_SECONDARY);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        title.setLetterSpacing(0.28f);
        title.setTypeface(medium());
        title.setGravity(Gravity.CENTER);
        mainScreen.addView(title, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        toggle = new ToggleView(this);
        mainScreen.addView(toggle, lp(dp(168), dp(92), 26));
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
        pingView.setVisibility(View.GONE);
        mainScreen.addView(pingView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 8));

        errorView = new TextView(this);
        errorView.setTextColor(COLOR_ERROR);
        errorView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        errorView.setGravity(Gravity.CENTER);
        errorView.setMaxWidth(dp(310));
        errorView.setVisibility(View.GONE);
        mainScreen.addView(errorView, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 12));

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
        settingsButton.setOnClickListener(v -> showSetup(true));
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        params.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        params.bottomMargin = dp(38);
        root.addView(settingsButton, params);
    }

    private void buildSetup(FrameLayout root) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(COLOR_BG);
        scroll.setVisibility(View.GONE);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setGravity(Gravity.CENTER_HORIZONTAL);
        column.setPadding(dp(28), dp(72), dp(28), dp(32));

        TextView title = new TextView(this);
        title.setText("Allotrope");
        title.setTextColor(COLOR_TEXT);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        title.setTypeface(medium());
        title.setGravity(Gravity.CENTER);
        column.addView(title, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        TextView subtitle = new TextView(this);
        subtitle.setText("Ключ подписки");
        subtitle.setTextColor(COLOR_SECONDARY);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        column.addView(subtitle, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 30));

        keyInput = new EditText(this);
        keyInput.setHint("ATP1-…");
        keyInput.setHintTextColor(0xFF4B5567);
        keyInput.setTextColor(COLOR_TEXT);
        keyInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        keyInput.setTypeface(Typeface.MONOSPACE);
        keyInput.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        keyInput.setGravity(Gravity.TOP | Gravity.START);
        keyInput.setBackground(rounded(0xFF121924, 12, 0xFF243044, 1));
        keyInput.setPadding(dp(14), dp(12), dp(14), dp(12));
        keyInput.setMinHeight(dp(116));
        keyInput.setHorizontallyScrolling(false);
        keyInput.setSingleLine(false);
        column.addView(keyInput, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 10));

        TextView protocolTitle = new TextView(this);
        protocolTitle.setText("Протокол");
        protocolTitle.setTextColor(COLOR_SECONDARY);
        protocolTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        column.addView(protocolTitle, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 22));

        protocolGroup = new RadioGroup(this);
        protocolGroup.setOrientation(RadioGroup.HORIZONTAL);
        RadioGroup.LayoutParams rowParams = new RadioGroup.LayoutParams(
                RadioGroup.LayoutParams.MATCH_PARENT, RadioGroup.LayoutParams.WRAP_CONTENT);
        rowParams.topMargin = dp(6);
        protocolGroup.setLayoutParams(rowParams);
        addProtocolOption(protocolGroup, 101, "Как в ключе", true);
        addProtocolOption(protocolGroup, 102, "TLS", false);
        addProtocolOption(protocolGroup, 103, "Media", false);
        protocolGroup.setOnCheckedChangeListener((group, checkedId) -> {
            if (checkedId == 102) {
                carrierChoice = "tls";
            } else if (checkedId == 103) {
                carrierChoice = "media";
            } else {
                carrierChoice = "";
            }
        });
        column.addView(protocolGroup);

        setupError = new TextView(this);
        setupError.setTextColor(COLOR_ERROR);
        setupError.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        setupError.setGravity(Gravity.CENTER);
        setupError.setVisibility(View.GONE);
        column.addView(setupError, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 14));

        TextView saveButton = new TextView(this);
        saveButton.setText("Сохранить");
        saveButton.setTextColor(0xFFFFFFFF);
        saveButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        saveButton.setTypeface(medium());
        saveButton.setGravity(Gravity.CENTER);
        saveButton.setPadding(0, dp(15), 0, dp(15));
        saveButton.setBackground(rounded(COLOR_ACCENT, 14, 0, 0));
        saveButton.setClickable(true);
        saveButton.setFocusable(true);
        saveButton.setOnClickListener(v -> saveSetup());
        column.addView(saveButton, lp(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT, 18));

        cancelButton = new TextView(this);
        cancelButton.setText("Отмена");
        cancelButton.setTextColor(COLOR_SECONDARY);
        cancelButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        cancelButton.setGravity(Gravity.CENTER);
        cancelButton.setPadding(dp(12), dp(14), dp(12), dp(14));
        cancelButton.setClickable(true);
        cancelButton.setOnClickListener(v -> showMain());
        cancelButton.setVisibility(View.GONE);
        column.addView(cancelButton, lp(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, 8));

        scroll.addView(column, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        setupScreen = scroll;
    }

    private void addProtocolOption(RadioGroup group, int id, String label, boolean checked) {
        RadioButton button = new RadioButton(this);
        button.setId(id);
        button.setText(label);
        button.setTextColor(COLOR_TEXT);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        button.setButtonTintList(ColorStateList.valueOf(COLOR_ACCENT));
        button.setPadding(dp(4), dp(4), dp(4), dp(4));
        RadioGroup.LayoutParams params = new RadioGroup.LayoutParams(
                0, RadioGroup.LayoutParams.WRAP_CONTENT, 1f);
        group.addView(button, params);
        if (checked) {
            group.check(id);
        }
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
        if (!key.isEmpty()) {
            keyInput.setText(key);
            keyInput.setSelection(key.length());
        } else {
            keyInput.setText("");
        }
        String carrier = storedCarrier();
        if ("tls".equals(carrier)) {
            protocolGroup.check(102);
            carrierChoice = "tls";
        } else if ("media".equals(carrier)) {
            protocolGroup.check(103);
            carrierChoice = "media";
        } else {
            protocolGroup.check(101);
            carrierChoice = "";
        }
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
            VpnState.set("disconnected", -1, -1, "");
        } else {
            VpnState.set("disconnected", -1, -1, "");
        }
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
            if (VpnState.rttMs > 0) {
                pingView.setText(String.format(Locale.US, "Пинг %.0f мс", VpnState.rttMs));
            } else {
                pingView.setText("Пинг —");
            }
            errorView.setVisibility(View.GONE);
        } else if ("connecting".equals(state)) {
            String message = VpnState.message;
            if (message != null && !message.isEmpty() && !"connecting".equals(message)) {
                statusView.setText("Переподключение…");
            } else {
                statusView.setText("Подключение…");
            }
            pingView.setVisibility(View.VISIBLE);
            pingView.setText("Пинг —");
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
