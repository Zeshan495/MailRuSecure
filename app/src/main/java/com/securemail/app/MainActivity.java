package com.securemail.app;

import android.Manifest;
import android.animation.ObjectAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Outline;
import android.graphics.PorterDuff;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.text.InputType;
import android.util.Base64;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewOutlineProvider;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebViewDatabase;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * Mail Secure: a passcode-protected single-site browser (default https://e.mail.ru/).
 * Two wrong passcodes in a row silently erase login, cookies, history, cache and site storage.
 */
public class MainActivity extends Activity {

    private static final String DEFAULT_URL = "https://e.mail.ru/";
    /** Sign-in and attachment hosts that must stay in the app, or login/downloads would break. */
    private static final String[] IN_APP_SITES = {
            "mail.ru", "attachmail.ru", "datacloudmail.ru",
            "id.vk.com", "id.vk.ru", "login.vk.com", "login.vk.ru", "oauth.vk.com", "oauth.vk.ru",
            "accounts.google.com", "login.live.com", "login.microsoftonline.com"
    };
    private static final int MAX_WRONG_ATTEMPTS = 2;
    private static final int PIN_MIN = 4;
    private static final int PIN_MAX = 16;
    private static final int REQ_FILE_CHOOSER = 1001;
    private static final int REQ_STORAGE = 1002;

    private static final String PREFS = "secure_lock";
    private static final String KEY_HASH = "pin_hash";
    private static final String KEY_SALT = "pin_salt";
    private static final String KEY_LEN = "pin_length";
    private static final String KEY_FAILS = "wrong_attempts";
    private static final String KEY_URL = "home_url";
    private static final String KEY_SETUP_DONE = "setup_done";

    private SharedPreferences prefs;

    // views
    private FrameLayout root;
    private LinearLayout browserColumn;
    private WebView webView;
    private ProgressBar progressBar;
    private LinearLayout bottomBar;
    private ImageView btnBack, btnForward;
    private View homeView;
    private EditText urlField;
    private TextView homeSiteText;
    private LinearLayout lockView;
    private TextView subtitleText, errorText, cancelText;
    private LinearLayout dotsRow;
    private View confirmKey;

    // state
    private final StringBuilder entered = new StringBuilder();
    private String newPinFirstEntry = null;
    private boolean changingPin = false;
    private boolean inputBlocked = false;
    private boolean clearHistoryOnNextLoad = false;
    private boolean pickingFile = false;
    private String lastLoadedHome = null;
    private ValueCallback<Uri[]> fileCallback;

    // ================================================================== lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Hide content from screenshots and the recent-apps preview.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);

        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        loadPalette();

        root = new FrameLayout(this);

        browserColumn = new LinearLayout(this);
        browserColumn.setOrientation(LinearLayout.VERTICAL);
        webView = new WebView(this);
        setupWebView();
        browserColumn.addView(webView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        bottomBar = buildBottomBar();
        browserColumn.addView(bottomBar);
        root.addView(browserColumn, matchParent());

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setVisibility(View.GONE);
        progressBar.setProgressTintList(ColorStateList.valueOf(COLOR_ACCENT));
        root.addView(progressBar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(3), Gravity.TOP));

        homeView = buildHomeView();
        homeView.setVisibility(View.GONE);
        root.addView(homeView, matchParent());

        lockView = buildLockView();
        root.addView(lockView, matchParent());

        setContentView(root);
        showLock(null);

        // Start loading the mail site right away, behind the lock screen,
        // so it is already open by the time the passcode is entered.
        lastLoadedHome = homeUrl();
        webView.loadUrl(lastLoadedHome);
    }

    @Override
    protected void onStop() {
        super.onStop();
        // Lock every time the app leaves the screen (except while picking an attachment).
        if (!pickingFile) {
            showLock(null);
        }
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.destroy();
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (lockView.getVisibility() == View.VISIBLE) {
            if (changingPin) {
                cancelChangePin();
            } else {
                moveTaskToBack(true);
            }
        } else if (homeView.getVisibility() == View.VISIBLE) {
            saveUrlAndOpen();
        } else if (webView.canGoBack()) {
            webView.goBack();
        } else {
            moveTaskToBack(true);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER) {
            pickingFile = false;
            if (fileCallback != null) {
                fileCallback.onReceiveValue(
                        WebChromeClient.FileChooserParams.parseResult(resultCode, data));
                fileCallback = null;
            }
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        boolean wasDark = dark;
        loadPalette();
        if (wasDark != dark) {
            rebuildChrome();
        }
    }

    // ================================================================== WebView

    private String homeUrl() {
        return prefs.getString(KEY_URL, DEFAULT_URL);
    }

    private void setupWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);    // reuse cached files for fast start
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setSupportMultipleWindows(false);          // target=_blank opens in the same view
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        s.setSaveFormData(false);
        s.setOffscreenPreRaster(true);               // render while hidden behind the lock
        if (Build.VERSION.SDK_INT >= 33) {
            s.setAlgorithmicDarkeningAllowed(true);  // dark page when phone is in dark mode
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            webView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_IMPORTANT, true);
        }

        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webView, true);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(view, request.getUrl(), request.isForMainFrame());
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                if (clearHistoryOnNextLoad && url != null && !url.startsWith("about:")) {
                    view.clearHistory();
                    clearHistoryOnNextLoad = false;
                }
                updateNavButtons();
                CookieManager.getInstance().flush();
            }

            @Override
            public void doUpdateVisitedHistory(WebView view, String url, boolean isReload) {
                updateNavButtons();
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                progressBar.setProgress(newProgress);
                progressBar.setVisibility(newProgress < 100 ? View.VISIBLE : View.GONE);
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (fileCallback != null) {
                    fileCallback.onReceiveValue(null);
                }
                fileCallback = callback;
                try {
                    pickingFile = true;
                    startActivityForResult(params.createIntent(), REQ_FILE_CHOOSER);
                    return true;
                } catch (ActivityNotFoundException e) {
                    pickingFile = false;
                    fileCallback = null;
                    toast("No app found to pick files");
                    return false;
                }
            }
        });

        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, length) ->
                startDownload(url, userAgent, contentDisposition, mimeType));
    }

    private boolean handleUrl(WebView view, Uri uri, boolean mainFrame) {
        String scheme = uri.getScheme();
        if ("http".equals(scheme) || "https".equals(scheme)) {
            if (mainFrame && opensOutside(view, uri)) {
                openInBrowser(uri);
                return true;
            }
            return false; // mail site, sign-in or embedded frame: stay inside the app
        }
        try {
            if ("intent".equals(scheme)) {
                Intent intent = Intent.parseUri(uri.toString(), Intent.URI_INTENT_SCHEME);
                String fallback = intent.getStringExtra("browser_fallback_url");
                if (fallback != null) {
                    Uri target = Uri.parse(fallback);
                    if (URLUtil.isNetworkUrl(fallback) && opensOutside(view, target)) {
                        openInBrowser(target);
                    } else {
                        view.loadUrl(fallback);
                    }
                    return true;
                }
                intent.addCategory(Intent.CATEGORY_BROWSABLE);
                intent.setComponent(null);
                intent.setSelector(null);
                startActivity(intent);
            } else {
                startActivity(new Intent(Intent.ACTION_VIEW, uri)); // mailto:, tel:, ...
            }
        } catch (Exception e) {
            toast("Cannot open this link");
        }
        return true;
    }

    /** True when a web link leads away from the mail site and belongs in the phone's browser. */
    private boolean opensOutside(WebView view, Uri uri) {
        if (lockView == null || lockView.getVisibility() == View.VISIBLE) {
            return false; // never launch another app from behind the lock screen
        }
        String home = Uri.parse(homeUrl()).getHost();
        String current = view.getUrl() == null ? null : Uri.parse(view.getUrl()).getHost();
        // In the middle of a sign-in on another site: let it finish inside the app.
        return isInAppHost(current, home) && !isSignInHost(current)
                && !isInAppHost(uri.getHost(), home);
    }

    private static boolean isSignInHost(String host) {
        return host != null && (host.startsWith("id.") || host.startsWith("login.")
                || host.startsWith("oauth.") || host.startsWith("accounts."));
    }

    /** True for the home site (with its subdomains) and the hosts in IN_APP_SITES. */
    static boolean isInAppHost(String host, String home) {
        if (host == null) return false;
        host = host.toLowerCase(Locale.ROOT);
        if (home != null && isUnder(host, baseDomain(home.toLowerCase(Locale.ROOT)))) return true;
        for (String site : IN_APP_SITES) {
            if (isUnder(host, site)) return true;
        }
        return false;
    }

    private static boolean isUnder(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /** e.mail.ru -> mail.ru, mail.yahoo.co.uk -> yahoo.co.uk */
    private static String baseDomain(String host) {
        String[] p = host.split("\\.");
        int n = p.length;
        if (n <= 2 || Character.isDigit(p[n - 1].charAt(0))) return host; // short name or IP
        boolean twoPartSuffix = p[n - 1].length() == 2 && p[n - 2].length() <= 3;
        String base = p[n - 2] + "." + p[n - 1];
        return twoPartSuffix ? p[n - 3] + "." + base : base;
    }

    private void openInBrowser(Uri uri) {
        Intent intent = new Intent(Intent.ACTION_VIEW, uri);
        intent.addCategory(Intent.CATEGORY_BROWSABLE);
        // The selector picks the default browser rather than an app that claims the link.
        Intent browser = new Intent(Intent.ACTION_VIEW, Uri.fromParts("http", "", null));
        browser.addCategory(Intent.CATEGORY_BROWSABLE);
        intent.setSelector(browser);
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            toast("No browser found to open this link");
        }
    }

    private void startDownload(String url, String userAgent, String contentDisposition,
                               String mimeType) {
        if (url == null || !(url.startsWith("http://") || url.startsWith("https://"))) {
            toast("This file can't be downloaded here");
            return;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
                && checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_STORAGE);
            toast("Allow storage access, then tap download again");
            return;
        }
        try {
            String fileName = URLUtil.guessFileName(url, contentDisposition, mimeType);
            DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
            req.setMimeType(mimeType);
            String cookies = CookieManager.getInstance().getCookie(url);
            if (cookies != null) {
                req.addRequestHeader("Cookie", cookies);
            }
            req.addRequestHeader("User-Agent", userAgent);
            req.setTitle(fileName);
            req.setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);
            DownloadManager dm = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
            dm.enqueue(req);
            toast("Downloading " + fileName);
        } catch (Exception e) {
            toast("Download failed");
        }
    }

    private void updateNavButtons() {
        if (btnBack == null) return;
        btnBack.setAlpha(webView.canGoBack() ? 1f : 0.3f);
        btnForward.setAlpha(webView.canGoForward() ? 1f : 0.3f);
    }

    // ================================================================== wipe

    /** Erase login, cookies, history, cache, web storage and saved form data. */
    @SuppressWarnings("deprecation")
    private void wipeAllData() {
        webView.stopLoading();
        webView.loadUrl("about:blank");

        WebStorage.getInstance().deleteAllData();
        GeolocationPermissions.getInstance().clearAll();

        WebViewDatabase db = WebViewDatabase.getInstance(this);
        db.clearHttpAuthUsernamePassword();
        db.clearFormData();
        db.clearUsernamePassword();

        webView.clearCache(true);
        webView.clearFormData();
        webView.clearHistory();
        webView.clearSslPreferences();
        webView.clearMatches();

        deleteContents(getCacheDir());
        File webViewDir = new File(getApplicationInfo().dataDir, "app_webview");
        deleteContents(new File(webViewDir, "Default/Service Worker"));
        deleteContents(new File(webViewDir, "Default/IndexedDB"));
        deleteContents(new File(webViewDir, "Default/Local Storage"));
        deleteContents(new File(webViewDir, "Default/Session Storage"));

        clearHistoryOnNextLoad = true;
        prefs.edit().putBoolean(KEY_SETUP_DONE, false).commit();   // show Home again after next unlock
        CookieManager cm = CookieManager.getInstance();
        cm.removeSessionCookies(null);
        cm.removeAllCookies(done -> {
            cm.flush();
            // Pre-load a fresh (logged-out) page behind the lock screen.
            lastLoadedHome = homeUrl();
            webView.loadUrl(lastLoadedHome);
        });
    }

    private static void deleteContents(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isDirectory()) deleteContents(f);
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    // ================================================================== PIN logic

    private boolean hasPin() {
        return prefs.getString(KEY_HASH, null) != null;
    }

    /** True while the user is creating a first or new passcode. */
    private boolean settingPin() {
        return !hasPin() || changingPin;
    }

    /** First step of creating a passcode (the ✓ key is used here). */
    private boolean isCreating() {
        return settingPin() && newPinFirstEntry == null;
    }

    /** Length of the saved passcode (older installs used a fixed 4). */
    private int savedPinLength() {
        return prefs.getInt(KEY_LEN, 4);
    }

    private void showLock(String message) {
        changingPin = false;
        entered.setLength(0);
        newPinFirstEntry = null;
        inputBlocked = false;
        hideKeyboard();
        subtitleText.setText(hasPin() ? "Enter your passcode" : "Create a passcode");
        errorText.setText(message == null ? "" : message);
        cancelText.setVisibility(View.INVISIBLE);
        updateDots(false);
        lockView.animate().cancel();
        lockView.setAlpha(1f);
        lockView.setVisibility(View.VISIBLE);
        lockView.bringToFront();
        setBars(true);
    }

    private void startChangePin() {
        hideKeyboard();
        changingPin = true;
        entered.setLength(0);
        newPinFirstEntry = null;
        inputBlocked = false;
        subtitleText.setText("Create a new passcode");
        errorText.setText("");
        cancelText.setVisibility(View.VISIBLE);
        updateDots(false);
        lockView.animate().cancel();
        lockView.setAlpha(1f);
        lockView.setVisibility(View.VISIBLE);
        lockView.bringToFront();
        setBars(true);
    }

    private void cancelChangePin() {
        changingPin = false;
        newPinFirstEntry = null;
        hideLock();
    }

    private boolean setupDone() {
        return prefs.getBoolean(KEY_SETUP_DONE, false);
    }

    private void unlock() {
        if (!setupDone()) {
            // Settings not saved yet (first launch, or after data was erased): show Home once.
            showHome();
        }
        hideLock();
    }

    private void hideLock() {
        entered.setLength(0);
        errorText.setText("");
        inputBlocked = true;
        setBars(false);
        lockView.animate().alpha(0f).setDuration(150).withEndAction(() -> {
            lockView.setVisibility(View.GONE);
            lockView.setAlpha(1f);
            inputBlocked = false;
            cancelText.setVisibility(View.INVISIBLE);
            updateDots(false);
        }).start();
    }

    private void onDigit(String d) {
        if (inputBlocked || entered.length() >= PIN_MAX) return;
        errorText.setText("");
        entered.append(d);
        updateDots(false);

        int target;
        if (!settingPin()) {
            target = savedPinLength();                 // unlock as soon as the full passcode is typed
        } else if (newPinFirstEntry != null) {
            target = newPinFirstEntry.length();        // confirming a new passcode
        } else {
            return;                                    // creating: user taps ✓ when done
        }
        if (entered.length() == target) {
            inputBlocked = true;
            lockView.postDelayed(this::submit, 90);    // let the last dot show first
        }
    }

    private void onDelete() {
        if (inputBlocked || entered.length() == 0) return;
        entered.setLength(entered.length() - 1);
        updateDots(false);
    }

    /** ✓ key – only used while creating a passcode. */
    private void onConfirmKey() {
        if (inputBlocked || !isCreating()) return;
        if (entered.length() < PIN_MIN) {
            errorText.setText("Use at least " + PIN_MIN + " digits");
            return;
        }
        submit();
    }

    private void submit() {
        String pin = entered.toString();

        if (settingPin()) {
            if (newPinFirstEntry == null) {
                newPinFirstEntry = pin;
                entered.setLength(0);
                subtitleText.setText(changingPin ? "Confirm new passcode" : "Confirm your passcode");
                errorText.setText("");
                updateDots(false);
                inputBlocked = false;
            } else if (newPinFirstEntry.equals(pin)) {
                boolean wasChange = changingPin;
                savePin(pin);
                newPinFirstEntry = null;
                changingPin = false;
                if (wasChange) toast("Passcode changed");
                unlock();
            } else {
                newPinFirstEntry = null;
                subtitleText.setText(changingPin ? "Create a new passcode" : "Create a passcode");
                rejectInput("Passcodes didn't match");
            }
            return;
        }

        if (checkPin(pin)) {
            prefs.edit().putInt(KEY_FAILS, 0).commit();
            unlock();
        } else {
            int fails = prefs.getInt(KEY_FAILS, 0) + 1;
            if (fails >= MAX_WRONG_ATTEMPTS) {
                prefs.edit().putInt(KEY_FAILS, 0).commit();
                wipeAllData();
            } else {
                prefs.edit().putInt(KEY_FAILS, fails).commit();
            }
            rejectInput("Incorrect passcode");
        }
    }

    /** Red dots + shake + vibration, then reset. */
    private void rejectInput(String message) {
        inputBlocked = true;
        updateDots(true);
        errorText.setText(message);
        dotsRow.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        ObjectAnimator shake = ObjectAnimator.ofFloat(dotsRow, "translationX",
                0, dp(18), -dp(18), dp(12), -dp(12), dp(6), -dp(6), 0);
        shake.setDuration(420);
        shake.start();
        dotsRow.postDelayed(() -> {
            entered.setLength(0);
            updateDots(false);
            inputBlocked = false;
        }, 520);
    }

    private void savePin(String pin) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String saltB64 = Base64.encodeToString(salt, Base64.NO_WRAP);
        prefs.edit()
                .putString(KEY_SALT, saltB64)
                .putString(KEY_HASH, hash(saltB64, pin))
                .putInt(KEY_LEN, pin.length())
                .putInt(KEY_FAILS, 0)
                .commit();
    }

    private boolean checkPin(String pin) {
        String salt = prefs.getString(KEY_SALT, "");
        String stored = prefs.getString(KEY_HASH, "");
        return MessageDigest.isEqual(
                stored.getBytes(StandardCharsets.UTF_8),
                hash(salt, pin).getBytes(StandardCharsets.UTF_8));
    }

    private static String hash(String salt, String pin) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] out = md.digest((salt + ":" + pin).getBytes(StandardCharsets.UTF_8));
            for (int i = 0; i < 10000; i++) {
                out = md.digest(out);
            }
            return Base64.encodeToString(out, Base64.NO_WRAP);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Dots grow with the input: at least 4 are shown and more appear as you type,
     * so the real passcode length is never revealed.
     */
    private void updateDots(boolean error) {
        int count = Math.max(PIN_MIN, entered.length());
        int size = count > 10 ? dp(10) : dp(14);
        int gap = count > 10 ? dp(4) : (count > 6 ? dp(7) : dp(11));
        dotsRow.removeAllViews();
        for (int i = 0; i < count; i++) {
            View dot = new View(this);
            GradientDrawable d = new GradientDrawable();
            d.setShape(GradientDrawable.OVAL);
            if (error || i < entered.length()) {
                int color = error ? cError : cDotFill;
                d.setColor(color);
                d.setStroke(dp(2), color);
            } else {
                d.setColor(Color.TRANSPARENT);
                d.setStroke(dp(2), cDotEmpty);
            }
            dot.setBackground(d);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(size, size);
            lp.setMargins(gap, 0, gap, 0);
            dotsRow.addView(dot, lp);
        }
        if (confirmKey != null) {
            confirmKey.setVisibility(isCreating() ? View.VISIBLE : View.INVISIBLE);
            confirmKey.setAlpha(entered.length() >= PIN_MIN ? 1f : 0.35f);
        }
    }

    // ================================================================== theme

    private static final int COLOR_ACCENT = 0xFF2F6BFF;

    private boolean dark;
    private int cBgTop, cBgBottom, cText, cMuted, cError, cDotFill, cDotEmpty;
    private int cKeyFill, cRipple, cKeyStroke, cPageBar, cSurface, cField, cDivider, cBarIcon;

    private void loadPalette() {
        dark = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        if (dark) {
            cBgTop = 0xFF0B1220;   cBgBottom = 0xFF16213A;
            cText = Color.WHITE;   cMuted = 0xFF94A3B8;
            cError = 0xFFFF5A5F;   cDotFill = Color.WHITE;   cDotEmpty = 0x99FFFFFF;
            cKeyFill = 0x1AFFFFFF; cRipple = 0x40FFFFFF;     cKeyStroke = Color.TRANSPARENT;
            cPageBar = 0xFF111827; cSurface = 0xFF1A2540;    cField = 0xFF0F172A;
            cDivider = 0x1FFFFFFF; cBarIcon = 0xFFE2E8F0;
        } else {
            cBgTop = 0xFFFFFFFF;   cBgBottom = 0xFFEEF2F8;
            cText = 0xFF0F172A;    cMuted = 0xFF64748B;
            cError = 0xFFE5484D;   cDotFill = COLOR_ACCENT;  cDotEmpty = 0x800F172A;
            cKeyFill = 0xFFFFFFFF; cRipple = 0x262F6BFF;     cKeyStroke = 0x140F172A;
            cPageBar = 0xFFFFFFFF; cSurface = 0xFFFFFFFF;    cField = 0xFFF1F5F9;
            cDivider = 0x140F172A; cBarIcon = 0xFF334155;
        }
    }

    /** Rebuild all native screens in the current light/dark theme, keeping state. */
    private void rebuildChrome() {
        boolean lockVisible = lockView.getVisibility() == View.VISIBLE;
        boolean homeVisible = homeView.getVisibility() == View.VISIBLE;
        CharSequence sub = subtitleText.getText();
        CharSequence err = errorText.getText();
        int cancelVis = cancelText.getVisibility();
        String typedUrl = urlField.getText().toString();

        browserColumn.removeView(bottomBar);
        bottomBar = buildBottomBar();
        browserColumn.addView(bottomBar);
        updateNavButtons();

        root.removeView(homeView);
        homeView = buildHomeView();
        urlField.setText(typedUrl);
        homeView.setVisibility(homeVisible ? View.VISIBLE : View.GONE);
        root.addView(homeView, matchParent());

        root.removeView(lockView);
        lockView = buildLockView();
        subtitleText.setText(sub);
        errorText.setText(err);
        cancelText.setVisibility(cancelVis);
        updateDots(false);
        lockView.setVisibility(lockVisible ? View.VISIBLE : View.GONE);
        root.addView(lockView, matchParent());

        setBars(lockVisible);
    }

    /** Status/navigation bars match the lock screen, or the app when unlocked. */
    @SuppressWarnings("deprecation")
    private void setBars(boolean locked) {
        boolean overHome = !locked && homeView != null && homeView.getVisibility() == View.VISIBLE;
        getWindow().setStatusBarColor(locked || overHome ? cBgTop : cPageBar);
        getWindow().setNavigationBarColor(cPageBar);
        if (locked) getWindow().setNavigationBarColor(cBgBottom);
        View decor = getWindow().getDecorView();
        int flags = 0;
        if (!dark) {
            flags = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
        }
        decor.setSystemUiVisibility(flags);
    }

    // ================================================================== bottom bar

    private LinearLayout buildBottomBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cPageBar);
        bar.setBackground(bg);
        bar.setElevation(dp(8));
        bar.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));

        btnBack = barButton(R.drawable.ic_back, "Back", v -> {
            if (webView.canGoBack()) webView.goBack();
        });
        btnForward = barButton(R.drawable.ic_forward, "Forward", v -> {
            if (webView.canGoForward()) webView.goForward();
        });
        ImageView reload = barButton(R.drawable.ic_refresh, "Reload", v -> webView.reload());
        ImageView lock = barButton(R.drawable.ic_lock, "Lock", v -> showLock(null));
        for (View b : new View[]{btnBack, btnForward, reload, lock}) {
            bar.addView(b, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        }
        return bar;
    }

    private ImageView barButton(int icon, String label, View.OnClickListener click) {
        ImageView b = new ImageView(this);
        b.setImageResource(icon);
        b.setColorFilter(cBarIcon, PorterDuff.Mode.SRC_IN);
        b.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        b.setPadding(dp(14), dp(14), dp(14), dp(14));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), null, null));
        b.setContentDescription(label);
        b.setOnClickListener(click);
        return b;
    }

    // ================================================================== home (control centre)

    private void showHome() {
        urlField.setText(homeUrl());
        homeSiteText.setText(Uri.parse(homeUrl()).getHost());
        homeView.setAlpha(0f);
        homeView.setVisibility(View.VISIBLE);
        homeView.animate().alpha(1f).setDuration(150).start();
        lockView.bringToFront();
        setBars(false);
    }

    private void hideHome() {
        hideKeyboard();
        homeView.animate().alpha(0f).setDuration(150).withEndAction(() -> {
            homeView.setVisibility(View.GONE);
            homeView.setAlpha(1f);
            setBars(false);
        }).start();
    }

    private void saveUrlAndOpen() {
        String raw = urlField.getText().toString().trim();
        if (raw.isEmpty()) {
            raw = DEFAULT_URL;
        }
        if (!raw.contains("://")) {
            raw = "https://" + raw;
        }
        if (!URLUtil.isHttpsUrl(raw) && !URLUtil.isHttpUrl(raw)) {
            toast("Please enter a valid web address");
            return;
        }
        prefs.edit().putString(KEY_URL, raw).putBoolean(KEY_SETUP_DONE, true).apply();
        homeSiteText.setText(Uri.parse(raw).getHost());
        String current = webView.getUrl();
        if (current == null || current.startsWith("about:") || !raw.equals(lastLoadedHome)) {
            lastLoadedHome = raw;
            webView.loadUrl(raw);
        }
        hideHome();
    }

    private View buildHomeView() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{cBgTop, cBgBottom}));
        scroll.setClickable(true);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(20), dp(24), dp(20), dp(28));
        scroll.addView(col);

        // ---- header
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.addView(logoView(dp(52), dp(14)), new LinearLayout.LayoutParams(dp(52), dp(52)));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(14), 0, 0, 0);
        TextView t = text("Mail Secure", 22, cText, true);
        homeSiteText = text(Uri.parse(homeUrl()).getHost(), 14, cMuted, false);
        titles.addView(t);
        titles.addView(homeSiteText);
        header.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ImageView close = new ImageView(this);
        close.setImageResource(R.drawable.ic_chevron);
        close.setRotation(90);
        close.setColorFilter(cMuted, PorterDuff.Mode.SRC_IN);
        close.setPadding(dp(10), dp(10), dp(10), dp(10));
        close.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), null, null));
        close.setContentDescription("Close");
        close.setOnClickListener(v -> saveUrlAndOpen());
        header.addView(close, new LinearLayout.LayoutParams(dp(44), dp(44)));
        col.addView(header);

        // ---- primary action
        View open = primaryButton("Open Mail", R.drawable.ic_mail, 17);
        open.setOnClickListener(v -> saveUrlAndOpen());
        LinearLayout.LayoutParams openLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54));
        openLp.setMargins(0, dp(24), 0, 0);
        col.addView(open, openLp);

        // ---- website
        col.addView(sectionLabel("WEBSITE"));
        LinearLayout webCard = card();
        webCard.setPadding(dp(16), dp(16), dp(16), dp(16));
        TextView urlLabel = text("Address that opens in the app", 13, cMuted, false);
        webCard.addView(urlLabel);

        urlField = new EditText(this);
        urlField.setText(homeUrl());
        urlField.setSingleLine(true);
        urlField.setTextSize(16);
        urlField.setTextColor(cText);
        urlField.setHintTextColor(cMuted);
        urlField.setHint("e.mail.ru");
        urlField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        urlField.setImeOptions(EditorInfo.IME_ACTION_GO);
        urlField.setOnEditorActionListener((v, id, e) -> {
            saveUrlAndOpen();
            return true;
        });
        GradientDrawable fieldBg = new GradientDrawable();
        fieldBg.setColor(cField);
        fieldBg.setCornerRadius(dp(12));
        fieldBg.setStroke(dp(1), cDivider);
        urlField.setBackground(fieldBg);
        urlField.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams fieldLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fieldLp.setMargins(0, dp(8), 0, dp(12));
        webCard.addView(urlField, fieldLp);

        LinearLayout urlButtons = new LinearLayout(this);
        urlButtons.setOrientation(LinearLayout.HORIZONTAL);
        TextView reset = secondaryButton("Reset to e.mail.ru");
        reset.setOnClickListener(v -> urlField.setText(DEFAULT_URL));
        View go = primaryButton("Save & open", 0, 15);
        go.setOnClickListener(v -> saveUrlAndOpen());
        LinearLayout.LayoutParams half1 = new LinearLayout.LayoutParams(0, dp(46), 1f);
        half1.setMargins(0, 0, dp(6), 0);
        LinearLayout.LayoutParams half2 = new LinearLayout.LayoutParams(0, dp(46), 1f);
        half2.setMargins(dp(6), 0, 0, 0);
        urlButtons.addView(reset, half1);
        urlButtons.addView(go, half2);
        webCard.addView(urlButtons);
        col.addView(webCard);

        // ---- security
        col.addView(sectionLabel("SECURITY"));
        LinearLayout secCard = card();
        secCard.addView(row(R.drawable.ic_key, "Change passcode", "4 to 16 digits",
                COLOR_ACCENT, v -> startChangePin()));
        secCard.addView(divider());
        secCard.addView(row(R.drawable.ic_lock, "Lock now", null,
                COLOR_ACCENT, v -> showLock(null)));
        secCard.addView(divider());
        secCard.addView(row(R.drawable.ic_trash, "Clear browsing data",
                "Signs you out and erases history", cError, v -> confirmClearData()));
        col.addView(secCard);

        // ---- page
        col.addView(sectionLabel("PAGE"));
        LinearLayout pageCard = card();
        pageCard.addView(row(R.drawable.ic_refresh, "Reload page", null,
                COLOR_ACCENT, v -> {
                    prefs.edit().putBoolean(KEY_SETUP_DONE, true).apply();
                    webView.reload();
                    hideHome();
                }));
        pageCard.addView(divider());
        pageCard.addView(row(R.drawable.ic_globe, "Go to start page", null,
                COLOR_ACCENT, v -> {
                    saveUrlAndOpen();
                }));
        col.addView(pageCard);

        TextView footer = text("Mail Secure 1.0", 12, cMuted, false);
        footer.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams fLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fLp.setMargins(0, dp(24), 0, 0);
        col.addView(footer, fLp);
        return scroll;
    }

    private void confirmClearData() {
        new AlertDialog.Builder(this,
                dark ? android.R.style.Theme_Material_Dialog_Alert
                        : android.R.style.Theme_Material_Light_Dialog_Alert)
                .setTitle("Clear browsing data?")
                .setMessage("You will be signed out and all history, cookies and cache will be erased.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Clear", (d, w) -> {
                    wipeAllData();
                    toast("Browsing data cleared");
                })
                .show();
    }

    // ---- small UI builders

    private View logoView(int size, int radius) {
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_logo);
        logo.setScaleType(ImageView.ScaleType.FIT_XY);
        logo.setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), radius);
            }
        });
        logo.setClipToOutline(true);
        logo.setElevation(dp(6));
        return logo;
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    private TextView sectionLabel(String s) {
        TextView t = text(s, 12, cMuted, true);
        t.setLetterSpacing(0.12f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(4), dp(26), 0, dp(8));
        t.setLayoutParams(lp);
        return t;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cSurface);
        bg.setCornerRadius(dp(16));
        bg.setStroke(dp(1), cDivider);
        c.setBackground(bg);
        if (!dark) c.setElevation(dp(1));
        return c;
    }

    private View divider() {
        View d = new View(this);
        d.setBackgroundColor(cDivider);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1) / 2));
        lp.setMargins(dp(56), 0, 0, 0);
        d.setLayoutParams(lp);
        return d;
    }

    private View row(int icon, String title, String subtitle, int iconColor,
                     View.OnClickListener click) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setPadding(dp(16), dp(14), dp(12), dp(14));
        r.setMinimumHeight(dp(56));
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(Color.WHITE);
        mask.setCornerRadius(dp(16));
        r.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), null, mask));
        r.setClickable(true);
        r.setOnClickListener(click);

        ImageView ic = new ImageView(this);
        ic.setImageResource(icon);
        ic.setColorFilter(iconColor, PorterDuff.Mode.SRC_IN);
        r.addView(ic, new LinearLayout.LayoutParams(dp(24), dp(24)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(dp(16), 0, dp(8), 0);
        texts.addView(text(title, 16, iconColor == cError ? cError : cText, false));
        if (subtitle != null) texts.addView(text(subtitle, 13, cMuted, false));
        r.addView(texts, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        ImageView chev = new ImageView(this);
        chev.setImageResource(R.drawable.ic_chevron);
        chev.setColorFilter(cMuted, PorterDuff.Mode.SRC_IN);
        r.addView(chev, new LinearLayout.LayoutParams(dp(18), dp(18)));
        return r;
    }

    /** Blue gradient button with optional leading icon, content centred. */
    private LinearLayout primaryButton(String label, int icon, int textSp) {
        LinearLayout b = new LinearLayout(this);
        b.setOrientation(LinearLayout.HORIZONTAL);
        b.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{0xFF4F8BFF, COLOR_ACCENT});
        bg.setCornerRadius(dp(14));
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(Color.WHITE);
        mask.setCornerRadius(dp(14));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x40FFFFFF), bg, mask));
        b.setElevation(dp(3));
        b.setClickable(true);
        if (icon != 0) {
            ImageView ic = new ImageView(this);
            ic.setImageResource(icon);
            ic.setColorFilter(Color.WHITE, PorterDuff.Mode.SRC_IN);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(22), dp(22));
            lp.setMargins(0, 0, dp(10), 0);
            b.addView(ic, lp);
        }
        b.addView(text(label, textSp, Color.WHITE, true));
        return b;
    }

    private TextView secondaryButton(String label) {
        TextView b = text(label, 15, COLOR_ACCENT, true);
        b.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.TRANSPARENT);
        bg.setCornerRadius(dp(14));
        bg.setStroke(dp(1), COLOR_ACCENT);
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(Color.WHITE);
        mask.setCornerRadius(dp(14));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), bg, mask));
        b.setClickable(true);
        return b;
    }

    // ================================================================== lock screen UI

    private LinearLayout buildLockView() {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        v.setGravity(Gravity.CENTER_HORIZONTAL);
        v.setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{cBgTop, cBgBottom}));
        v.setClickable(true);   // block touches to the page underneath
        v.setFocusable(true);
        v.setPadding(dp(24), dp(12), dp(24), dp(36));

        // "Cancel" (only while changing the passcode)
        cancelText = text("Cancel", 16, COLOR_ACCENT, true);
        cancelText.setPadding(dp(8), dp(10), dp(8), dp(10));
        cancelText.setVisibility(View.INVISIBLE);
        cancelText.setOnClickListener(x -> cancelChangePin());
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cLp.gravity = Gravity.END;
        v.addView(cancelText, cLp);

        // ---- header (takes remaining space, content centred)
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setGravity(Gravity.CENTER);
        v.addView(header, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        header.addView(logoView(dp(76), dp(20)), new LinearLayout.LayoutParams(dp(76), dp(76)));

        TextView title = text("Mail Secure", 22, cText, true);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, dp(18), 0, dp(4));
        header.addView(title);

        subtitleText = text("", 15, cMuted, false);
        subtitleText.setGravity(Gravity.CENTER);
        header.addView(subtitleText);

        dotsRow = new LinearLayout(this);
        dotsRow.setOrientation(LinearLayout.HORIZONTAL);
        dotsRow.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams dotsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(14));
        dotsLp.setMargins(0, dp(28), 0, dp(14));
        header.addView(dotsRow, dotsLp);

        errorText = text("", 13, cError, false);
        errorText.setGravity(Gravity.CENTER);
        errorText.setMinHeight(dp(20));
        header.addView(errorText);

        // ---- keypad
        String[][] keys = {
                {"1", ""}, {"2", "ABC"}, {"3", "DEF"},
                {"4", "GHI"}, {"5", "JKL"}, {"6", "MNO"},
                {"7", "PQRS"}, {"8", "TUV"}, {"9", "WXYZ"},
                {"OK", null}, {"0", ""}, {"DEL", null}
        };
        GridLayout grid = new GridLayout(this);
        grid.setColumnCount(3);
        int size = dp(74);
        for (String[] k : keys) {
            View key;
            if (k[0].equals("OK")) {
                key = buildConfirmKey();
                confirmKey = key;
            } else if (k[0].equals("DEL")) {
                key = buildDeleteKey();
            } else {
                key = buildDigitKey(k[0], k[1]);
            }
            GridLayout.LayoutParams lp = new GridLayout.LayoutParams();
            lp.width = size;
            lp.height = size;
            lp.setMargins(dp(13), dp(7), dp(13), dp(7));
            grid.addView(key, lp);
        }
        v.addView(grid, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return v;
    }

    private View buildDigitKey(String digit, String letters) {
        LinearLayout key = new LinearLayout(this);
        key.setOrientation(LinearLayout.VERTICAL);
        key.setGravity(Gravity.CENTER);
        GradientDrawable fill = new GradientDrawable();
        fill.setShape(GradientDrawable.OVAL);
        fill.setColor(cKeyFill);
        fill.setStroke(dp(1), cKeyStroke);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        key.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), fill, mask));
        key.setClickable(true);
        key.setFocusable(true);
        key.setContentDescription(digit);
        if (!dark) key.setElevation(dp(2));   // soft shadow on light keys

        TextView num = text(digit, 30, cText, false);
        num.setTypeface(Typeface.create("sans-serif-light", Typeface.NORMAL));
        num.setGravity(Gravity.CENTER);
        num.setIncludeFontPadding(false);
        key.addView(num);

        if (!letters.isEmpty()) {
            TextView sub = text(letters, 9, cMuted, false);
            sub.setLetterSpacing(0.2f);
            sub.setGravity(Gravity.CENTER);
            sub.setIncludeFontPadding(false);
            sub.setPadding(0, dp(2), 0, 0);
            key.addView(sub);
        }

        key.setOnClickListener(x -> {
            x.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onDigit(digit);
        });
        return key;
    }

    /** Round blue ✓ key – shown only while creating a passcode. */
    private View buildConfirmKey() {
        FrameLayout key = new FrameLayout(this);
        GradientDrawable fill = new GradientDrawable();
        fill.setShape(GradientDrawable.OVAL);
        fill.setColor(COLOR_ACCENT);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        key.setBackground(new RippleDrawable(ColorStateList.valueOf(0x40FFFFFF), fill, mask));
        key.setClickable(true);
        key.setFocusable(true);
        key.setContentDescription("Continue");

        ImageView img = new ImageView(this);
        img.setImageResource(R.drawable.ic_check);
        key.addView(img, new FrameLayout.LayoutParams(dp(30), dp(30), Gravity.CENTER));

        key.setOnClickListener(x -> {
            x.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onConfirmKey();
        });
        return key;
    }

    private View buildDeleteKey() {
        FrameLayout key = new FrameLayout(this);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        key.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), null, mask));
        key.setClickable(true);
        key.setFocusable(true);
        key.setContentDescription("Delete");

        ImageView img = new ImageView(this);
        img.setImageResource(R.drawable.ic_backspace);
        img.setColorFilter(cText, PorterDuff.Mode.SRC_IN);
        key.addView(img, new FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER));

        key.setOnClickListener(x -> {
            x.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onDelete();
        });
        key.setOnLongClickListener(x -> {
            if (!inputBlocked) {
                entered.setLength(0);
                updateDots(false);
            }
            return true;
        });
        return key;
    }

    // ================================================================== helpers

    private FrameLayout.LayoutParams matchParent() {
        return new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
    }

    private void hideKeyboard() {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null && root != null) {
            imm.hideSoftInputFromWindow(root.getWindowToken(), 0);
        }
        if (urlField != null) urlField.clearFocus();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
