package com.alohabooster;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 100;

    static class AppItem {
        String pkg;
        String label;
    }

    private SharedPreferences prefs;
    private final Set<String> selected = new HashSet<>();
    private final List<AppItem> apps = new ArrayList<>();
    private String alohaPkg = null;

    private TextView status;
    private Button toggle;
    private CheckBox autoStop;
    private final Handler h = new Handler(Looper.getMainLooper());
    private Runnable afterVpn;
    private boolean launched = false;

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            refresh();
            h.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("p", MODE_PRIVATE);
        selected.addAll(prefs.getStringSet("sel", new HashSet<>()));
        loadApps();
        if (alohaPkg != null && !prefs.getBoolean("init", false)) {
            selected.add(alohaPkg);
            prefs.edit().putBoolean("init", true).apply();
            save();
        }
        buildUi();
    }

    private void loadApps() {
        PackageManager pm = getPackageManager();
        Intent main = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> list = pm.queryIntentActivities(main, 0);
        Set<String> seen = new HashSet<>();
        for (ResolveInfo ri : list) {
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName()) || !seen.add(pkg)) continue;
            AppItem a = new AppItem();
            a.pkg = pkg;
            a.label = String.valueOf(ri.loadLabel(pm));
            apps.add(a);
        }
        Collections.sort(apps, (x, y) -> x.label.compareToIgnoreCase(y.label));
        for (AppItem a : apps) {
            if (a.pkg.equals("com.aloha.browser") || a.label.toLowerCase().contains("aloha")) {
                alohaPkg = a.pkg;
                break;
            }
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private void buildUi() {
        ScrollView sv = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(18), dp(18), dp(24));
        sv.addView(root);
        sv.setOnApplyWindowInsetsListener((v, in) -> {
            int t, bt;
            if (Build.VERSION.SDK_INT >= 30) {
                Insets i = in.getInsets(WindowInsets.Type.systemBars());
                t = i.top;
                bt = i.bottom;
            } else {
                t = in.getSystemWindowInsetTop();
                bt = in.getSystemWindowInsetBottom();
            }
            v.setPadding(0, t, 0, bt);
            return in;
        });

        TextView title = new TextView(this);
        title.setText("Aloha Booster");
        title.setTextSize(26);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        status = new TextView(this);
        status.setTextSize(15);
        status.setTextColor(Color.WHITE);
        status.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(-1, -2);
        sp.topMargin = dp(14);
        root.addView(status, sp);

        Button open = new Button(this);
        if (alohaPkg != null) {
            open.setText("Mở Aloha (tự bật VPN)");
            open.setOnClickListener(v -> launchApp(alohaPkg));
        } else {
            open.setText("Chưa tìm thấy Aloha - hãy cài Aloha trước");
            open.setEnabled(false);
        }
        root.addView(open, new LinearLayout.LayoutParams(-1, dp(56)));

        toggle = new Button(this);
        toggle.setOnClickListener(v -> {
            if (DnsVpnService.running) stopVpn();
            else connectThen(null);
        });
        root.addView(toggle, new LinearLayout.LayoutParams(-1, dp(52)));

        autoStop = new CheckBox(this);
        autoStop.setText("Tự ngắt VPN khi quay lại app này");
        autoStop.setChecked(prefs.getBoolean("autostop", true));
        autoStop.setOnCheckedChangeListener((c, on) -> prefs.edit().putBoolean("autostop", on).apply());
        root.addView(autoStop);

        TextView note = new TextView(this);
        note.setText("Chỉ truy vấn DNS của các app được tick bên dưới đi qua VPN riêng (Cloudflare/Google DoH). "
                + "Dữ liệu trang/video vẫn đi thẳng nên không chậm. Zalo, ngân hàng, game không bị ảnh hưởng.");
        note.setTextSize(13);
        note.setTextColor(Color.DKGRAY);
        note.setPadding(0, dp(6), 0, dp(10));
        root.addView(note);

        TextView hdr = new TextView(this);
        hdr.setText("Ứng dụng đi qua VPN riêng");
        hdr.setTextSize(17);
        hdr.setTypeface(Typeface.DEFAULT_BOLD);
        hdr.setPadding(0, dp(8), 0, dp(4));
        root.addView(hdr);

        for (AppItem a : apps) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            CheckBox cb = new CheckBox(this);
            cb.setText(a.label);
            cb.setChecked(selected.contains(a.pkg));
            cb.setOnCheckedChangeListener((c, on) -> {
                if (on) selected.add(a.pkg);
                else selected.remove(a.pkg);
                save();
                if (DnsVpnService.running) doStart();
            });
            row.addView(cb, new LinearLayout.LayoutParams(0, -2, 1f));
            Button ob = new Button(this);
            ob.setText("Mở");
            ob.setOnClickListener(v -> launchApp(a.pkg));
            row.addView(ob, new LinearLayout.LayoutParams(dp(80), dp(44)));
            root.addView(row);
        }
        setContentView(sv);
    }

    private void save() {
        prefs.edit().putStringSet("sel", new HashSet<>(selected)).apply();
    }

    private void refresh() {
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(14));
        if (DnsVpnService.running) {
            bg.setColor(Color.parseColor("#2E7D32"));
            status.setText("● Đã kết nối VPN riêng\n" + DnsVpnService.allowed.size()
                    + " app đang dùng VPN • " + DnsVpnService.queries.get() + " truy vấn DNS đã xử lý");
            toggle.setText("Tắt VPN");
        } else {
            bg.setColor(Color.parseColor("#616161"));
            status.setText("○ Chưa kết nối\nMọi app đang dùng mạng bình thường");
            toggle.setText("Bật VPN");
        }
        status.setBackground(bg);
    }

    private void doStart() {
        if (selected.isEmpty()) {
            Toast.makeText(this, "Hãy tick ít nhất 1 ứng dụng", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent i = new Intent(this, DnsVpnService.class);
        i.setAction(DnsVpnService.ACTION_START);
        i.putStringArrayListExtra(DnsVpnService.EXTRA_PKGS, new ArrayList<>(selected));
        startService(i);
    }

    private void stopVpn() {
        Intent i = new Intent(this, DnsVpnService.class);
        i.setAction(DnsVpnService.ACTION_STOP);
        startService(i);
    }

    private void connectThen(Runnable after) {
        afterVpn = after;
        Intent p = VpnService.prepare(this);
        if (p != null) {
            startActivityForResult(p, REQ_VPN);
        } else {
            doStart();
            runAfter();
        }
    }

    private void runAfter() {
        if (afterVpn != null) {
            Runnable r = afterVpn;
            afterVpn = null;
            h.postDelayed(r, 900);
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN) {
            if (res == RESULT_OK) {
                doStart();
                runAfter();
            } else {
                afterVpn = null;
                Toast.makeText(this, "Bạn cần cho phép VPN", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void launchApp(String pkg) {
        if (!selected.contains(pkg)) {
            selected.add(pkg);
            save();
        }
        Runnable go = () -> {
            Intent li = getPackageManager().getLaunchIntentForPackage(pkg);
            if (li != null) {
                launched = true;
                startActivity(li);
            }
        };
        if (DnsVpnService.running && DnsVpnService.allowed.contains(pkg)) {
            go.run();
        } else {
            connectThen(go);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (launched) {
            launched = false;
            if (autoStop.isChecked() && DnsVpnService.running) stopVpn();
        }
        h.post(ticker);
    }

    @Override
    protected void onPause() {
        super.onPause();
        h.removeCallbacks(ticker);
    }
}
