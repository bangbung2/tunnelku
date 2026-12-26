package com.tunnelku;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Split-tunneling picker: choose which apps use (or bypass) the tunnel. */
public final class AppsActivity extends Activity {
    private Spinner modeSp;
    private LinearLayout listRoot;
    private final Map<String, CheckBox> checks = new LinkedHashMap<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        float density = getResources().getDisplayMetrics().density;
        int pad = (int) (16 * density);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Split tunneling");
        title.setTextSize(20);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        root.addView(title);

        TextView hint = new TextView(this);
        hint.setText("Mode 'Semua aplikasi' mengabaikan daftar ini. Perubahan berlaku setelah tunnel dihubungkan ulang.");
        hint.setTextSize(12);
        root.addView(hint);

        modeSp = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_item, Arrays.asList(Settings.SPLIT_LABELS));
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        modeSp.setAdapter(ad);
        modeSp.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        String curMode = Settings.getString(this, "splitMode", "all");
        for (int i = 0; i < Settings.SPLIT_MODES.length; i++) {
            if (Settings.SPLIT_MODES[i].equals(curMode)) {
                modeSp.setSelection(i);
            }
        }
        root.addView(modeSp);

        listRoot = new LinearLayout(this);
        listRoot.setOrientation(LinearLayout.VERTICAL);
        ScrollView sv = new ScrollView(this);
        sv.addView(listRoot);
        sv.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(sv);

        Button save = new Button(this);
        save.setText("Simpan");
        save.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        save.setOnClickListener(v -> {
            saveNow();
            finish();
        });
        root.addView(save);

        setContentView(root);
        buildAppList();
        reloadChecks();
        modeSp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, android.view.View view, int pos, long id) {
                reloadChecks();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
    }

    private String currentMode() {
        return Settings.SPLIT_MODES[modeSp.getSelectedItemPosition()];
    }

    private void buildAppList() {
        PackageManager pm = getPackageManager();
        Intent mainIntent = new Intent(Intent.ACTION_MAIN);
        mainIntent.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> ris = pm.queryIntentActivities(mainIntent, 0);
        Map<String, String> labelByPkg = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (ResolveInfo ri : ris) {
            String pkg = ri.activityInfo.packageName;
            if (!labelByPkg.containsKey(pkg)) {
                String label = ri.loadLabel(pm).toString();
                labelByPkg.put(pkg, label);
            }
        }
        // sort by label for display
        Map<String, String> sorted = new LinkedHashMap<>();
        labelByPkg.entrySet().stream()
                .sorted(Comparator.comparing(Map.Entry::getValue, String.CASE_INSENSITIVE_ORDER))
                .forEach(e -> sorted.put(e.getKey(), e.getValue()));
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            CheckBox cb = new CheckBox(this);
            cb.setText(e.getValue() + " (" + e.getKey() + ")");
            checks.put(e.getKey(), cb);
            listRoot.addView(cb);
        }
    }

    private void reloadChecks() {
        String mode = currentMode();
        String key = "blocked".equals(mode) ? "blockedApps" : "allowedApps";
        Set<String> sel = Settings.getSet(this, key);
        for (Map.Entry<String, CheckBox> e : checks.entrySet()) {
            e.getValue().setChecked(sel.contains(e.getKey()));
        }
    }

    private void saveNow() {
        String mode = currentMode();
        Settings.putString(this, "splitMode", mode);
        String key = "blocked".equals(mode) ? "blockedApps" : "allowedApps";
        Set<String> out = new HashSet<>();
        for (Map.Entry<String, CheckBox> e : checks.entrySet()) {
            if (e.getValue().isChecked()) {
                out.add(e.getKey());
            }
        }
        Settings.putSet(this, key, out);
    }
}
