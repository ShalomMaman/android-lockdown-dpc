package com.example.lockdowndpc.devicematrix;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/**
 * An ordinary app for an app tile, shipped in the test APK (its own package,
 * so it opens in its own task the way a school app does). It does nothing.
 */
public final class TileStandInActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView text = new TextView(this);
        text.setText("Tile stand-in");
        setContentView(text);
    }
}
