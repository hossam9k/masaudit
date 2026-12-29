package com.example.bank;

public class RouteActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String next = getIntent().getStringExtra("next");
        try {
            Intent target = Intent.parseUri(next, 0);
            startActivity(target);
        } catch (URISyntaxException e) {
            finish();
        }
    }
}
