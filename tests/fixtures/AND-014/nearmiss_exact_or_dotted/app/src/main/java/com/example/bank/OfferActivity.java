package com.example.bank;

public class OfferActivity extends Activity {
    private static final Set<String> ALLOWED_HOSTS = Set.of("www.bank.com", "help.bank.com");

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Uri uri = getIntent().getData();
        if (uri != null && ALLOWED_HOSTS.contains(uri.getHost())) {
            webView.loadUrl(uri.toString());
        }
    }
}
