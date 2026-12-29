package com.example.bank;

public class OfferActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Uri uri = getIntent().getData();
        if (uri != null && uri.getHost().contains("bank.com")) {
            webView.loadUrl(uri.toString());
        }
    }
}
