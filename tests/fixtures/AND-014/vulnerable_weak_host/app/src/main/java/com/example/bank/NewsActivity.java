package com.example.bank;

public class NewsActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String url = getIntent().getStringExtra("url");
        if (Uri.parse(url).getHost().endsWith("bank.co.uk")) {
            webView.loadUrl(url);
        }
    }
}
