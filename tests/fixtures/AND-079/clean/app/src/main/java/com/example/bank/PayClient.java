package com.example.bank;

public class PayClient extends WebViewClient {
    @Override
    public boolean shouldOverrideUrlLoading(WebView view, String url) {
        try {
            Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);
            intent.addCategory(Intent.CATEGORY_BROWSABLE);
            intent.setComponent(null);
            intent.setSelector(null);
            view.getContext().startActivity(intent);
        } catch (URISyntaxException e) {
            return false;
        }
        return true;
    }
}
