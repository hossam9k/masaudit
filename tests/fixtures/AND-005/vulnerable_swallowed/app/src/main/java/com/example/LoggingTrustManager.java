package com.example;

class LoggingTrustManager implements X509TrustManager {
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try {
            system.checkServerTrusted(chain, authType);
        } catch (CertificateException e) {
            Log.w("Tls", "certificate problem", e);
        }
    }
}

class OnlyLogs implements X509TrustManager {
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
        Log.d("Tls", "checked " + chain.length);
    }
}
