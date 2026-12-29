package com.example;

class CompositeTrustManager implements X509TrustManager {
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try {
            system.checkServerTrusted(chain, authType);
        } catch (CertificateException e) {
            Log.w("Tls", "not a public CA, trying our own", e);
            own.checkServerTrusted(chain, authType);
        }
    }
}

class Rethrows implements X509TrustManager {
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        try {
            system.checkServerTrusted(chain, authType);
        } catch (CertificateException e) {
            Log.w("Tls", "certificate problem", e);
            throw e;
        }
    }
}

class Pins implements X509TrustManager {
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        Log.d("Tls", "checking");
        if (!pins.contains(sha256(chain[0]))) throw new CertificateException("pin");
    }
}
