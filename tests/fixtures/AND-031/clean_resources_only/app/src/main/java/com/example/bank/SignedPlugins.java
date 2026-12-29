package com.example.bank;

class SignedPlugins {
    ClassLoader load(Context context, String name) throws Exception {
        PackageManager pm = context.getPackageManager();
        if (!pm.hasSigningCertificate(name, PLUGIN_CERT, PackageManager.CERT_INPUT_SHA256)) {
            throw new SecurityException(name);
        }
        return context.createPackageContext(name, Context.CONTEXT_INCLUDE_CODE).getClassLoader();
    }
}
