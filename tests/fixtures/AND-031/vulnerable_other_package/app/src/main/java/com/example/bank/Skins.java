package com.example.bank;

class Skins {
    ClassLoader load(Context context, String name) throws Exception {
        Context other = context.createPackageContext(name,
                Context.CONTEXT_IGNORE_SECURITY | Context.CONTEXT_INCLUDE_CODE);
        return other.getClassLoader();
    }
}
