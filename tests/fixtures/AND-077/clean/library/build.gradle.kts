plugins { id("com.android.library") }
android { buildTypes { release { signingConfig = signingConfigs.getByName("debug") } } }
