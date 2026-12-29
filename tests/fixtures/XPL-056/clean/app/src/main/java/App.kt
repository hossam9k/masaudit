package app

fun start(context: Context) {
    SentryAndroid.init(context) { options ->
        options.sessionReplay.sessionSampleRate = 0.1
        options.sessionReplay.maskAllText = true
        // options.sessionReplay.maskAllText = false
        options.sessionReplay.maskAllImages = !BuildConfig.DEBUG
    }
}

fun images() = MPSessionReplayConfig(autoMaskedViews = mutableSetOf(AutoMaskedView.Image))
