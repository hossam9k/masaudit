package app

fun start(context: Context) {
    SentryAndroid.init(context) { options ->
        options.sessionReplay.sessionSampleRate = 1.0
        options.sessionReplay.maskAllImages = false
        options.sessionReplay.maskAllText = false
    }
}
