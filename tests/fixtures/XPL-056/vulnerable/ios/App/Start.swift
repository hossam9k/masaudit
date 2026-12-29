import Sentry

func start() {
    SentrySDK.start { options in
        options.sessionReplay.sessionSampleRate = 1
        options.sessionReplay.maskAllImages = false
    }
}
