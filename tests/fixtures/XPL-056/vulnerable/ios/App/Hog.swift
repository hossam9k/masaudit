import PostHog

func setup(config: PostHogConfig) {
    config.sessionReplay = true
    config.sessionReplayConfig.maskAllTextInputs = false
}
