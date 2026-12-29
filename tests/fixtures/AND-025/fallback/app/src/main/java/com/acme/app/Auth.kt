package com.acme.app

import androidx.biometric.BiometricPrompt

class Auth(private val prompt: BiometricPrompt) {
    fun show(info: BiometricPrompt.PromptInfo, crypto: BiometricPrompt.CryptoObject?) {
        crypto?.let { prompt.authenticate(info, it) } ?: prompt.authenticate(info)
    }

    fun showPlain(info: BiometricPrompt.PromptInfo) {
        prompt.authenticate(info)
    }
}
