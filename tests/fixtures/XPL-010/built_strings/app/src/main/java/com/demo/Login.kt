package com.demo

import android.util.Log

class Login {
    fun withTemplate(password: String) {
        val message = "password=$password"
        Log.d("Login", message)
    }

    fun withPlus(user: User) {
        val line = "signing in with " + user.password
        Log.i("Login", "start: $line")
    }
}
