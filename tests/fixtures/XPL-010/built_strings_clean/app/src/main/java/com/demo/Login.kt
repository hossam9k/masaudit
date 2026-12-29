package com.demo

import android.util.Log

class Login {
    fun length(password: String) {
        val message = "password has ${password.length} characters"
        Log.d("Login", message)
    }

    fun hashed(password: String) {
        val message = digest("$password")
        Log.d("Login", message)
    }

    fun otherFunction(name: String) {
        val message = "signed in as $name"
        Log.d("Login", message)
    }

    fun notLogged(password: String) {
        val body = "password=$password"
        api.send(body)
        Log.d("Login", "sent")
    }
}
