package com.acme.app;

public class Logs {
    void signIn(String password) {
        android.util.Log.d("auth", "password=" + password);
    }
}
