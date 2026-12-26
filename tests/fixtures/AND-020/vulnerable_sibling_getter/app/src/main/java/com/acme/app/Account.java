package com.acme.app;

class Account {
    private String key;

    String getKey() {
        return key;
    }

    long getKey(int version) {
        return version;
    }

    static class Entry {
        long getKey() {
            return 1;
        }
    }
}
