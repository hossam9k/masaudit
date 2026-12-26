package com.shop;

import android.util.Log;

public class Emv {
    void confirm(String[] pan, String pinBlockStr, String cvv) {
        Log.d("onConfirmCardNo", "pan: " + pan[0]);
        LogUtil.e(Constant.TAG, "pinBlock:" + pinBlockStr);
        LogUtil.e(TAG, String.format(Locale.US, "code:%s", cvv));
    }
}
