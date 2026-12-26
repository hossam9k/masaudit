package com.shop;

import android.util.Log;

public class Masked {
    void confirm(String pan, String strPanMask, Issuer issuer, String track2, String cardNumber) {
        Log.d("Ecr", "Card Number:" + strPanMask);
        Log.i(TAG, "find[pan=" + PanUtils.maskCardNo(pan, PanUtils.DEFAULT_PATTERN) + ",brand=" + issuer.getBrand());
        Log.i(TAG, "onConfirmCardNo[IssuerName=" + issuer.getIssuerName() + "]");
        Log.d(TAG, "track2 length " + track2.length());
        Log.d(TAG, "PAN: " + pan.replaceAll("\\d(?=\\d{4})", "*"));
        Log.d(TAG, "ends in " + pan.substring(pan.length() - 4));
        Log.d(TAG, "paying with " + maskCard(cardNumber));
        Log.d(TAG, "card number invalid: " + issuer.getErrorMessage());
        LogUtil.d(TAG, "token " + fcmToken);
    }
}
