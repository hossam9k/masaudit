package com.demo

class NfcActivity : Activity() {
    private val adapterReceiver = AdapterReceiver()

    override fun onStart() {
        super.onStart()
        ContextCompat.registerReceiver(this, adapterReceiver, AdapterReceiver.filter, ContextCompat.RECEIVER_EXPORTED)
    }

    class AdapterReceiver : BroadcastReceiver() {
        companion object { val filter = IntentFilter("android.nfc.action.ADAPTER_STATE_CHANGED") }
        override fun onReceive(context: Context, intent: Intent) {}
    }
}
