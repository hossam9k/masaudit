package com.demo

class SyncActivity : Activity() {
    override fun onStart() {
        super.onStart()
        ContextCompat.registerReceiver(this, SyncReceiver(), SyncReceiver.filter, ContextCompat.RECEIVER_EXPORTED)
    }

    class SyncReceiver : BroadcastReceiver() {
        companion object { val filter = IntentFilter("com.demo.SYNC_NOW") }
        override fun onReceive(context: Context, intent: Intent) {}
    }
}
