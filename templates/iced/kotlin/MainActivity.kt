package com.example.icedapp

import android.app.NativeActivity
import android.os.Bundle

class MainActivity : NativeActivity() {
    companion object {
        init {
            System.loadLibrary("crorust_iced")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }
}
