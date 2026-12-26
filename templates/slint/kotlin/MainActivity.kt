package com.example.slintapp

import android.app.NativeActivity
import android.os.Bundle

class MainActivity : NativeActivity() {
    companion object {
        init {
            System.loadLibrary("crorust_slint")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }
}
