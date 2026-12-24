package com.example.gpuiapp

import android.app.NativeActivity
import android.os.Bundle

class MainActivity : NativeActivity() {
    companion object {
        init {
            System.loadLibrary("crorust_gpui")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }
}
