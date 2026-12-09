# Debug builds are not minified. Keep the JNI class names stable if a release
# build is ever shrunk.
-keep class org.aegis.android.AegisNative { *; }
-keep class org.aegis.android.AegisVpnService { *; }
-keep class org.aegis.android.AegisTileService { *; }
-keep class org.aegis.android.BootStartReceiver { *; }
-keep class org.aegis.android.DeviceKeystore { *; }
-keep class org.aegis.android.WatchdogReceiver { *; }
-keep class org.aegis.android.AegisApp { *; }
