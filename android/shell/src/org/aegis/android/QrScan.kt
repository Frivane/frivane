package org.aegis.android

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.foundation.clickable

@Composable
fun QrScanScreen(onFrame: (ByteArray, Int, Int) -> Unit, onClose: () -> Unit) {
    val palette = LocalPalette.current
    val text = LocalText.current
    Box(Modifier.fillMaxSize().background(palette.bg)) {
        AndroidView(
            factory = { context ->
                TextureView(context).also { view ->
                    val listener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(surface: android.graphics.SurfaceTexture, width: Int, height: Int) {
                            openCamera(context, Surface(surface), onFrame)
                        }
                        override fun onSurfaceTextureSizeChanged(surface: android.graphics.SurfaceTexture, width: Int, height: Int) = Unit
                        override fun onSurfaceTextureDestroyed(surface: android.graphics.SurfaceTexture): Boolean {
                            closeCamera()
                            return true
                        }
                        override fun onSurfaceTextureUpdated(surface: android.graphics.SurfaceTexture) = Unit
                    }
                    view.surfaceTextureListener = listener
                    if (view.isAvailable) {
                        view.surfaceTexture?.let { openCamera(context, Surface(it), onFrame) }
                    }
                }
            },
            modifier = Modifier.fillMaxSize(),
        )
        Text(
            "‹",
            color = palette.text,
            fontSize = 28.sp,
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(12.dp)
                .size(48.dp)
                .semantics {
                    role = Role.Button
                    contentDescription = text("cd_back")
                }
                .clickable(role = Role.Button, onClick = {
                    closeCamera()
                    onClose()
                }),
        )
    }
    DisposableEffect(Unit) {
        onDispose { closeCamera() }
    }
}

private var camera: CameraDevice? = null
private var session: CameraCaptureSession? = null
private var reader: ImageReader? = null
private var thread: HandlerThread? = null
private var lastFrame = 0L

@SuppressLint("MissingPermission")
private fun openCamera(context: Context, preview: Surface, onFrame: (ByteArray, Int, Int) -> Unit) {
    closeCamera()
    val manager = context.getSystemService(CameraManager::class.java) ?: return
    val id = manager.cameraIdList.firstOrNull() ?: return
    val worker = HandlerThread("aegis-qr")
    worker.start()
    thread = worker
    val handler = Handler(worker.looper)
    val images = ImageReader.newInstance(640, 480, ImageFormat.YUV_420_888, 2)
    images.setOnImageAvailableListener({ source ->
        val image = source.acquireLatestImage() ?: return@setOnImageAvailableListener
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastFrame < 250) {
            image.close()
            return@setOnImageAvailableListener
        }
        lastFrame = now
        try {
            val plane = image.planes[0]
            val buffer = plane.buffer
            val row = plane.rowStride
            val step = plane.pixelStride
            val width = image.width
            val height = image.height
            val packed = ByteArray(width * height)
            for (y in 0 until height) {
                val start = y * row
                for (x in 0 until width) {
                    val index = start + x * step
                    if (index >= buffer.limit()) {
                        break
                    }
                    packed[y * width + x] = buffer.get(index)
                }
            }
            val (pixels, outW, outH) = scaleDown(packed, width, height, 480)
            onFrame(pixels, outW, outH)
        } catch (_: RuntimeException) {
        } finally {
            image.close()
        }
    }, handler)
    reader = images
    try {
        manager.openCamera(id, object : CameraDevice.StateCallback() {
        override fun onOpened(device: CameraDevice) {
            camera = device
            val targets = listOf(preview, images.surface)
            device.createCaptureSession(targets, object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(capture: CameraCaptureSession) {
                    session = capture
                    val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                    request.addTarget(preview)
                    request.addTarget(images.surface)
                    capture.setRepeatingRequest(request.build(), null, handler)
                }
                override fun onConfigureFailed(capture: CameraCaptureSession) = Unit
            }, handler)
        }
        override fun onDisconnected(device: CameraDevice) {
            device.close()
        }
        override fun onError(device: CameraDevice, error: Int) {
            device.close()
        }
    }, handler)
    } catch (_: RuntimeException) {
    }
}

private fun closeCamera() {
    session?.close()
    session = null
    camera?.close()
    camera = null
    reader?.close()
    reader = null
    thread?.quitSafely()
    thread = null
}

private fun scaleDown(pixels: ByteArray, width: Int, height: Int, maxSide: Int): Triple<ByteArray, Int, Int> {
    val longest = maxOf(width, height)
    if (longest <= maxSide) {
        return Triple(pixels, width, height)
    }
    val scale = longest.toFloat() / maxSide
    val outW = (width / scale).toInt().coerceAtLeast(1)
    val outH = (height / scale).toInt().coerceAtLeast(1)
    val out = ByteArray(outW * outH)
    for (y in 0 until outH) {
        val srcY = (y * scale).toInt().coerceAtMost(height - 1)
        for (x in 0 until outW) {
            val srcX = (x * scale).toInt().coerceAtMost(width - 1)
            out[y * outW + x] = pixels[srcY * width + srcX]
        }
    }
    return Triple(out, outW, outH)
}
