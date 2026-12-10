package com.v2ray.ang.ui.mobile

import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.v2ray.ang.core.AetherIdentityManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.File

@Composable
internal fun NeomReportButton() {
    val context = LocalContext.current
    var open by remember { mutableStateOf(false) }
    TextButton(onClick = { open = true }) { Text("NEOM") }
    if (!open) return
    var report by remember { mutableStateOf("") }
    LaunchedEffect(context) {
        val file = File(AetherIdentityManager.workDir(context), "neom-status.txt")
        while (true) {
            report = withContext(Dispatchers.IO) {
                runCatching {
                    if (file.length() !in 1L..16384L) "" else
                        android.text.format.DateFormat.format("yyyy-MM-dd HH:mm:ss", file.lastModified()).toString() +
                            "\n" + file.readText()
                }.getOrDefault("")
            }
            delay(3000)
        }
    }
    AlertDialog(onDismissRequest = { open = false }, title = { Text("NEOM") },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) {
            Text(report.ifEmpty { "Waiting for the first path report…" })
        } },
        confirmButton = { TextButton(enabled = report.isNotEmpty(), onClick = {
            val share = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,report)
            context.startActivity(Intent.createChooser(share,null))
        }) { Text("Share report") } },
        dismissButton = { TextButton(onClick = { open = false }) { Text("Close") } })
}
