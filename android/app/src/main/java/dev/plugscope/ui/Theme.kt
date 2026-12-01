package dev.plugscope.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import dev.plugscope.R
import dev.plugscope.core.Severity
import dev.plugscope.core.Verdict

@Composable
fun PlugScopeTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val scheme = if (isSystemInDarkTheme()) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    MaterialTheme(colorScheme = scheme, content = content)
}

fun verdictColor(verdict: Verdict, dark: Boolean): Color = when (verdict) {
    Verdict.CLEAN -> if (dark) Color(0xFF6FD08C) else Color(0xFF1E7B3A)
    Verdict.CAUTION -> if (dark) Color(0xFFE8C65A) else Color(0xFF8A6A00)
    Verdict.SUSPICIOUS -> if (dark) Color(0xFFFF9F59) else Color(0xFFB34E00)
    Verdict.DANGEROUS -> if (dark) Color(0xFFFF6B6B) else Color(0xFFC0262D)
    Verdict.ERROR -> if (dark) Color(0xFFB0B0B0) else Color(0xFF5F5F5F)
}

fun severityColor(severity: Severity, dark: Boolean): Color = when (severity) {
    Severity.INFO -> if (dark) Color(0xFF9DB4D8) else Color(0xFF3D5A80)
    Severity.LOW -> if (dark) Color(0xFF8FD3C8) else Color(0xFF136F63)
    Severity.MEDIUM -> verdictColor(Verdict.CAUTION, dark)
    Severity.HIGH -> verdictColor(Verdict.SUSPICIOUS, dark)
    Severity.CRITICAL -> verdictColor(Verdict.DANGEROUS, dark)
}

@Composable
fun verdictLabel(verdict: Verdict): String = stringResource(
    when (verdict) {
        Verdict.CLEAN -> R.string.verdict_clean
        Verdict.CAUTION -> R.string.verdict_caution
        Verdict.SUSPICIOUS -> R.string.verdict_suspicious
        Verdict.DANGEROUS -> R.string.verdict_dangerous
        Verdict.ERROR -> R.string.verdict_error
    },
)

@Composable
fun severityLabel(severity: Severity): String = stringResource(
    when (severity) {
        Severity.INFO -> R.string.severity_info
        Severity.LOW -> R.string.severity_low
        Severity.MEDIUM -> R.string.severity_medium
        Severity.HIGH -> R.string.severity_high
        Severity.CRITICAL -> R.string.severity_critical
    },
)

@Composable
fun categoryLabel(category: String): String = stringResource(
    when (category) {
        "code" -> R.string.category_code
        "account" -> R.string.category_account
        "messages" -> R.string.category_messages
        "network" -> R.string.category_network
        "files" -> R.string.category_files
        "device" -> R.string.category_device
        "stealth" -> R.string.category_stealth
        "app" -> R.string.category_app
        "packages" -> R.string.category_packages
        else -> R.string.category_other
    },
)

@Composable
fun UiText.resolve(): String = if (arg != null) stringResource(res, arg) else stringResource(res)
