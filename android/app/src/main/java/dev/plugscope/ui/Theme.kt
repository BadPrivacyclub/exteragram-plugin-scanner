package dev.plugscope.ui

import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.plugscope.R
import dev.plugscope.core.Severity
import dev.plugscope.core.Verdict

/** Role colors of one accent in light or dark mode: the accent, text on it, its container, text on the container. */
@Immutable
data class Tones(val color: Color, val onColor: Color, val container: Color, val onContainer: Color)

@Immutable
data class ToneSet(val light: Tones, val dark: Tones)

// Tonal palettes (tones 40/100/90/10 and 80/20/30/90) generated with material-color-utilities.
private val VerdictClean = ToneSet(
    light = Tones(Color(0xFF1B6D24), Color(0xFFFFFFFF), Color(0xFFA3F69C), Color(0xFF002204)),
    dark = Tones(Color(0xFF88D982), Color(0xFF003909), Color(0xFF005312), Color(0xFFA3F69C)),
)
private val VerdictCaution = ToneSet(
    light = Tones(Color(0xFF7B5800), Color(0xFFFFFFFF), Color(0xFFFFDEA6), Color(0xFF271900)),
    dark = Tones(Color(0xFFF7BD48), Color(0xFF412D00), Color(0xFF5D4200), Color(0xFFFFDEA6)),
)
private val VerdictSuspicious = ToneSet(
    light = Tones(Color(0xFFA83900), Color(0xFFFFFFFF), Color(0xFFFFDBCF), Color(0xFF380D00)),
    dark = Tones(Color(0xFFFFB59A), Color(0xFF5B1B00), Color(0xFF802A00), Color(0xFFFFDBCF)),
)
private val VerdictDangerous = ToneSet(
    light = Tones(Color(0xFFBA1A20), Color(0xFFFFFFFF), Color(0xFFFFDAD6), Color(0xFF410003)),
    dark = Tones(Color(0xFFFFB3AC), Color(0xFF680008), Color(0xFF930010), Color(0xFFFFDAD6)),
)
private val VerdictNeutral = ToneSet(
    light = Tones(Color(0xFF5D5D6D), Color(0xFFFFFFFF), Color(0xFFE2E1F3), Color(0xFF1A1B28)),
    dark = Tones(Color(0xFFC6C5D7), Color(0xFF2F2F3D), Color(0xFF454654), Color(0xFFE2E1F3)),
)

// Scheme generated from the launcher icon's crimson (#E94560) with the fidelity variant, which keeps the seed vivid.
private val BrandLight = lightColorScheme(
    primary = Color(0xFFB3193D), onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD63653), onPrimaryContainer = Color(0xFFFFFBFF),
    inversePrimary = Color(0xFFFFB2B7), secondary = Color(0xFF9A424C),
    onSecondary = Color(0xFFFFFFFF), secondaryContainer = Color(0xFFFE919B),
    onSecondaryContainer = Color(0xFF772733), tertiary = Color(0xFF006A42),
    onTertiary = Color(0xFFFFFFFF), tertiaryContainer = Color(0xFF008655),
    onTertiaryContainer = Color(0xFFF6FFF6), background = Color(0xFFFFF8F7),
    onBackground = Color(0xFF261819), surface = Color(0xFFFFF8F7),
    onSurface = Color(0xFF261819), surfaceVariant = Color(0xFFFFDADB),
    onSurfaceVariant = Color(0xFF5A4042), surfaceTint = Color(0xFFB71D3F),
    inverseSurface = Color(0xFF3D2C2D), inverseOnSurface = Color(0xFFFFECED),
    error = Color(0xFFBA1A1A), onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF93000A),
    outline = Color(0xFF8E7071), outlineVariant = Color(0xFFE2BEBF),
    scrim = Color(0xFF000000), surfaceBright = Color(0xFFFFF8F7),
    surfaceDim = Color(0xFFEED4D4), surfaceContainer = Color(0xFFFFE9E9),
    surfaceContainerHigh = Color(0xFFFDE2E2), surfaceContainerHighest = Color(0xFFF7DCDD),
    surfaceContainerLow = Color(0xFFFFF0F0), surfaceContainerLowest = Color(0xFFFFFFFF),
)
private val BrandDark = darkColorScheme(
    primary = Color(0xFFFFB2B7), onPrimary = Color(0xFF67001C),
    primaryContainer = Color(0xFFFC536D), onPrimaryContainer = Color(0xFF3E000D),
    inversePrimary = Color(0xFFB71D3F), secondary = Color(0xFFFFB2B7),
    onSecondary = Color(0xFF5E1421), secondaryContainer = Color(0xFF7F2D38),
    onSecondaryContainer = Color(0xFFFF9DA5), tertiary = Color(0xFF67DC9F),
    onTertiary = Color(0xFF003921), tertiaryContainer = Color(0xFF25A46D),
    onTertiaryContainer = Color(0xFF001F10), background = Color(0xFF1D1011),
    onBackground = Color(0xFFF7DCDD), surface = Color(0xFF1D1011),
    onSurface = Color(0xFFF7DCDD), surfaceVariant = Color(0xFF5A4042),
    onSurfaceVariant = Color(0xFFE2BEBF), surfaceTint = Color(0xFFFFB2B7),
    inverseSurface = Color(0xFFF7DCDD), inverseOnSurface = Color(0xFF3D2C2D),
    error = Color(0xFFFFB4AB), onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A), onErrorContainer = Color(0xFFFFDAD6),
    outline = Color(0xFFA9898A), outlineVariant = Color(0xFF5A4042),
    scrim = Color(0xFF000000), surfaceBright = Color(0xFF463536),
    surfaceDim = Color(0xFF1D1011), surfaceContainer = Color(0xFF2B1C1D),
    surfaceContainerHigh = Color(0xFF362627), surfaceContainerHighest = Color(0xFF413031),
    surfaceContainerLow = Color(0xFF261819), surfaceContainerLowest = Color(0xFF170B0C),
)

@OptIn(ExperimentalTextApi::class)
private fun roboto(weight: Int, width: Float = 100f) = Font(
    R.font.roboto_flex,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight), FontVariation.width(width)),
)

@OptIn(ExperimentalTextApi::class)
private fun jetbrains(weight: Int) = Font(
    R.font.jetbrains_mono,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight)),
)

val UiFont = FontFamily(roboto(400), roboto(500), roboto(600), roboto(700))
private val DisplayFont = FontFamily(roboto(600, 112f), roboto(700, 112f), roboto(800, 112f))
val CodeFont = FontFamily(jetbrains(400), jetbrains(600))

private fun style(family: FontFamily, weight: Int, size: Int, line: Int, tracking: Double = 0.0) =
    TextStyle(fontFamily = family, fontWeight = FontWeight(weight), fontSize = size.sp, lineHeight = line.sp, letterSpacing = tracking.sp)

private val AppTypography = Typography(
    displayLarge = style(DisplayFont, 700, 57, 64, -0.25),
    displayMedium = style(DisplayFont, 700, 45, 52),
    displaySmall = style(DisplayFont, 700, 36, 44),
    headlineLarge = style(DisplayFont, 700, 32, 40),
    headlineMedium = style(DisplayFont, 700, 28, 36),
    headlineSmall = style(DisplayFont, 700, 24, 32),
    titleLarge = style(UiFont, 600, 22, 28),
    titleMedium = style(UiFont, 600, 16, 24, 0.15),
    titleSmall = style(UiFont, 600, 14, 20, 0.1),
    bodyLarge = style(UiFont, 400, 16, 24, 0.3),
    bodyMedium = style(UiFont, 400, 14, 20, 0.2),
    bodySmall = style(UiFont, 400, 12, 16, 0.3),
    labelLarge = style(UiFont, 600, 14, 20, 0.1),
    labelMedium = style(UiFont, 600, 12, 16, 0.4),
    labelSmall = style(UiFont, 500, 11, 16, 0.5),
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val LocalDark = staticCompositionLocalOf { false }

/** colorStyle: "dynamic" (wallpaper colors) or "brand"; darkMode: "system", "light" or "dark". */
@Composable
fun PlugScopeTheme(colorStyle: String = "dynamic", darkMode: String = "system", content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = when (darkMode) {
        "light" -> false
        "dark" -> true
        else -> isSystemInDarkTheme()
    }
    val scheme = when {
        colorStyle == "brand" -> if (dark) BrandDark else BrandLight
        dark -> dynamicDarkColorScheme(context)
        else -> dynamicLightColorScheme(context)
    }
    val activity = context as? androidx.activity.ComponentActivity
    androidx.compose.runtime.SideEffect {
        // System bar icons follow the app theme, which can differ from the system one.
        val transparent = android.graphics.Color.TRANSPARENT
        activity?.enableEdgeToEdge(
            statusBarStyle = if (dark) androidx.activity.SystemBarStyle.dark(transparent) else androidx.activity.SystemBarStyle.light(transparent, transparent),
            navigationBarStyle = if (dark) androidx.activity.SystemBarStyle.dark(transparent) else androidx.activity.SystemBarStyle.light(transparent, transparent),
        )
    }
    CompositionLocalProvider(LocalDark provides dark) {
        MaterialTheme(colorScheme = scheme, typography = AppTypography, shapes = AppShapes, content = content)
    }
}

/** Whether the current theme is dark, which follows the app setting rather than only the system. */
val isDark: Boolean
    @Composable @ReadOnlyComposable get() = LocalDark.current

fun verdictTones(verdict: Verdict, dark: Boolean): Tones = when (verdict) {
    Verdict.CLEAN -> VerdictClean
    Verdict.CAUTION -> VerdictCaution
    Verdict.SUSPICIOUS -> VerdictSuspicious
    Verdict.DANGEROUS -> VerdictDangerous
    Verdict.ERROR -> VerdictNeutral
}.let { if (dark) it.dark else it.light }

fun severityTones(severity: Severity, dark: Boolean): Tones = when (severity) {
    Severity.INFO, Severity.LOW -> if (dark) VerdictNeutral.dark else VerdictNeutral.light
    Severity.MEDIUM -> verdictTones(Verdict.CAUTION, dark)
    Severity.HIGH -> verdictTones(Verdict.SUSPICIOUS, dark)
    Severity.CRITICAL -> verdictTones(Verdict.DANGEROUS, dark)
}

fun verdictColor(verdict: Verdict, dark: Boolean): Color = verdictTones(verdict, dark).color

fun severityColor(severity: Severity, dark: Boolean): Color = severityTones(severity, dark).color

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
        "data" -> R.string.category_data
        "telegram" -> R.string.category_telegram
        else -> R.string.category_other
    },
)

@Composable
fun UiText.resolve(): String = if (arg != null) stringResource(res, arg) else stringResource(res)
