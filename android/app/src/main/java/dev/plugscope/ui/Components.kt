package dev.plugscope.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.plugscope.core.Severity
import dev.plugscope.core.Verdict

@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = color,
        style = MaterialTheme.typography.labelMedium,
        fontWeight = FontWeight.SemiBold,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 3.dp),
    )
}

/** JetBrains Mono turns "->" and similar into ligatures, which misreads as code. */
const val NO_LIGATURES = "liga 0, calt 0"

/** Dalvik descriptor to readable Java: Ljava/net/URL;->openConnection()Ljava/net/URLConnection; becomes java.net.URL.openConnection(). */
fun prettySig(sig: String): String {
    val m = Regex("""^L([^;]+);->([^(\s]+)(\(.*)?$""").find(sig.trim()) ?: return sig.removePrefix("L").replace('/', '.').replace(";", "")
    val owner = m.groupValues[1].replace('/', '.')
    val call = if (m.groupValues[3].isNotEmpty()) "()" else ""
    return "$owner.${m.groupValues[2]}$call"
}

/** A filled label in the container color of a tone set, readable on any surface. */
@Composable
fun ToneChip(text: String, tones: Tones, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = tones.onContainer,
        style = MaterialTheme.typography.labelMedium,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(tones.container)
            .padding(horizontal = 10.dp, vertical = 4.dp),
    )
}

@Composable
fun VerdictPill(verdict: Verdict, score: Int? = null) {
    ToneChip(if (score != null && verdict != Verdict.CLEAN) "${verdictLabel(verdict)} · $score" else verdictLabel(verdict), verdictTones(verdict, isDark))
}

@Composable
fun SeverityPill(severity: Severity) {
    ToneChip(severityLabel(severity), severityTones(severity, isDark))
}

@Composable
fun FactChip(text: String, onClick: () -> Unit) {
    AssistChip(onClick = onClick, label = { Text(text) }, shape = RoundedCornerShape(50), border = null,
        colors = AssistChipDefaults.assistChipColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh))
}

@Composable
fun LinkChip(text: String, icon: ImageVector, onClick: () -> Unit) {
    AssistChip(
        onClick = onClick,
        label = { Text(text, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        leadingIcon = { Icon(icon, null, Modifier.size(AssistChipDefaults.IconSize)) },
        shape = RoundedCornerShape(50),
    )
}

@Composable
fun StatusDot(ok: Boolean?) {
    val color = when (ok) {
        true -> verdictColor(Verdict.CLEAN, isDark)
        false -> verdictColor(Verdict.DANGEROUS, isDark)
        null -> MaterialTheme.colorScheme.outline
    }
    Spacer(Modifier.size(10.dp).clip(CircleShape).background(color))
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(start = 4.dp, top = 14.dp, bottom = 4.dp),
    )
}

@Composable
fun InfoCard(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { content() }
    }
}

@Composable
fun KeyValue(key: String, value: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Text(key, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(110.dp))
        Text(value, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
    }
}

@Composable
fun Mono(text: String, maxLines: Int = Int.MAX_VALUE, color: Color = MaterialTheme.colorScheme.onSurface) {
    Text(
        text,
        fontFamily = CodeFont,
        style = androidx.compose.ui.text.TextStyle(fontFeatureSettings = NO_LIGATURES),
        fontSize = 12.sp,
        lineHeight = 16.sp,
        color = color,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
    )
}
