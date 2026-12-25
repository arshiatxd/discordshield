package com.discordshield.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.discordshield.app.engine.UpdateInfo
import com.discordshield.app.model.RegionOption
import com.discordshield.app.ui.theme.ShieldColors

@Composable
fun RegionDropdownOverlay(
    regions: List<RegionOption>,
    selectedCode: String,
    onSelect: (RegionOption) -> Unit,
    onDismiss: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0x66000000))
            .clickable(
                indication = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick = onDismiss
            ),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .width(272.dp)
                .heightIn(max = 396.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(ShieldColors.SurfaceDark)
                .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(22.dp))
                .padding(6.dp)
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick = {}
                )
        ) {
            LazyColumn {
                items(regions, key = { it.code }) { region ->
                    val selected = region.code == selectedCode
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(40.dp)
                            .padding(vertical = 1.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (selected) ShieldColors.SelectedTint else Color.Transparent)
                            .clickable { onSelect(region) }
                            .padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RegionFlag(region.code)
                        Spacer(modifier = Modifier.width(12.dp))
                        Text(
                            text = region.name,
                            color = if (selected) Color.White else ShieldColors.TextSecondary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        if (selected) {
                            Canvas(modifier = Modifier.size(12.dp)) {
                                val p = Path().apply {
                                    moveTo(size.width * 0.1f, size.height * 0.5f)
                                    lineTo(size.width * 0.42f, size.height * 0.82f)
                                    lineTo(size.width * 0.92f, size.height * 0.18f)
                                }
                                drawPath(
                                    p,
                                    color = ShieldColors.BlurpleLight,
                                    style = Stroke(width = 1.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun MenuOverlay(
    onCopyDiagnostics: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onDismiss: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .clickable(
                indication = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick = onDismiss
            ),
        contentAlignment = Alignment.TopEnd
    ) {
        Column(
            modifier = Modifier
                .padding(top = 64.dp, end = 22.dp)
                .width(204.dp)
                .clip(RoundedCornerShape(18.dp))
                .background(ShieldColors.SurfaceDark)
                .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(18.dp))
                .padding(6.dp)
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick = {}
                )
        ) {
            MenuRow("Copy Diagnostics", onCopyDiagnostics)
            MenuRow("Privacy Policy", onOpenPrivacy)
        }
    }
}

@Composable
private fun MenuRow(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.CenterStart
    ) {
        Text(
            text = label,
            color = ShieldColors.TextSecondary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
fun PrivacyModalOverlay(
    onOpenGitHub: () -> Unit,
    onClose: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(ShieldColors.ModalScrim)
            .clickable(
                indication = null,
                interactionSource = remember { MutableInteractionSource() },
                onClick = onClose
            ),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .width(316.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(ShieldColors.SurfaceDark)
                .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(24.dp))
                .padding(horizontal = 22.dp, vertical = 20.dp)
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick = {}
                )
        ) {
            Text(
                text = "Privacy Policy",
                color = ShieldColors.TextPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Discord Shield runs entirely on your device.",
                color = ShieldColors.TextSecondary,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = buildAnnotatedString {
                    withStyle(SpanStyle(color = ShieldColors.TextSecondary, fontWeight = FontWeight.SemiBold)) {
                        append("Zero data collection. ")
                    }
                    append("Your account credentials, messages, voice audio, and browsing activity are never collected, logged, or sent to any third party. Update checks only ask GitHub for the latest release number.")
                },
                color = ShieldColors.TextMuted,
                fontSize = 11.8.sp,
                lineHeight = 16.5.sp
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = buildAnnotatedString {
                    withStyle(SpanStyle(color = ShieldColors.TextSecondary, fontWeight = FontWeight.SemiBold)) {
                        append("Local zero-server filtering. ")
                    }
                    append("Discord Shield uses Android's local VpnService solely to pass packets through the on-device ByeDPI engine and encrypted DoH DNS without any external VPN server.")
                },
                color = ShieldColors.TextMuted,
                fontSize = 11.8.sp,
                lineHeight = 16.5.sp
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row {
                Text(
                    text = "Open source on ",
                    color = ShieldColors.TextMuted,
                    fontSize = 11.8.sp
                )
                Text(
                    text = "GitHub",
                    color = ShieldColors.BlurpleLight,
                    fontSize = 11.8.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.clickable(onClick = onOpenGitHub)
                )
                Text(
                    text = ".",
                    color = ShieldColors.TextMuted,
                    fontSize = 11.8.sp
                )
            }
            Spacer(modifier = Modifier.height(16.dp))
            PillActionButton(
                label = "Close",
                color = ShieldColors.Blurple,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(40.dp),
                onClick = onClose
            )
        }
    }
}

@Composable
fun UpdateModalOverlay(
    info: UpdateInfo,
    currentVersion: String,
    downloading: Boolean,
    progress: Float,
    statusText: String,
    primaryLabel: String,
    onLater: () -> Unit,
    onUpdate: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(ShieldColors.ModalScrim),
        contentAlignment = Alignment.Center
    ) {
        Column(
            modifier = Modifier
                .width(316.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(ShieldColors.SurfaceDark)
                .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(24.dp))
                .padding(horizontal = 22.dp, vertical = 20.dp)
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(10.dp))
                    .background(ShieldColors.SelectedTint)
                    .padding(horizontal = 10.dp, vertical = 3.dp)
            ) {
                Text(
                    text = "UPDATE AVAILABLE",
                    color = ShieldColors.BlurpleLight,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Discord Shield v${info.version}",
                color = ShieldColors.TextPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "You are on v$currentVersion. The APK downloads into temporary cache, prompts Android to update in place, and clears afterward.",
                color = ShieldColors.TextMuted,
                fontSize = 11.8.sp,
                lineHeight = 16.5.sp
            )
            if (info.notes.isNotBlank()) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = info.notes,
                    color = ShieldColors.TextNotes,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    maxLines = 5,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (downloading || statusText.isNotBlank()) {
                Spacer(modifier = Modifier.height(10.dp))
                if (downloading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(ShieldColors.SurfaceCardBorder)
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(progress.coerceIn(0f, 1f))
                                .height(6.dp)
                                .clip(RoundedCornerShape(3.dp))
                                .background(ShieldColors.Blurple)
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                }
                Text(
                    text = statusText,
                    color = ShieldColors.TextMuted,
                    fontSize = 11.5.sp
                )
            }
            Spacer(modifier = Modifier.height(14.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                PillActionButton(
                    label = if (downloading) "Cancel" else "Later",
                    color = ShieldColors.TrackOff,
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                    onClick = onLater
                )
                PillActionButton(
                    label = if (downloading) "Downloading..." else primaryLabel,
                    color = ShieldColors.Blurple,
                    enabled = !downloading,
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp),
                    onClick = onUpdate
                )
            }
        }
    }
}

@Composable
fun PillActionButton(
    label: String,
    color: Color,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(24.dp))
            .background(if (enabled) color else color.copy(alpha = 0.6f))
            .border(1.dp, Color(0x30FFFFFF), RoundedCornerShape(24.dp))
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = Color.White,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}
