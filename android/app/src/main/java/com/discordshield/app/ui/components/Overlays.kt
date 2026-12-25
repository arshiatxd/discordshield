package com.discordshield.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.discordshield.app.engine.ImportedProxyEntry
import com.discordshield.app.engine.ProxyUriParser
import com.discordshield.app.engine.UpdateInfo
import com.discordshield.app.model.RegionOption
import com.discordshield.app.ui.theme.ShieldColors

@Composable
fun RegionDropdownOverlay(
    visible: Boolean,
    regions: List<RegionOption>,
    selectedCode: String,
    onSelect: (RegionOption) -> Unit,
    onDismiss: () -> Unit
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(170)),
        exit = fadeOut(tween(130))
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
                    .animateEnterExit(
                        enter = scaleIn(
                            initialScale = 0.93f,
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = 520f)
                        ) + fadeIn(tween(170)),
                        exit = scaleOut(targetScale = 0.95f, animationSpec = tween(130)) + fadeOut(tween(120))
                    )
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
                        val interaction = remember { MutableInteractionSource() }
                        val pressed by interaction.collectIsPressedAsState()
                        val pressScale by animateFloatAsState(
                            targetValue = if (pressed) 0.97f else 1f,
                            animationSpec = spring(dampingRatio = 0.6f, stiffness = 700f),
                            label = "regionItemScale"
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(40.dp)
                                .padding(vertical = 1.dp)
                                .graphicsLayer {
                                    scaleX = pressScale
                                    scaleY = pressScale
                                }
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (selected) ShieldColors.SelectedTint else Color.Transparent)
                                .clickable(
                                    interactionSource = interaction,
                                    indication = null,
                                    onClick = { onSelect(region) }
                                )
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
}

@Composable
fun MenuOverlay(
    visible: Boolean,
    availableUpdateVersion: String?,
    onUpdateAndRestart: () -> Unit,
    onOpenCustomProxy: () -> Unit,
    onCopyDiagnostics: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onDismiss: () -> Unit
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(140)),
        exit = fadeOut(tween(110))
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .safeDrawingPadding()
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick = onDismiss
                ),
            contentAlignment = Alignment.TopEnd
        ) {
            Column(
                modifier = Modifier
                    .animateEnterExit(
                        enter = scaleIn(
                            initialScale = 0.90f,
                            transformOrigin = TransformOrigin(1f, 0f),
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = 560f)
                        ) + fadeIn(tween(140)),
                        exit = scaleOut(
                            targetScale = 0.93f,
                            transformOrigin = TransformOrigin(1f, 0f),
                            animationSpec = tween(110)
                        ) + fadeOut(tween(100))
                    )
                    .padding(top = 58.dp, end = 18.dp)
                    .width(236.dp)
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
                if (availableUpdateVersion != null) {
                    MenuRow(
                        label = "Update & Restart (v$availableUpdateVersion)",
                        accent = true,
                        onClick = onUpdateAndRestart
                    )
                }
                MenuRow("Custom Proxy / V2Ray", onClick = onOpenCustomProxy)
                MenuRow("Copy Diagnostics", onClick = onCopyDiagnostics)
                MenuRow("Privacy Policy", onClick = onOpenPrivacy)
            }
        }
    }
}

@Composable
private fun MenuRow(
    label: String,
    accent: Boolean = false,
    onClick: () -> Unit
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.97f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 700f),
        label = "menuRowScale"
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(RoundedCornerShape(12.dp))
            .background(if (pressed) ShieldColors.SurfaceHover else Color.Transparent)
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            )
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (accent) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(ShieldColors.BlurpleLight)
            )
            Spacer(modifier = Modifier.width(8.dp))
        }
        Text(
            text = label,
            color = if (accent) ShieldColors.BlurpleLight else ShieldColors.TextSecondary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun CustomProxyModalOverlay(
    visible: Boolean,
    enabled: Boolean,
    uriText: String,
    testing: Boolean,
    statusText: String,
    statusSuccess: Boolean?,
    importedEntries: List<ImportedProxyEntry>,
    importedIndex: Int,
    onEnabledChange: (Boolean) -> Unit,
    onUriChange: (String) -> Unit,
    onImportFile: () -> Unit,
    onImportedSelect: (Int) -> Unit,
    onPaste: () -> Unit,
    onClear: () -> Unit,
    onTest: () -> Unit,
    onSave: () -> Unit,
    onClose: () -> Unit
) {
    val parsedPreview = remember(uriText) {
        if (uriText.isBlank()) null else ProxyUriParser.parse(uriText)
    }

    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(170)),
        exit = fadeOut(tween(130))
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(ShieldColors.ModalScrim)
                .clickable(
                    indication = null,
                    interactionSource = remember { MutableInteractionSource() },
                    onClick = { if (!testing) onClose() }
                ),
            contentAlignment = Alignment.Center
        ) {
            Column(
                modifier = Modifier
                    .animateEnterExit(
                        enter = scaleIn(
                            initialScale = 0.93f,
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = 520f)
                        ) + fadeIn(tween(170)),
                        exit = scaleOut(targetScale = 0.95f, animationSpec = tween(130)) + fadeOut(tween(120))
                    )
                    .width(326.dp)
                    .heightIn(max = 560.dp)
                    .clip(RoundedCornerShape(24.dp))
                    .background(ShieldColors.SurfaceDark)
                    .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(24.dp))
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 18.dp)
                    .clickable(
                        indication = null,
                        interactionSource = remember { MutableInteractionSource() },
                        onClick = {}
                    )
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Custom Proxy / V2Ray",
                        color = ShieldColors.TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold
                    )
                    ModalCloseButton(enabled = !testing, onClick = onClose)
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Paste a URI, tap Import, or share a proxy file (.json, .txt, .yaml, .sub) to Discord Shield.",
                    color = ShieldColors.TextMuted,
                    fontSize = 11.3.sp,
                    lineHeight = 15.5.sp
                )

                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(ShieldColors.SurfaceCard)
                        .border(1.dp, ShieldColors.SurfaceCardBorder, RoundedCornerShape(14.dp))
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val trackColor by animateColorAsState(
                        targetValue = if (enabled) ShieldColors.SuccessGreen else ShieldColors.TrackOff,
                        animationSpec = tween(200),
                        label = "cpTrack"
                    )
                    val thumbOffset by animateDpAsState(
                        targetValue = if (enabled) 19.dp else 3.dp,
                        animationSpec = tween(220, easing = FastOutSlowInEasing),
                        label = "cpThumb"
                    )
                    Box(
                        modifier = Modifier
                            .size(width = 38.dp, height = 22.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(trackColor)
                            .clickable { onEnabledChange(!enabled) },
                        contentAlignment = Alignment.CenterStart
                    ) {
                        Box(
                            modifier = Modifier
                                .offset(x = thumbOffset)
                                .size(16.dp)
                                .clip(CircleShape)
                                .background(Color.White)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = "Use Custom Proxy / V2Ray",
                        color = ShieldColors.TextSecondary,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Proxy URI or JSON",
                        color = ShieldColors.TextSecondary,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        SmallChipButton("Import", onImportFile)
                        SmallChipButton("Paste", onPaste)
                        SmallChipButton("Clear", onClear)
                    }
                }

                Spacer(modifier = Modifier.height(6.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(104.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color(0xFF141518))
                        .border(1.dp, ShieldColors.SurfaceBorder, RoundedCornerShape(14.dp))
                        .padding(10.dp)
                ) {
                    if (uriText.isEmpty()) {
                        Text(
                            text = "vless://...  vmess://...  trojan://...\nss://...  socks5://127.0.0.1:10808",
                            color = ShieldColors.TextFooter,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )
                    }
                    BasicTextField(
                        value = uriText,
                        onValueChange = onUriChange,
                        textStyle = TextStyle(
                            color = ShieldColors.TextPrimary,
                            fontSize = 11.2.sp,
                            lineHeight = 15.sp
                        ),
                        cursorBrush = SolidColor(ShieldColors.BlurpleLight),
                        modifier = Modifier.fillMaxSize()
                    )
                }

                if (importedEntries.size > 1) {
                    Spacer(modifier = Modifier.height(8.dp))
                    val activeEntry = importedEntries.getOrElse(importedIndex) { importedEntries[0] }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(ShieldColors.SurfaceCard)
                            .border(1.dp, ShieldColors.SurfaceCardBorder, RoundedCornerShape(10.dp))
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        SmallChipButton("\u2039") {
                            val prev = if (importedIndex <= 0) importedEntries.lastIndex else importedIndex - 1
                            onImportedSelect(prev)
                        }
                        Text(
                            text = "${importedIndex + 1}/${importedEntries.size} \u2022 ${activeEntry.label}",
                            color = ShieldColors.TextSecondary,
                            fontSize = 10.8.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .weight(1f)
                                .padding(horizontal = 8.dp)
                        )
                        SmallChipButton("\u203A") {
                            val next = if (importedIndex >= importedEntries.lastIndex) 0 else importedIndex + 1
                            onImportedSelect(next)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))
                val previewText = when {
                    parsedPreview == null -> "No custom proxy configured."
                    parsedPreview.isSuccess -> {
                        val p = parsedPreview.getOrNull()!!
                        "Detected: ${p.protocolLabel} \u2022 ${p.displayName}"
                    }
                    else -> parsedPreview.exceptionOrNull()?.message ?: "Invalid URI"
                }
                val previewColor = when {
                    parsedPreview == null -> ShieldColors.TextFooter
                    parsedPreview.isSuccess -> ShieldColors.SuccessGreenText
                    else -> ShieldColors.ErrorRed
                }
                Text(
                    text = previewText,
                    color = previewColor,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                if (statusText.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    val sColor = when (statusSuccess) {
                        true -> ShieldColors.SuccessGreenText
                        false -> ShieldColors.ErrorRed
                        null -> ShieldColors.TextNotes
                    }
                    Text(
                        text = statusText,
                        color = sColor,
                        fontSize = 11.2.sp,
                        lineHeight = 15.sp,
                        maxLines = 5,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PillActionButton(
                        label = if (testing) "Testing..." else "Test",
                        color = ShieldColors.TrackOff,
                        enabled = !testing && uriText.isNotBlank(),
                        modifier = Modifier
                            .weight(1f)
                            .height(38.dp),
                        onClick = onTest
                    )
                    PillActionButton(
                        label = "Save",
                        color = ShieldColors.Blurple,
                        enabled = !testing,
                        modifier = Modifier
                            .weight(1f)
                            .height(38.dp),
                        onClick = onSave
                    )
                }
            }
        }
    }
}

@Composable
private fun SmallChipButton(label: String, onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.93f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 700f),
        label = "chipScale"
    )
    Box(
        modifier = Modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(RoundedCornerShape(8.dp))
            .background(if (pressed) ShieldColors.SurfaceHover else ShieldColors.SurfaceCard)
            .border(1.dp, ShieldColors.SurfaceBorder, RoundedCornerShape(8.dp))
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            )
            .padding(horizontal = 9.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = ShieldColors.TextSecondary,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
fun PrivacyModalOverlay(
    visible: Boolean,
    onOpenGitHub: () -> Unit,
    onClose: () -> Unit
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(170)),
        exit = fadeOut(tween(130))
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
                    .animateEnterExit(
                        enter = scaleIn(
                            initialScale = 0.93f,
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = 520f)
                        ) + fadeIn(tween(170)),
                        exit = scaleOut(targetScale = 0.95f, animationSpec = tween(130)) + fadeOut(tween(120))
                    )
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
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Privacy Policy",
                        color = ShieldColors.TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold
                    )
                    ModalCloseButton(onClick = onClose)
                }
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
                        append("Discord Shield uses Android's local VpnService solely to pass packets through the on-device ByeDPI engine and encrypted DoH DNS without any external VPN server, unless you configure your own Custom Proxy / V2Ray URI.")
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
}

@Composable
fun UpdateModalOverlay(
    visible: Boolean,
    info: UpdateInfo?,
    currentVersion: String,
    downloading: Boolean,
    progress: Float,
    statusText: String,
    primaryLabel: String,
    onLater: () -> Unit,
    onUpdate: () -> Unit
) {
    var cachedInfo by remember { mutableStateOf(info) }
    if (info != null) cachedInfo = info
    val displayInfo = cachedInfo ?: return

    AnimatedVisibility(
        visible = visible && info != null,
        enter = fadeIn(tween(170)),
        exit = fadeOut(tween(130))
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(ShieldColors.ModalScrim),
            contentAlignment = Alignment.Center
        ) {
            Column(
                modifier = Modifier
                    .animateEnterExit(
                        enter = scaleIn(
                            initialScale = 0.93f,
                            animationSpec = spring(dampingRatio = 0.78f, stiffness = 520f)
                        ) + fadeIn(tween(170)),
                        exit = scaleOut(targetScale = 0.95f, animationSpec = tween(130)) + fadeOut(tween(120))
                    )
                    .width(316.dp)
                    .clip(RoundedCornerShape(24.dp))
                    .background(ShieldColors.SurfaceDark)
                    .border(1.dp, ShieldColors.FrameBorder, RoundedCornerShape(24.dp))
                    .padding(horizontal = 22.dp, vertical = 20.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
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
                    if (!downloading) {
                        ModalCloseButton(onClick = onLater)
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "Discord Shield v${displayInfo.version}",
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
                if (displayInfo.notes.isNotBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = displayInfo.notes,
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
                            val animatedProgress by animateFloatAsState(
                                targetValue = progress.coerceIn(0f, 1f),
                                animationSpec = tween(160, easing = FastOutSlowInEasing),
                                label = "updProgress"
                            )
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(animatedProgress)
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
}

@Composable
private fun ModalCloseButton(
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.9f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 700f),
        label = "closeBtnScale"
    )
    Box(
        modifier = Modifier
            .size(28.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .alpha(if (enabled) 1f else 0.45f)
            .clip(RoundedCornerShape(9.dp))
            .background(if (pressed && enabled) ShieldColors.SurfaceHover else ShieldColors.SurfaceCard)
            .border(1.dp, ShieldColors.SurfaceBorder, RoundedCornerShape(9.dp))
            .clickable(
                enabled = enabled,
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            ),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(10.dp)) {
            drawLine(
                color = ShieldColors.TextMuted,
                start = Offset.Zero,
                end = Offset(size.width, size.height),
                strokeWidth = 1.8.dp.toPx(),
                cap = StrokeCap.Round
            )
            drawLine(
                color = ShieldColors.TextMuted,
                start = Offset(size.width, 0f),
                end = Offset(0f, size.height),
                strokeWidth = 1.8.dp.toPx(),
                cap = StrokeCap.Round
            )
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
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.95f else 1f,
        animationSpec = spring(dampingRatio = 0.58f, stiffness = 700f),
        label = "pillBtnScale"
    )
    Box(
        modifier = modifier
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(RoundedCornerShape(24.dp))
            .background(if (enabled) color else color.copy(alpha = 0.6f))
            .border(1.dp, Color(0x30FFFFFF), RoundedCornerShape(24.dp))
            .clickable(
                enabled = enabled,
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            ),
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
