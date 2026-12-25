package com.discordshield.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandHorizontally
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.discordshield.app.BuildConfig
import com.discordshield.app.R
import com.discordshield.app.engine.ImportedProxyEntry
import com.discordshield.app.engine.RegionCatalog
import com.discordshield.app.engine.UpdateInfo
import com.discordshield.app.model.ConnectionPhase
import com.discordshield.app.model.RegionOption
import com.discordshield.app.model.TunnelUiState
import com.discordshield.app.ui.components.CustomProxyModalOverlay
import com.discordshield.app.ui.components.MenuOverlay
import com.discordshield.app.ui.components.PadlockGraphic
import com.discordshield.app.ui.components.PrivacyModalOverlay
import com.discordshield.app.ui.components.RegionDropdownOverlay
import com.discordshield.app.ui.components.RegionFlag
import com.discordshield.app.ui.components.UpdateModalOverlay
import com.discordshield.app.ui.theme.ShieldColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun MainScreen(
    uiState: TunnelUiState,
    updateInfo: UpdateInfo?,
    showUpdateModal: Boolean,
    updateDownloading: Boolean,
    updateProgress: Float,
    updateStatusText: String,
    updatePrimaryLabel: String,
    copiedNotice: Boolean,
    customProxyEnabled: Boolean,
    customProxyUri: String,
    customProxyTesting: Boolean,
    customProxyStatus: String,
    customProxyStatusOk: Boolean?,
    showCustomProxy: Boolean,
    importedEntries: List<ImportedProxyEntry>,
    importedIndex: Int,
    onShowCustomProxyChange: (Boolean) -> Unit,
    onCustomProxyImportFile: () -> Unit,
    onImportedSelect: (Int) -> Unit,
    onConnectClick: () -> Unit,
    onCancelClick: () -> Unit,
    onRegionSelected: (RegionOption) -> Unit,
    onCustomProxyEnabledChange: (Boolean) -> Unit,
    onCustomProxyUriChange: (String) -> Unit,
    onCustomProxyPaste: () -> Unit,
    onCustomProxyClear: () -> Unit,
    onCustomProxyTest: () -> Unit,
    onCustomProxySave: () -> Unit,
    onCustomProxyOpened: () -> Unit,
    onCopyDiagnostics: () -> Unit,
    onOpenGitHub: () -> Unit,
    onUpdateLater: () -> Unit,
    onUpdateNow: () -> Unit,
    onUpdateFromMenu: () -> Unit
) {
    val isConnected = uiState.phase == ConnectionPhase.CONNECTED
    val isConnecting = uiState.phase == ConnectionPhase.CONNECTING
    val isFailed = uiState.phase == ConnectionPhase.FAILED
    val selectedRegion = RegionCatalog.find(uiState.selectedRegionCode)

    var showRegionDropdown by remember { mutableStateOf(false) }
    var showMenu by remember { mutableStateOf(false) }
    var showPrivacy by remember { mutableStateOf(false) }
    var showGitHubLabel by remember { mutableStateOf(false) }

    val entranceAlpha = remember { Animatable(0f) }
    val entranceScale = remember { Animatable(0.96f) }

    LaunchedEffect(Unit) {
        launch { entranceAlpha.animateTo(1f, tween(280, easing = FastOutSlowInEasing)) }
        launch { entranceScale.animateTo(1f, spring(dampingRatio = 0.80f, stiffness = 360f)) }
    }

    LaunchedEffect(showGitHubLabel) {
        if (showGitHubLabel) {
            delay(3500L)
            showGitHubLabel = false
        }
    }

    BackHandler(
        enabled = showCustomProxy || showPrivacy || showRegionDropdown || showMenu || (showUpdateModal && !updateDownloading)
    ) {
        when {
            showCustomProxy -> if (!customProxyTesting) onShowCustomProxyChange(false)
            showPrivacy -> showPrivacy = false
            showRegionDropdown -> showRegionDropdown = false
            showMenu -> showMenu = false
            showUpdateModal && !updateDownloading -> onUpdateLater()
        }
    }

    val purpleAlpha by animateFloatAsState(
        targetValue = if (isConnected) 1f else 0f,
        animationSpec = tween(durationMillis = 480, easing = FastOutSlowInEasing),
        label = "purpleAlpha"
    )
    val statusColor by animateColorAsState(
        targetValue = when {
            isConnected -> ShieldColors.TextWhite
            isConnecting -> ShieldColors.WarningYellow
            isFailed -> ShieldColors.ErrorRed
            else -> ShieldColors.TextPrimary
        },
        animationSpec = tween(240),
        label = "statusColor"
    )
    val subColor by animateColorAsState(
        targetValue = when {
            isConnected -> ShieldColors.TextBody
            isConnecting || isFailed -> ShieldColors.TextNotes
            else -> ShieldColors.TextMuted
        },
        animationSpec = tween(240),
        label = "subColor"
    )
    val hintColor by animateColorAsState(
        targetValue = if (isConnected) ShieldColors.TextHintConnected else ShieldColors.TextSubtle,
        animationSpec = tween(240),
        label = "hintColor"
    )
    val buttonColor by animateColorAsState(
        targetValue = if (isConnected) ShieldColors.DangerRed else ShieldColors.Blurple,
        animationSpec = tween(240),
        label = "buttonColor"
    )
    val pillProgress by animateFloatAsState(
        targetValue = if (uiState.pillVisible) 1f else 0f,
        animationSpec = spring(dampingRatio = 0.78f, stiffness = 420f),
        label = "pillProgress"
    )
    val chevronAngle by animateFloatAsState(
        targetValue = if (showRegionDropdown) 180f else 0f,
        animationSpec = spring(dampingRatio = 0.72f, stiffness = 460f),
        label = "chevronAngle"
    )
    val selectorBorderColor by animateColorAsState(
        targetValue = if (showRegionDropdown) ShieldColors.Blurple else ShieldColors.SurfaceBorder,
        animationSpec = tween(180),
        label = "selectorBorder"
    )

    val connectInteraction = remember { MutableInteractionSource() }
    val connectPressed by connectInteraction.collectIsPressedAsState()
    val connectScale by animateFloatAsState(
        targetValue = if (connectPressed && (!uiState.isBusy || isConnected)) 0.95f else 1f,
        animationSpec = spring(dampingRatio = 0.56f, stiffness = 680f),
        label = "connectScale"
    )

    val menuInteraction = remember { MutableInteractionSource() }
    val menuPressed by menuInteraction.collectIsPressedAsState()
    val menuScale by animateFloatAsState(
        targetValue = if (menuPressed) 0.9f else 1f,
        animationSpec = spring(dampingRatio = 0.6f, stiffness = 700f),
        label = "menuScale"
    )

    val selectorInteraction = remember { MutableInteractionSource() }
    val selectorPressed by selectorInteraction.collectIsPressedAsState()
    val selectorScale by animateFloatAsState(
        targetValue = if (selectorPressed && !isConnected && !isConnecting) 0.98f else 1f,
        animationSpec = spring(dampingRatio = 0.62f, stiffness = 640f),
        label = "selectorScale"
    )

    val cancelInteraction = remember { MutableInteractionSource() }
    val cancelPressed by cancelInteraction.collectIsPressedAsState()
    val cancelScale by animateFloatAsState(
        targetValue = if (cancelPressed) 0.88f else 1f,
        animationSpec = spring(dampingRatio = 0.58f, stiffness = 700f),
        label = "cancelScale"
    )

    val subText = if (copiedNotice) "Diagnostics copied to clipboard" else uiState.subStatusText

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.linearGradient(
                    0.0f to ShieldColors.GreyGrad0,
                    0.45f to ShieldColors.GreyGrad1,
                    0.80f to ShieldColors.GreyGrad2,
                    1.0f to ShieldColors.GreyGrad3
                )
            )
    ) {
        if (purpleAlpha > 0.01f) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer { alpha = purpleAlpha }
                    .background(
                        Brush.linearGradient(
                            0.0f to ShieldColors.BlurpleDark,
                            0.35f to ShieldColors.BlurpleMid,
                            0.70f to ShieldColors.Blurple,
                            1.0f to ShieldColors.BlurpleDeep
                        )
                    )
            )
        }

        Canvas(modifier = Modifier.fillMaxSize()) {
            drawRect(
                brush = Brush.radialGradient(
                    0.0f to Color(0x1E5865F2),
                    1.0f to Color.Transparent,
                    center = Offset(size.width * 0.5f, size.height * 0.30f),
                    radius = size.maxDimension * 0.55f
                )
            )
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .safeDrawingPadding()
                .padding(horizontal = 22.dp, vertical = 12.dp)
                .graphicsLayer {
                    alpha = entranceAlpha.value
                    scaleX = entranceScale.value
                    scaleY = entranceScale.value
                },
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Image(
                    painter = painterResource(id = R.drawable.app_logo),
                    contentDescription = "Discord Shield",
                    modifier = Modifier.size(22.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "Discord Shield",
                    color = ShieldColors.TextPrimary,
                    fontSize = 14.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )

                AnimatedVisibility(
                    visible = isConnected,
                    enter = fadeIn(tween(200)) + scaleIn(initialScale = 0.86f, animationSpec = spring(dampingRatio = 0.72f, stiffness = 500f)),
                    exit = fadeOut(tween(140)) + scaleOut(targetScale = 0.86f, animationSpec = tween(140))
                ) {
                    Row(
                        modifier = Modifier
                            .padding(end = 8.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(ShieldColors.PingBg)
                            .border(1.dp, ShieldColors.PingBorder, RoundedCornerShape(11.dp))
                            .padding(horizontal = 9.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(ShieldColors.SuccessGreen)
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(
                            text = "${uiState.latencyMs} ms",
                            color = ShieldColors.SuccessGreenText,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                Box(
                    modifier = Modifier
                        .offset(x = 8.dp)
                        .size(34.dp)
                        .graphicsLayer {
                            scaleX = menuScale
                            scaleY = menuScale
                        }
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (menuPressed) ShieldColors.SurfaceHover else Color.Transparent)
                        .clickable(
                            interactionSource = menuInteraction,
                            indication = null,
                            onClick = { showMenu = !showMenu }
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.8.dp)) {
                        repeat(3) {
                            Box(
                                modifier = Modifier
                                    .size(3.2.dp)
                                    .clip(CircleShape)
                                    .background(ShieldColors.TextMuted)
                            )
                        }
                    }
                    if (updateInfo != null && !showUpdateModal) {
                        Box(
                            modifier = Modifier
                                .align(Alignment.TopEnd)
                                .padding(top = 5.dp, end = 6.dp)
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(ShieldColors.Blurple)
                                .border(1.dp, ShieldColors.SurfaceDark, CircleShape)
                        )
                    }
                }
            }

            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(bottom = 18.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                PadlockGraphic(
                    connected = isConnected,
                    connecting = isConnecting,
                    size = 152.dp
                )

                Spacer(modifier = Modifier.height(10.dp))

                AnimatedContent(
                    targetState = uiState.statusText,
                    modifier = Modifier.fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                    transitionSpec = {
                        (fadeIn(tween(180)) + slideInVertically(tween(180)) { it / 6 }) togetherWith fadeOut(tween(110))
                    },
                    label = "statusText"
                ) { label ->
                    Text(
                        text = label,
                        color = statusColor,
                        fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.Center
                    )
                }

                Spacer(modifier = Modifier.height(4.dp))

                AnimatedContent(
                    targetState = subText,
                    modifier = Modifier.fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                    transitionSpec = {
                        (fadeIn(tween(170)) + slideInVertically(tween(170)) { it / 5 }) togetherWith fadeOut(tween(100))
                    },
                    label = "subStatusText"
                ) { text ->
                    Text(
                        text = text,
                        color = subColor,
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.widthIn(max = 286.dp)
                    )
                }

                Spacer(modifier = Modifier.height(16.dp))

                val selectorEnabled = !isConnected && !isConnecting
                Row(
                    modifier = Modifier
                        .width(252.dp)
                        .height(40.dp)
                        .graphicsLayer {
                            scaleX = selectorScale
                            scaleY = selectorScale
                        }
                        .alpha(if (selectorEnabled) 1f else 0.55f)
                        .clip(RoundedCornerShape(20.dp))
                        .background(ShieldColors.SurfaceDark)
                        .border(1.dp, selectorBorderColor, RoundedCornerShape(20.dp))
                        .clickable(
                            enabled = selectorEnabled,
                            interactionSource = selectorInteraction,
                            indication = null,
                            onClick = { showRegionDropdown = true }
                        )
                        .padding(horizontal = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RegionFlag(selectedRegion.code)
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(
                        text = selectedRegion.name,
                        color = ShieldColors.TextSecondary,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f)
                    )
                    Canvas(
                        modifier = Modifier
                            .size(10.dp)
                            .rotate(chevronAngle)
                    ) {
                        val chevron = Path().apply {
                            moveTo(0f, size.height * 0.28f)
                            lineTo(size.width / 2f, size.height * 0.72f)
                            lineTo(size.width, size.height * 0.28f)
                        }
                        drawPath(
                            chevron,
                            color = if (showRegionDropdown) ShieldColors.BlurpleLight else ShieldColors.TextMuted,
                            style = Stroke(width = 1.7.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier
                        .graphicsLayer {
                            alpha = pillProgress
                            val s = 0.90f + 0.10f * pillProgress
                            scaleX = s
                            scaleY = s
                        }
                        .height(26.dp)
                        .clip(RoundedCornerShape(13.dp))
                        .background(ShieldColors.PillBg)
                        .border(1.dp, ShieldColors.PillBorder, RoundedCornerShape(13.dp))
                        .padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Canvas(modifier = Modifier.size(width = 10.dp, height = 11.dp)) {
                        val shield = Path().apply {
                            moveTo(size.width * 0.5f, 0f)
                            lineTo(0f, size.height * 0.19f)
                            lineTo(0f, size.height * 0.48f)
                            cubicTo(0f, size.height * 0.74f, size.width * 0.25f, size.height * 0.92f, size.width * 0.5f, size.height)
                            cubicTo(size.width * 0.75f, size.height * 0.92f, size.width, size.height * 0.74f, size.width, size.height * 0.48f)
                            lineTo(size.width, size.height * 0.19f)
                            close()
                        }
                        drawPath(shield, ShieldColors.BlurpleLight)
                    }
                    Spacer(modifier = Modifier.width(7.dp))
                    Text(
                        text = uiState.pillText.ifEmpty { "Protected Tunnel" },
                        color = ShieldColors.TextBody,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))

                Row(
                    modifier = Modifier.width(232.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp)
                            .graphicsLayer {
                                scaleX = connectScale
                                scaleY = connectScale
                            }
                            .shadow(
                                elevation = 12.dp,
                                shape = RoundedCornerShape(23.dp),
                                ambientColor = buttonColor,
                                spotColor = buttonColor
                            )
                            .clip(RoundedCornerShape(23.dp))
                            .background(buttonColor)
                            .border(1.dp, Color(0x30FFFFFF), RoundedCornerShape(23.dp))
                            .clickable(
                                enabled = !uiState.isBusy || isConnected,
                                interactionSource = connectInteraction,
                                indication = null,
                                onClick = onConnectClick
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        AnimatedContent(
                            targetState = uiState.buttonText,
                            contentAlignment = Alignment.Center,
                            transitionSpec = {
                                (fadeIn(tween(160)) + slideInVertically(tween(160)) { it / 6 }) togetherWith
                                    (fadeOut(tween(100)) + slideOutVertically(tween(100)) { -it / 6 })
                            },
                            label = "buttonText"
                        ) { btnLabel ->
                            Text(
                                text = btnLabel,
                                color = Color.White,
                                fontSize = 14.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }

                    AnimatedVisibility(
                        visible = uiState.canCancel,
                        enter = expandHorizontally(spring(dampingRatio = 0.78f, stiffness = 460f)) +
                            fadeIn(tween(180)) + scaleIn(initialScale = 0.75f, animationSpec = spring(dampingRatio = 0.65f, stiffness = 500f)),
                        exit = shrinkHorizontally(tween(180)) + fadeOut(tween(120)) + scaleOut(targetScale = 0.75f, animationSpec = tween(120))
                    ) {
                        Row {
                            Spacer(modifier = Modifier.width(8.dp))
                            Box(
                                modifier = Modifier
                                    .size(38.dp)
                                    .graphicsLayer {
                                        scaleX = cancelScale
                                        scaleY = cancelScale
                                    }
                                    .clip(CircleShape)
                                    .background(Color(0x1FEF4444))
                                    .border(1.dp, Color(0x66EF4444), CircleShape)
                                    .clickable(
                                        interactionSource = cancelInteraction,
                                        indication = null,
                                        onClick = onCancelClick
                                    ),
                                contentAlignment = Alignment.Center
                            ) {
                                Canvas(modifier = Modifier.size(10.dp)) {
                                    drawLine(ShieldColors.CancelGlyph, Offset.Zero, Offset(size.width, size.height), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
                                    drawLine(ShieldColors.CancelGlyph, Offset(size.width, 0f), Offset(0f, size.height), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
                                }
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                Text(
                    text = "Starting Discord may take a few seconds. When connected, use the notification bar to disconnect anytime.",
                    color = hintColor,
                    fontSize = 10.5.sp,
                    lineHeight = 14.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.widthIn(max = 276.dp)
                )
            }

            Row(
                modifier = Modifier
                    .padding(top = 4.dp, bottom = 10.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(if (showGitHubLabel) ShieldColors.SelectedTint else Color.Transparent)
                    .clickable {
                        if (showGitHubLabel) {
                            onOpenGitHub()
                        } else {
                            showGitHubLabel = true
                        }
                    }
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Center
            ) {
                Text(
                    text = "\u00A9",
                    color = if (showGitHubLabel) ShieldColors.BlurpleLight else ShieldColors.TextFooter,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(modifier = Modifier.width(4.dp))
                AnimatedContent(
                    targetState = showGitHubLabel,
                    contentAlignment = Alignment.Center,
                    transitionSpec = {
                        fadeIn(tween(150)) togetherWith fadeOut(tween(120))
                    },
                    label = "footerLabel"
                ) { gh ->
                    Text(
                        text = if (gh) "GitHub" else "v${BuildConfig.VERSION_NAME}",
                        color = if (gh) ShieldColors.BlurpleLight else ShieldColors.TextFooter,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }

        RegionDropdownOverlay(
            visible = showRegionDropdown,
            regions = RegionCatalog.all,
            selectedCode = uiState.selectedRegionCode,
            onSelect = { region ->
                onRegionSelected(region)
                showRegionDropdown = false
            },
            onDismiss = { showRegionDropdown = false }
        )

        MenuOverlay(
            visible = showMenu,
            availableUpdateVersion = updateInfo?.version,
            onUpdateAndRestart = {
                showMenu = false
                onUpdateFromMenu()
            },
            onOpenCustomProxy = {
                showMenu = false
                onCustomProxyOpened()
                onShowCustomProxyChange(true)
            },
            onCopyDiagnostics = {
                showMenu = false
                onCopyDiagnostics()
            },
            onOpenPrivacy = {
                showMenu = false
                showPrivacy = true
            },
            onDismiss = { showMenu = false }
        )

        CustomProxyModalOverlay(
            visible = showCustomProxy,
            enabled = customProxyEnabled,
            uriText = customProxyUri,
            testing = customProxyTesting,
            statusText = customProxyStatus,
            statusSuccess = customProxyStatusOk,
            importedEntries = importedEntries,
            importedIndex = importedIndex,
            onEnabledChange = onCustomProxyEnabledChange,
            onUriChange = onCustomProxyUriChange,
            onImportFile = onCustomProxyImportFile,
            onImportedSelect = onImportedSelect,
            onPaste = onCustomProxyPaste,
            onClear = onCustomProxyClear,
            onTest = onCustomProxyTest,
            onSave = {
                onCustomProxySave()
                onShowCustomProxyChange(false)
            },
            onClose = { onShowCustomProxyChange(false) }
        )

        PrivacyModalOverlay(
            visible = showPrivacy,
            onOpenGitHub = onOpenGitHub,
            onClose = { showPrivacy = false }
        )

        UpdateModalOverlay(
            visible = showUpdateModal,
            info = updateInfo,
            currentVersion = BuildConfig.VERSION_NAME,
            downloading = updateDownloading,
            progress = updateProgress,
            statusText = updateStatusText,
            primaryLabel = updatePrimaryLabel,
            onLater = onUpdateLater,
            onUpdate = onUpdateNow
        )
    }
}
