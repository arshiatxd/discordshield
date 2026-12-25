package com.discordshield.app.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.discordshield.app.ui.theme.ShieldColors
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private val ClydePath = PathParser().parsePathString(
    "M19.3 4.3C17.8 3.6 16.3 3.1 14.7 2.8C14.5 3.2 14.3 3.7 14.1 4.1C12.4 3.8 10.7 3.8 9 4.1C8.8 3.7 8.6 3.2 8.4 2.8C6.8 3.1 5.3 3.6 3.8 4.3C0.9 8.7 0.1 13 0.5 17.2C2.4 18.6 4.3 19.5 6.1 20C6.6 19.4 7 18.7 7.3 18C6.6 17.7 6 17.4 5.4 17C5.6 16.9 5.7 16.7 5.9 16.6C9.5 18.2 13.6 18.2 17.1 16.6C17.3 16.8 17.4 16.9 17.6 17C17 17.4 16.4 17.7 15.7 18C16.1 18.7 16.5 19.4 16.9 20C18.8 19.5 20.7 18.6 22.6 17.2C23.1 12.3 21.8 8 19.3 4.3ZM7.9 14.6C6.8 14.6 5.9 13.6 5.9 12.4C5.9 11.2 6.8 10.2 7.9 10.2C9 10.2 9.9 11.2 9.9 12.4C9.9 13.6 9 14.6 7.9 14.6ZM15.2 14.6C14.1 14.6 13.2 13.6 13.2 12.4C13.2 11.2 14.1 10.2 15.2 10.2C16.3 10.2 17.2 11.2 17.2 12.4C17.2 13.6 16.3 14.6 15.2 14.6Z"
).toPath()

private val ShacklePath = PathParser().parsePathString(
    "M 160 245 L 160 135 C 160 55, 352 55, 352 135 L 352 245"
).toPath()

private val ShackleHighlightPath = PathParser().parsePathString(
    "M 168 245 L 168 135 C 168 67, 344 67, 344 135 L 344 245"
).toPath()

private val KeyholeSlotPath = PathParser().parsePathString(
    "M 253 428 L 259 428 L 257 437 L 255 437 Z"
).toPath()

@Composable
fun PadlockGraphic(
    connected: Boolean,
    connecting: Boolean = false,
    size: Dp = 152.dp
) {
    var firstComposition by remember { mutableStateOf(true) }
    val bodyPulse = remember { Animatable(1f) }
    val emblemPulse = remember { Animatable(1f) }

    LaunchedEffect(connected) {
        if (firstComposition) {
            firstComposition = false
            return@LaunchedEffect
        }
        if (connected) {
            launch {
                bodyPulse.animateTo(0.95f, tween(95, easing = FastOutSlowInEasing))
                bodyPulse.animateTo(1.055f, spring(dampingRatio = 0.52f, stiffness = 420f))
                bodyPulse.animateTo(1f, spring(dampingRatio = 0.72f, stiffness = 360f))
            }
            launch {
                delay(120)
                emblemPulse.animateTo(1.13f, spring(dampingRatio = 0.5f, stiffness = 460f))
                emblemPulse.animateTo(1f, spring(dampingRatio = 0.75f, stiffness = 340f))
            }
        } else {
            delay(180)
            bodyPulse.animateTo(0.955f, tween(95, easing = FastOutSlowInEasing))
            bodyPulse.animateTo(1f, spring(dampingRatio = 0.65f, stiffness = 380f))
        }
    }

    val shackleLift by animateFloatAsState(
        targetValue = if (connected) -64f else if (connecting) -14f else 0f,
        animationSpec = spring(
            dampingRatio = if (connected) 0.56f else 0.68f,
            stiffness = if (connecting) Spring.StiffnessLow else Spring.StiffnessMediumLow
        ),
        label = "shackleLift"
    )
    val shackleRotate by animateFloatAsState(
        targetValue = if (connected) -28f else 0f,
        animationSpec = spring(
            dampingRatio = 0.50f,
            stiffness = Spring.StiffnessLow
        ),
        label = "shackleRotate"
    )
    val bodyStop0 by animateColorAsState(
        targetValue = if (connected) ShieldColors.BlurpleSoft else ShieldColors.TrackOff,
        animationSpec = tween(420, easing = FastOutSlowInEasing),
        label = "bodyStop0"
    )
    val bodyStop1 by animateColorAsState(
        targetValue = if (connected) ShieldColors.Blurple else Color(0xFF313338),
        animationSpec = tween(420, easing = FastOutSlowInEasing),
        label = "bodyStop1"
    )
    val bodyStop2 by animateColorAsState(
        targetValue = if (connected) ShieldColors.BlurpleDark else Color(0xFF232428),
        animationSpec = tween(420, easing = FastOutSlowInEasing),
        label = "bodyStop2"
    )
    val borderColor by animateColorAsState(
        targetValue = if (connected) ShieldColors.ShackleHighlight else ShieldColors.TrackOff,
        animationSpec = tween(420, easing = FastOutSlowInEasing),
        label = "borderColor"
    )
    val keyholeColor by animateColorAsState(
        targetValue = if (connected) ShieldColors.ShackleHighlight else Color(0xFF232428),
        animationSpec = tween(380, easing = FastOutSlowInEasing),
        label = "keyholeColor"
    )
    val glowBase by animateFloatAsState(
        targetValue = when {
            connected -> 1f
            connecting -> 0.42f
            else -> 0f
        },
        animationSpec = tween(durationMillis = 460, easing = FastOutSlowInEasing),
        label = "glowBase"
    )
    val infinite = rememberInfiniteTransition(label = "glowBreath")
    val pulse by infinite.animateFloat(
        initialValue = 0.55f,
        targetValue = 0.88f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1800, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse"
    )
    val glowScale by infinite.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1800, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "glowScale"
    )

    Box(
        modifier = Modifier.size(width = size * 1.35f, height = size * 1.08f),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.matchParentSize()) {
            val glowAlpha = glowBase * pulse
            if (glowAlpha > 0.01f) {
                val radius = this.size.minDimension * 0.62f * glowScale
                drawCircle(
                    brush = Brush.radialGradient(
                        0.0f to Color(0x77818CF8).copy(alpha = 0.47f * glowAlpha),
                        0.45f to Color(0x386366F1).copy(alpha = 0.22f * glowAlpha),
                        1.0f to Color.Transparent,
                        center = center,
                        radius = radius
                    ),
                    radius = radius,
                    center = center
                )
            }
        }

        Canvas(modifier = Modifier.size(size)) {
            val unit = this.size.minDimension / 512f
            scale(scaleX = bodyPulse.value, scaleY = bodyPulse.value, pivot = Offset(this.size.width / 2f, this.size.height * 0.55f)) {
                scale(scaleX = unit, scaleY = unit, pivot = Offset.Zero) {
                    val offsetX = (this.size.width / unit - 512f) / 2f
                    val offsetY = (this.size.height / unit - 512f) / 2f
                    translate(offsetX, offsetY) {
                        translate(top = shackleLift) {
                            rotate(degrees = shackleRotate, pivot = Offset(352f, 245f)) {
                                drawPath(
                                    path = ShacklePath,
                                    color = Color(0x66000000),
                                    style = Stroke(width = 40f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                                drawPath(
                                    path = ShacklePath,
                                    brush = Brush.linearGradient(
                                        0.0f to Color.White,
                                        0.22f to Color(0xFFE2E8F0),
                                        0.48f to Color(0xFF94A3B8),
                                        0.72f to Color(0xFFF1F5F9),
                                        1.0f to Color(0xFF64748B),
                                        start = Offset(140f, 60f),
                                        end = Offset(370f, 245f)
                                    ),
                                    style = Stroke(width = 38f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                                drawPath(
                                    path = ShackleHighlightPath,
                                    color = Color.White.copy(alpha = 0.72f),
                                    style = Stroke(width = 8f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                                )
                                drawRoundRect(
                                    color = Color(0xFF475569),
                                    topLeft = Offset(145f, 228f),
                                    size = Size(22f, 6f),
                                    cornerRadius = CornerRadius(2f, 2f)
                                )
                            }
                        }

                        drawOval(
                            color = Color(0xEB141518),
                            topLeft = Offset(140f, 227f),
                            size = Size(40f, 16f)
                        )
                        drawOval(
                            color = Color(0xEB141518),
                            topLeft = Offset(332f, 227f),
                            size = Size(40f, 16f)
                        )

                        drawRoundRect(
                            color = Color(0x70000000),
                            topLeft = Offset(106f, 224f),
                            size = Size(300f, 240f),
                            cornerRadius = CornerRadius(46f, 46f)
                        )

                        drawRoundRect(
                            brush = Brush.linearGradient(
                                0.0f to bodyStop0,
                                0.45f to bodyStop1,
                                1.0f to bodyStop2,
                                start = Offset(106f, 215f),
                                end = Offset(346f, 455f)
                            ),
                            topLeft = Offset(106f, 215f),
                            size = Size(300f, 240f),
                            cornerRadius = CornerRadius(46f, 46f)
                        )
                        drawRoundRect(
                            color = borderColor,
                            topLeft = Offset(106f, 215f),
                            size = Size(300f, 240f),
                            cornerRadius = CornerRadius(46f, 46f),
                            style = Stroke(width = 2.2f)
                        )

                        drawRoundRect(
                            brush = Brush.horizontalGradient(
                                0.0f to Color(0x05FFFFFF),
                                0.5f to Color(0x66FFFFFF),
                                1.0f to Color(0x05FFFFFF),
                                startX = 134f,
                                endX = 378f
                            ),
                            topLeft = Offset(134f, 218f),
                            size = Size(244f, 3f),
                            cornerRadius = CornerRadius(1.5f, 1.5f)
                        )

                        scale(scaleX = emblemPulse.value, scaleY = emblemPulse.value, pivot = Offset(256f, 335f)) {
                            translate(left = 181f, top = 270f) {
                                scale(scaleX = 6.5f, scaleY = 6.5f, pivot = Offset.Zero) {
                                    drawPath(path = ClydePath, color = Color.White)
                                }
                            }
                        }

                        drawCircle(
                            color = keyholeColor.copy(alpha = 0.85f),
                            radius = 4f,
                            center = Offset(256f, 427f)
                        )
                        drawPath(path = KeyholeSlotPath, color = keyholeColor.copy(alpha = 0.85f))
                    }
                }
            }
        }
    }
}
