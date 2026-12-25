package com.discordshield.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.discordshield.app.R

@Composable
fun RegionFlag(code: String, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(3.dp)
    Box(
        modifier = modifier
            .size(width = 24.dp, height = 16.dp)
            .clip(shape)
            .border(0.6.dp, Color(0x25FFFFFF), shape)
    ) {
        if (code == "IR") {
            Image(
                painter = painterResource(id = R.drawable.flag_ir),
                contentDescription = "Iran",
                contentScale = ContentScale.FillBounds,
                modifier = Modifier.fillMaxSize()
            )
            return@Box
        }

        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            when (code) {
                "AUTO" -> {
                    drawRect(Color(0xFF4F46E5))
                    val bolt = Path().apply {
                        moveTo(w * 0.56f, h * 0.16f)
                        lineTo(w * 0.31f, h * 0.55f)
                        lineTo(w * 0.475f, h * 0.55f)
                        lineTo(w * 0.437f, h * 0.84f)
                        lineTo(w * 0.687f, h * 0.45f)
                        lineTo(w * 0.525f, h * 0.45f)
                        close()
                    }
                    drawPath(bolt, Color(0xFFFEE75C))
                }
                "TR" -> {
                    drawRect(Color(0xFFE30A17))
                    drawCircle(Color.White, radius = h * 0.26f, center = Offset(w * 0.33f, h * 0.5f))
                    drawCircle(Color(0xFFE30A17), radius = h * 0.21f, center = Offset(w * 0.38f, h * 0.5f))
                    drawCircle(Color.White, radius = h * 0.085f, center = Offset(w * 0.60f, h * 0.5f))
                }
                "RU" -> {
                    drawRect(Color.White, size = Size(w, h / 3f))
                    drawRect(Color(0xFF0039A6), topLeft = Offset(0f, h / 3f), size = Size(w, h / 3f))
                    drawRect(Color(0xFFD52B1E), topLeft = Offset(0f, h * 2f / 3f), size = Size(w, h / 3f))
                }
                "AE" -> {
                    drawRect(Color(0xFF00732F), topLeft = Offset(w * 0.25f, 0f), size = Size(w * 0.75f, h / 3f))
                    drawRect(Color.White, topLeft = Offset(w * 0.25f, h / 3f), size = Size(w * 0.75f, h / 3f))
                    drawRect(Color.Black, topLeft = Offset(w * 0.25f, h * 2f / 3f), size = Size(w * 0.75f, h / 3f))
                    drawRect(Color.Red, size = Size(w * 0.25f, h))
                }
                "EG" -> {
                    drawRect(Color(0xFFCE1126), size = Size(w, h / 3f))
                    drawRect(Color.White, topLeft = Offset(0f, h / 3f), size = Size(w, h / 3f))
                    drawRect(Color.Black, topLeft = Offset(0f, h * 2f / 3f), size = Size(w, h / 3f))
                    drawCircle(Color(0xFFC09300), radius = h * 0.09f, center = Offset(w * 0.5f, h * 0.5f))
                }
                "PK" -> {
                    drawRect(Color(0xFF01411C))
                    drawRect(Color.White, size = Size(w * 0.25f, h))
                    drawCircle(Color.White, radius = h * 0.26f, center = Offset(w * 0.60f, h * 0.5f))
                    drawCircle(Color(0xFF01411C), radius = h * 0.22f, center = Offset(w * 0.66f, h * 0.44f))
                    drawCircle(Color.White, radius = h * 0.07f, center = Offset(w * 0.71f, h * 0.36f))
                }
                "BY" -> {
                    drawRect(Color(0xFFD22730), topLeft = Offset(w * 0.16f, 0f), size = Size(w * 0.84f, h * 0.67f))
                    drawRect(Color(0xFF009739), topLeft = Offset(w * 0.16f, h * 0.67f), size = Size(w * 0.84f, h * 0.33f))
                    drawRect(Color.White, size = Size(w * 0.16f, h))
                    drawRect(Color(0xFFD22730), topLeft = Offset(w * 0.04f, 0f), size = Size(w * 0.08f, h))
                }
                else -> {
                    drawRect(Color(0xFF35373C))
                    val stroke = Stroke(width = 1.05.dp.toPx())
                    drawCircle(Color(0xFFDBDEE1), radius = h * 0.34f, center = Offset(w / 2f, h / 2f), style = stroke)
                    drawOval(
                        Color(0xFFDBDEE1),
                        topLeft = Offset(w * 0.385f, h * 0.16f),
                        size = Size(w * 0.23f, h * 0.68f),
                        style = stroke
                    )
                    drawLine(
                        Color(0xFFDBDEE1),
                        start = Offset(w * 0.27f, h / 2f),
                        end = Offset(w * 0.73f, h / 2f),
                        strokeWidth = 1.05.dp.toPx()
                    )
                }
            }
        }
    }
}
