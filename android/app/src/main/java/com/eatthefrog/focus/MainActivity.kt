package com.eatthefrog.focus

import android.Manifest
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import java.net.IDN
import java.time.Instant
import java.util.Locale
import kotlinx.coroutines.delay

private val palette = darkColorScheme(
    primary = Color(0xFFC8F36B), onPrimary = Color(0xFF182600),
    background = Color(0xFF101612), onBackground = Color(0xFFEEF4E9), surface = Color(0xFF18221B),
    surfaceVariant = Color(0xFF243129), onSurface = Color(0xFFEEF4E9),
    onSurfaceVariant = Color(0xFFC1CDBE), outline = Color(0xFF829080),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = palette) {
                Surface(Modifier.fillMaxSize(), color = palette.background) {
                    FocusScreen()
                }
            }
        }
    }
}

private data class Profile(val name: String, val domains: List<String>, val app: String)
private val profiles = listOf(
    Profile("YouTube", listOf("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"), "com.google.android.youtube"),
    Profile("X", listOf("x.com", "twitter.com", "t.co", "twimg.com"), "com.twitter.android"),
    Profile("Reddit", listOf("reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"), "com.reddit.frontpage"),
)

@Composable
private fun FocusScreen(controller: Controller = viewModel()) {
    val state by controller.state.collectAsState()
    val context = LocalContext.current
    val signin = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        controller.acceptSignIn(it.data)
    }
    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == android.app.Activity.RESULT_OK) controller.resumeAgent()
    }
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    var confirmVpn by remember { mutableStateOf(false) }
    var revoke by remember { mutableStateOf<Target?>(null) }
    var elapsed by remember { mutableStateOf(Instant.now()) }
    LaunchedEffect(state.phoneId) { if (state.phoneId != null) controller.resumeAgent() }
    LaunchedEffect(Unit) {
        while (true) {
            elapsed = Instant.now()
            delay(1000)
        }
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(Modifier.widthIn(max = 600.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text("Eat the Frog", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
            if (!state.signedIn) {
                SignIn(state, controller) { signin.launch(it) }
                if (state.phoneId != null) {
                    Text("This phone remains paired and can receive policies.")
                    TextButton(onClick = controller::forgetPhone) { Text("Remove local enrollment") }
                }
            } else {
                val current = state.current
                val active = current?.state == "ACTIVE"
                SessionCard(current, elapsed, state.refreshed, state.busy, state.targets, controller)
                if (!active) SessionForm(state, controller)
                DeviceCard(state, controller, onRevoke = { revoke = it }, onVpn = {
                    val consent = VpnService.prepare(context)
                    val manager = context.getSystemService(ConnectivityManager::class.java)
                    val another = manager.getNetworkCapabilities(manager.activeNetwork)
                        ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true && !DnsVpnService.running
                    if (consent != null && another) confirmVpn = true
                    else if (consent != null) vpnPermission.launch(consent)
                    else controller.resumeAgent()
                }, onNotifications = {
                    if (Build.VERSION.SDK_INT >= 33) notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                })
                TextButton(onClick = controller::signOut, enabled = !state.busy) { Text("Sign out") }
            }
            state.message?.let { message ->
                Text(message, color = MaterialTheme.colorScheme.error)
                TextButton(onClick = controller::dismiss) { Text("Dismiss message") }
            }
        }
    }
    if (confirmVpn) {
        AlertDialog(onDismissRequest = { confirmVpn = false }, title = { Text("Another VPN is active") },
            text = { Text("Android allows one VPN at a time. Granting access may replace your current VPN. App blocking can work on its own.") },
            confirmButton = { TextButton(onClick = {
                confirmVpn = false
                VpnService.prepare(context)?.let { vpnPermission.launch(it) }
            }) { Text("Continue to Android settings") } },
            dismissButton = { TextButton(onClick = { confirmVpn = false }) { Text("Keep current VPN") } })
    }
    revoke?.let { target ->
        AlertDialog(onDismissRequest = { revoke = null }, title = { Text("Revoke ${target.name}?") },
            text = { Text("This removes server access. An offline device can keep enforcing until its local timer expires.") },
            confirmButton = { TextButton(onClick = { revoke = null; controller.revoke(target.id) }) { Text("Revoke device") } },
            dismissButton = { TextButton(onClick = { revoke = null }) { Text("Cancel") } })
    }
}

@Composable
private fun SignIn(state: Dashboard, controller: Controller, open: (Intent) -> Unit) {
    var origin by rememberSaveable { mutableStateOf(state.origin) }
    var issuer by rememberSaveable { mutableStateOf("") }
    var client by rememberSaveable { mutableStateOf("") }
    var audience by rememberSaveable { mutableStateOf("") }
    var debug by rememberSaveable { mutableStateOf(false) }
    var token by remember { mutableStateOf("") }
    Text("Connect to your Focus account", style = MaterialTheme.typography.titleMedium)
    Field(origin, { origin = it }, "API origin")
    if (debug) {
        OutlinedTextField(token, { token = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Local account token") },
            singleLine = true, visualTransformation = PasswordVisualTransformation())
        Button(onClick = { controller.signInDebug(origin, token) },
            enabled = !state.busy && origin.isNotBlank() && token.isNotBlank()) { Text("Sign in to local server") }
    } else {
        Field(issuer, { issuer = it }, "OIDC issuer")
        Field(client, { client = it }, "Public client ID")
        Field(audience, { audience = it }, "Provider audience parameter (optional)")
        Button(onClick = { controller.signIn(origin, issuer, client, audience, open) },
            enabled = !state.busy && origin.isNotBlank() && issuer.isNotBlank() && client.isNotBlank()) { Text("Sign in with browser") }
    }
    if (BuildConfig.DEBUG) TextButton(onClick = { debug = !debug }) {
        Text(if (debug) "Use browser sign-in" else "Local development sign-in")
    }
}

@Composable
private fun SessionCard(session: FocusSession?, now: Instant, fresh: Boolean, busy: Boolean, targets: List<Target>, controller: Controller) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            val active = session?.state == "ACTIVE"
            Text(when { active -> "Focus session"; session != null -> "Last session"; else -> "No active session" },
                style = MaterialTheme.typography.titleLarge)
            if (!fresh) Text("Waiting for a current server update.", color = palette.onSurfaceVariant)
            if (active && session != null) {
                val seconds = (Instant.parse(session.expiresAt).epochSecond - now.epochSecond).coerceAtLeast(0)
                Text(String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60),
                    style = MaterialTheme.typography.displayMedium, color = palette.primary)
                OutlinedButton(onClick = { controller.end(session.id) }, enabled = !busy) { Text("End focus") }
            }
            session?.delivery?.forEach { item ->
                val label = item.status.replaceFirstChar { it.titlecase(Locale.ROOT) }
                val detail = item.errors.values.joinToString(" · ")
                val deviceFresh = targets.any { it.id == item.id && it.fresh }
                Text("${item.name} · $label${if (!deviceFresh) " · Health unknown" else ""}")
                if (detail.isNotEmpty()) Text(detail, color = palette.onSurfaceVariant)
            }
            if (session?.state == "ENDED" && session.delivery.any { it.status == "pending" }) {
                Text("Waiting for devices to acknowledge the end. Their local timers expire independently.")
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SessionForm(state: Dashboard, controller: Controller) {
    var selected by rememberSaveable { mutableStateOf(arrayListOf<String>()) }
    var selectedProfiles by rememberSaveable { mutableStateOf(arrayListOf<String>()) }
    var minutes by rememberSaveable { mutableStateOf(30) }
    var domains by rememberSaveable { mutableStateOf("") }
    var packages by rememberSaveable { mutableStateOf("") }
    val chosen = selected.filter { id -> state.targets.any { it.id == id } }.toSet()
    val presets = profiles.filter { it.name in selectedProfiles }
    val hasAndroid = state.targets.any { it.id in chosen && it.platform == "android" }
    val customDomains = domains.split(Regex("[,\\s]+")).filter(String::isNotBlank)
    val normalizedDomains = customDomains.map { runCatching { IDN.toASCII(it).lowercase().removeSuffix(".") }.getOrDefault(it) }
    val rules = (presets.flatMap { it.domains } + normalizedDomains).map { Rule("domain", it, "domain_and_subdomains") } +
        if (hasAndroid) (presets.map { it.app } + packages.split(Regex("[,\\s]+")).filter(String::isNotBlank))
            .map { Rule("android_package", it, "exact") } else emptyList()
    Text("Set up focus", style = MaterialTheme.typography.titleLarge)
    Text("Target devices", style = MaterialTheme.typography.titleMedium)
    if (state.targets.isEmpty()) Text("Pair a device to start a session.")
    state.targets.forEach { target ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = target.id in chosen, onCheckedChange = { checked ->
                selected = ArrayList(if (checked) selected + target.id else selected - target.id)
            }, enabled = !state.busy)
            Text("${target.name} · ${if (target.platform == "android") "Android" else "Windows"}")
        }
    }
    Text("Blocklist", style = MaterialTheme.typography.titleMedium)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        profiles.forEach { profile ->
            FilterChip(selected = profile.name in selectedProfiles, onClick = {
                selectedProfiles = ArrayList(if (profile.name in selectedProfiles) selectedProfiles - profile.name else selectedProfiles + profile.name)
            }, label = { Text(profile.name) })
        }
    }
    Field(domains, { domains = it }, "Custom domains", "Separate with spaces or commas")
    if (hasAndroid) Field(packages, { packages = it }, "Custom Android packages", "Example com.example.app")
    Text("Duration", style = MaterialTheme.typography.titleMedium)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(30, 60, 120, 240).forEach { value ->
            FilterChip(selected = minutes == value, onClick = { minutes = value }, label = { Text("$value min") })
        }
    }
    Button(onClick = { controller.start(chosen, minutes, rules) }, modifier = Modifier.fillMaxWidth(),
        enabled = state.refreshed && !state.busy && chosen.isNotEmpty() && rules.isNotEmpty()) { Text("Start focus") }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceCard(
    state: Dashboard, controller: Controller, onRevoke: (Target) -> Unit, onVpn: () -> Unit, onNotifications: () -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val linked by RuntimeState.link.collectAsState()
    val accessibility by RuntimeState.app.collectAsState()
    val network by RuntimeState.network.collectAsState()
    HorizontalDivider()
    Text("Paired devices", style = MaterialTheme.typography.titleLarge)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.phoneId == null) OutlinedButton(onClick = controller::pairPhone, enabled = !state.busy) { Text("Pair this phone") }
        OutlinedButton(onClick = controller::newPairing, enabled = !state.busy) { Text("Pair Windows device") }
    }
    state.pairing?.let { pairing ->
        Text("Enter this one-use code in the Windows installer within five minutes.")
        Text(pairing.token, style = MaterialTheme.typography.titleMedium, color = palette.primary)
        TextButton(onClick = { clipboard.setText(AnnotatedString(pairing.token)) }) { Text("Copy pairing code") }
    }
    if (state.phoneId != null) {
        Text("This phone · $linked")
        Text("App guard ${if (accessibility) "enabled" else "permission needed"} · DNS $network")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }) { Text("App guard settings") }
            TextButton(onClick = onVpn) { Text("VPN permission") }
            if (Build.VERSION.SDK_INT >= 33) TextButton(onClick = onNotifications) { Text("Allow notifications") }
        }
    }
    state.targets.forEach { target ->
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(target.name, style = MaterialTheme.typography.titleMedium)
                val health = target.health?.takeIf { target.fresh }
                Text(if (health == null) "Health unknown · device offline or awaiting heartbeat"
                    else "App ${health.app} · DNS ${health.network} · Policy ${health.activeVersion ?: "inactive"}/${target.desiredVersion}")
                TextButton(onClick = { onRevoke(target) }, enabled = !state.busy) { Text("Revoke device") }
            }
        }
    }
    Spacer(Modifier.height(8.dp))
}

@Composable
private fun Field(value: String, edit: (String) -> Unit, label: String, detail: String? = null) {
    OutlinedTextField(value, edit, modifier = Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
        supportingText = detail?.let { { Text(it) } })
}
