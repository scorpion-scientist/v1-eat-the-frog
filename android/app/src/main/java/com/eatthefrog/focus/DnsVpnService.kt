package com.eatthefrog.focus

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.content.Intent
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.xbill.DNS.ARecord
import org.xbill.DNS.DClass
import org.xbill.DNS.Flags
import org.xbill.DNS.Message
import org.xbill.DNS.Name
import org.xbill.DNS.Opcode
import org.xbill.DNS.Rcode
import org.xbill.DNS.Record
import org.xbill.DNS.Section
import org.xbill.DNS.Type

private const val PROBE_ZONE = ".focus-health.invalid."
private val probeAnswer = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 87))

class DnsVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var manager: ConnectivityManager
    private var tunnel: ParcelFileDescriptor? = null

    private data class Route(val network: Network, val upstreams: List<InetAddress>)

    override fun onCreate() {
        super.onCreate()
        running = true
        manager = getSystemService(ConnectivityManager::class.java)
        try {
            startForeground(11, notification("DNS filtering", "Filtering DNS on this Android device"))
        } catch (_: SecurityException) {
            RuntimeState.network.value = "unavailable"
            stopSelf()
            return
        }
        scope.launch { monitor() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_NOT_STICKY

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        scope.cancel()
        closeTunnel()
        running = false
        RuntimeState.network.value = "inactive"
        super.onDestroy()
    }

    private fun closeTunnel() {
        tunnel?.let { runCatching { it.close() } }
        tunnel = null
    }

    @Suppress("DEPRECATION") // Query candidate physical networks while the app VPN is the default.
    private fun route(): Route? {
        val physical = manager.allNetworks.filter { network ->
            val caps = manager.getNetworkCapabilities(network) ?: return@filter false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        }
        val selected = manager.activeNetwork?.takeIf { it in physical } ?: physical.singleOrNull() ?: return null
        val links = manager.getLinkProperties(selected) ?: return null
        if (Build.VERSION.SDK_INT >= 28 && links.isPrivateDnsActive) return null
        val upstreams = links.dnsServers.filter { address ->
            !address.isLoopbackAddress && !address.isAnyLocalAddress &&
                (address is Inet4Address || address is Inet6Address)
        }
        return upstreams.takeIf { it.isNotEmpty() }?.let { Route(selected, it.take(4)) }
    }

    private suspend fun monitor() = coroutineScope {
        while (isActive) {
            val selected = route()
            if (selected == null) {
                RuntimeState.network.value = "degraded"
                delay(3000)
                continue
            }
            val descriptor = runCatching {
                Builder().setSession("Eat the Frog · DNS").setMtu(1500)
                    .addAddress("198.18.0.1", 32).addDnsServer("198.18.0.2")
                    .addRoute("198.18.0.2", 32).allowFamily(android.system.OsConstants.AF_INET6)
                    .setUnderlyingNetworks(arrayOf(selected.network))
                    .setBlocking(false).establish()
            }.getOrNull()
            if (descriptor == null) {
                RuntimeState.network.value = "unavailable"
                delay(3000)
                continue
            }
            tunnel = descriptor
            val worker = launch(Dispatchers.IO) {
                runCatching { exchangePackets(descriptor, selected) { isActive } }
            }
            try {
                while (worker.isActive && route() == selected && RuntimeState.policy(this@DnsVpnService).active() != null) {
                    // Probe the OS resolver and an upstream query independently.
                    // No queried domain or packet data is recorded.
                    val healthy = withContext(Dispatchers.IO) { probe(selected) }
                    RuntimeState.network.value = if (healthy) "ready" else "degraded"
                    if (!healthy) break
                    for (second in 1..10) {
                        if (route() != selected || !worker.isActive) break
                        delay(1000)
                    }
                }
            } finally {
                closeTunnel()
                worker.cancel()
            }
            RuntimeState.network.value = "degraded"
            delay(3000)
        }
    }

    private fun probe(route: Route): Boolean = runCatching {
        val nonce = System.nanoTime().toString(16).removePrefix("-")
        val systemReachedVpn = InetAddress.getAllByName("$nonce${PROBE_ZONE}").contains(probeAnswer)
        val upstream = forward(Message.newQuery(Record.newRecord(Name.fromString("example.com."), Type.A, DClass.IN)), route)
        systemReachedVpn && upstream?.rcode == Rcode.NOERROR && upstream.getSection(Section.ANSWER).isNotEmpty()
    }.getOrDefault(false)

    private fun exchangePackets(descriptor: ParcelFileDescriptor, route: Route, running: () -> Boolean) {
        val file = descriptor.fileDescriptor
        val fds = arrayOf(StructPollfd().apply { fd = file; events = OsConstants.POLLIN.toShort() })
        val buffer = ByteArray(1600)
        // A bounded poll lets the worker stop even when no apps are querying DNS.
        while (running() && file.valid()) {
            if (Os.poll(fds, 250) == 0) continue
            val count = try {
                Os.read(file, buffer, 0, buffer.size)
            } catch (error: ErrnoException) {
                if (error.errno == OsConstants.EAGAIN) continue
                throw error
            }
            if (count <= 0) return
            val packet = DnsPacket.parse(buffer, count) ?: continue
            val query = runCatching { Message(packet.query) }.getOrNull() ?: continue
            val question = query.question ?: continue
            if (query.header.getFlag(Flags.QR.toInt()) || query.header.opcode != Opcode.QUERY ||
                query.header.getCount(Section.QUESTION) != 1) continue
            val reply = Message(query.header.id).apply {
                header.setFlag(Flags.QR.toInt())
                header.setFlag(Flags.RA.toInt())
                if (query.header.getFlag(Flags.RD.toInt())) header.setFlag(Flags.RD.toInt())
                addRecord(question, Section.QUESTION)
            }
            val policy = RuntimeState.policy(this).active()
            val name = question.name.toString()
            val answer = when {
                name.endsWith(PROBE_ZONE) -> reply.apply {
                    if (question.type == Type.A) addRecord(ARecord(question.name, DClass.IN, 0, probeAnswer), Section.ANSWER)
                }
                policy?.rules?.any { it.matchesDomain(name) } == true -> reply.apply {
                    header.rcode = Rcode.NXDOMAIN
                }
                else -> forward(query, route) ?: reply.apply { header.rcode = Rcode.SERVFAIL }
            }
            val capacity = (query.opt?.payloadSize ?: 512).coerceIn(512, 1232)
            val bytes = packet.answer(answer.toWire(capacity))
            try {
                Os.write(file, bytes, 0, bytes.size)
            } catch (error: ErrnoException) {
                // A saturated TUN queue can drop a UDP response; clients retry.
                if (error.errno != OsConstants.EAGAIN) throw error
            }
        }
    }

    private fun forward(query: Message, route: Route): Message? {
        val wire = query.toWire()
        for (upstream in route.upstreams) {
            val endpoint = InetSocketAddress(upstream, 53)
            try {
                // Bind only resolver sockets to the selected physical network.
                // Ordinary app traffic is outside the VPN's single DNS route.
                val answer = DatagramSocket(null).use { socket ->
                    check(protect(socket))
                    route.network.bindSocket(socket)
                    socket.connect(endpoint)
                    socket.soTimeout = 800
                    socket.send(DatagramPacket(wire, wire.size))
                    val packet = DatagramPacket(ByteArray(4096), 4096)
                    socket.receive(packet)
                    Message(packet.data.copyOf(packet.length))
                }
                val complete = if (answer.header.getFlag(Flags.TC.toInt())) {
                    Socket().use { socket ->
                        check(protect(socket))
                        route.network.bindSocket(socket)
                        socket.soTimeout = 800
                        socket.connect(endpoint, 800)
                        DataOutputStream(socket.getOutputStream()).apply { writeShort(wire.size); write(wire); flush() }
                        val input = DataInputStream(socket.getInputStream())
                        Message(ByteArray(input.readUnsignedShort()).also(input::readFully))
                    }
                } else answer
                if (complete.header.id == query.header.id && complete.header.getFlag(Flags.QR.toInt()) &&
                    complete.question == query.question && complete.rcode !in setOf(Rcode.SERVFAIL, Rcode.REFUSED)) return complete
            } catch (_: Exception) {
                // Try the next OS-configured resolver without logging DNS names.
            }
        }
        return null
    }

    companion object {
        @Volatile var running = false
            private set
    }
}
