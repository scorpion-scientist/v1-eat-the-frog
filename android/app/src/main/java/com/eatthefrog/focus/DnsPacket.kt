package com.eatthefrog.focus

import java.nio.ByteBuffer

private val vpnDns = byteArrayOf(198.toByte(), 18, 0, 2)

data class DnsPacket(val source: ByteArray, val port: Int, val query: ByteArray) {
    fun answer(dns: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(28 + dns.size)
        buffer.put(0x45).put(0).putShort(buffer.capacity().toShort()).putInt(0)
        buffer.put(64).put(17).putShort(0).put(vpnDns).put(source)
        buffer.putShort(10, ipChecksum(buffer.array()))
        // IPv4 permits a zero UDP checksum. IP header checksum is mandatory.
        buffer.putShort(53).putShort(port.toShort()).putShort((8 + dns.size).toShort()).putShort(0)
        buffer.put(dns)
        return buffer.array()
    }

    companion object {
        fun parse(packet: ByteArray, size: Int): DnsPacket? {
            if (size < 28 || (packet[0].toInt() and 0xf0) != 0x40 || packet[9].toInt() != 17) return null
            val ihl = (packet[0].toInt() and 15) * 4
            val buffer = ByteBuffer.wrap(packet)
            val total = buffer.getShort(2).toInt() and 0xffff
            if (ihl < 20 || ihl + 8 > total || total > size || (buffer.getShort(6).toInt() and 0x3fff) != 0) return null
            if (!packet.copyOfRange(16, 20).contentEquals(vpnDns) || buffer.getShort(ihl + 2).toInt() != 53) return null
            val udpSize = buffer.getShort(ihl + 4).toInt() and 0xffff
            if (udpSize < 20 || udpSize != total - ihl) return null
            return DnsPacket(packet.copyOfRange(12, 16), buffer.getShort(ihl).toInt() and 0xffff,
                packet.copyOfRange(ihl + 8, total))
        }

        private fun ipChecksum(bytes: ByteArray): Short {
            var sum = 0
            val header = ByteBuffer.wrap(bytes)
            repeat(10) { sum += header.short.toInt() and 0xffff }
            while (sum > 0xffff) sum = (sum and 0xffff) + (sum ushr 16)
            return sum.inv().toShort()
        }
    }
}
