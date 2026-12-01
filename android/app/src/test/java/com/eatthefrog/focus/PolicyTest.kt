package com.eatthefrog.focus

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyTest {
    @Test
    fun domainMatchingUsesLabelBoundaries() {
        val youtube = Rule("domain", "youtube.com", "domain_and_subdomains")
        assertTrue(youtube.matchesDomain("YouTube.Com."))
        assertTrue(youtube.matchesDomain("www.m.youtube.com"))
        assertFalse(youtube.matchesDomain("notyoutube.com"))
        assertFalse(youtube.matchesDomain("youtube.com.example.org"))
    }

    @Test
    fun localBudgetUsesShorterServerDeadlineAndAllowsForRounding() {
        val policy = Policy(
            1, "phone", 7, "ACTIVE", "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z",
            90, listOf(Rule("domain", "example.com", "domain_and_subdomains")),
        )
        assertEquals(59_000L, policy.budgetMs())
        assertEquals(0L, policy.copy(ttl = 0).budgetMs())
    }

    @Test
    fun ipv4DnsParserHandlesOptionsAndRejectsFragments() {
        val query = ByteArray(12)
        val packet = DnsPacket(byteArrayOf(10, 0, 0, 42), 5123, query).answer(query)
        assertEquals(40, packet.size)
        // Swap source and destination addresses and UDP ports to form a client query.
        val source = packet.copyOfRange(12, 16)
        packet.copyOfRange(16, 20).copyInto(packet, 12)
        source.copyInto(packet, 16)
        val ports = packet.copyOfRange(20, 22)
        packet.copyOfRange(22, 24).copyInto(packet, 20)
        ports.copyInto(packet, 22)
        assertEquals(5123, DnsPacket.parse(packet, packet.size)?.port)

        val withOptions = packet.copyOfRange(0, 20) + ByteArray(4) + packet.copyOfRange(20, packet.size)
        withOptions[0] = 0x46
        withOptions[3] = withOptions.size.toByte()
        assertEquals(5123, DnsPacket.parse(withOptions, withOptions.size)?.port)
        withOptions[6] = 0x20
        assertEquals(null, DnsPacket.parse(withOptions, withOptions.size))
    }
}
