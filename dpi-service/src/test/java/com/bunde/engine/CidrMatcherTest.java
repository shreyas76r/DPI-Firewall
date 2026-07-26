package com.bunde.engine;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

/**
 * Unit tests for CidrMatcher — CIDR subnet matching logic.
 */
class CidrMatcherTest {

    @Test
    @DisplayName("/24 should match all IPs in the subnet")
    void testSlash24() {
        CidrMatcher matcher = new CidrMatcher("192.168.1.0/24");

        // IPs in the 192.168.1.x range should match
        assertThat(matcher.matches("192.168.1.0")).isTrue();
        assertThat(matcher.matches("192.168.1.1")).isTrue();
        assertThat(matcher.matches("192.168.1.42")).isTrue();
        assertThat(matcher.matches("192.168.1.255")).isTrue();

        // IPs outside the range should NOT match
        assertThat(matcher.matches("192.168.2.0")).isFalse();
        assertThat(matcher.matches("192.168.0.255")).isFalse();
        assertThat(matcher.matches("10.0.0.1")).isFalse();
    }

    @Test
    @DisplayName("/8 should match the entire first-octet range")
    void testSlash8() {
        CidrMatcher matcher = new CidrMatcher("10.0.0.0/8");

        // All 10.x.x.x should match
        assertThat(matcher.matches("10.0.0.0")).isTrue();
        assertThat(matcher.matches("10.0.0.1")).isTrue();
        assertThat(matcher.matches("10.255.255.255")).isTrue();
        assertThat(matcher.matches("10.100.50.25")).isTrue();

        // Other ranges should not match
        assertThat(matcher.matches("11.0.0.0")).isFalse();
        assertThat(matcher.matches("192.168.1.1")).isFalse();
    }

    @Test
    @DisplayName("/32 should match exactly one IP")
    void testSlash32() {
        CidrMatcher matcher = new CidrMatcher("192.168.1.42/32");

        assertThat(matcher.matches("192.168.1.42")).isTrue();
        assertThat(matcher.matches("192.168.1.43")).isFalse();
        assertThat(matcher.matches("192.168.1.41")).isFalse();
    }

    @Test
    @DisplayName("/0 should match all IPs")
    void testSlash0() {
        CidrMatcher matcher = new CidrMatcher("0.0.0.0/0");

        assertThat(matcher.matches("0.0.0.0")).isTrue();
        assertThat(matcher.matches("192.168.1.1")).isTrue();
        assertThat(matcher.matches("255.255.255.255")).isTrue();
        assertThat(matcher.matches("10.0.0.1")).isTrue();
    }

    @Test
    @DisplayName("/16 should match a Class B range")
    void testSlash16() {
        CidrMatcher matcher = new CidrMatcher("172.16.0.0/16");

        assertThat(matcher.matches("172.16.0.0")).isTrue();
        assertThat(matcher.matches("172.16.255.255")).isTrue();
        assertThat(matcher.matches("172.16.100.50")).isTrue();
        assertThat(matcher.matches("172.17.0.0")).isFalse();
    }

    @Test
    @DisplayName("Should reject invalid CIDR strings")
    void testInvalidCidr() {
        assertThatThrownBy(() -> new CidrMatcher("not-an-ip"))
            .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> new CidrMatcher("192.168.1.0/33"))
            .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> new CidrMatcher("192.168.1.0/-1"))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("FiveTuple.parseIp should correctly parse dotted-decimal IPs")
    void testIpParsing() {
        assertThat(FiveTuple.parseIp("192.168.1.5")).isEqualTo(0xC0A80105L);
        assertThat(FiveTuple.parseIp("10.0.0.1")).isEqualTo(0x0A000001L);
        assertThat(FiveTuple.parseIp("8.8.8.8")).isEqualTo(0x08080808L);
        assertThat(FiveTuple.parseIp("255.255.255.255")).isEqualTo(0xFFFFFFFFL);
        assertThat(FiveTuple.parseIp("0.0.0.0")).isEqualTo(0L);
    }
}
