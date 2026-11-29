package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class MessageParserTest {

    @Test
    void splitsHeadersAndBodyOnCrLfBlankLine() {
        MessageParser.Message message = MessageParser.parse(
                "GET / HTTP/1.1\r\nHost: demo.local\r\n\r\nhello body");

        assertEquals("GET / HTTP/1.1\r\nHost: demo.local", message.headers);
        assertEquals("hello body", message.body);
    }

    @Test
    void splitsHeadersAndBodyOnLfBlankLine() {
        MessageParser.Message message = MessageParser.parse(
                "GET / HTTP/1.1\nHost: demo.local\n\nhello body");

        assertEquals("GET / HTTP/1.1\nHost: demo.local", message.headers);
        assertEquals("hello body", message.body);
    }

    @Test
    void treatsMessageWithoutSeparatorAsBody() {
        MessageParser.Message message = MessageParser.parse("just some text");

        assertEquals("", message.headers);
        assertEquals("just some text", message.body);
    }

    @Test
    void keepsEmptyBodyWhenOnlyHeadersPresent() {
        MessageParser.Message message = MessageParser.parse("GET / HTTP/1.1\r\nHost: demo.local\r\n\r\n");

        assertEquals("GET / HTTP/1.1\r\nHost: demo.local", message.headers);
        assertEquals("", message.body);
    }

    @Test
    void handlesNullMessage() {
        MessageParser.Message message = MessageParser.parse(null);

        assertNull(message.headers);
        assertNull(message.body);
    }

    @Test
    void onlyFirstBlankLineSeparates() {
        MessageParser.Message message = MessageParser.parse(
                "GET / HTTP/1.1\r\n\r\nfirst\r\n\r\nsecond");

        assertEquals("GET / HTTP/1.1", message.headers);
        assertEquals("first\r\n\r\nsecond", message.body);
    }
}
