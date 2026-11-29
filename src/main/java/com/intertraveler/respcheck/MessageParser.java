package com.intertraveler.respcheck;

/**
 * 报文切分：把一份 HTTP 报文拆成头部段与体段。
 */
final class MessageParser {

    /** 请求头扫描段。 */
    static final String REQUEST_HEADERS = "request.headers";
    /** 请求体扫描段。 */
    static final String REQUEST_BODY = "request.body";
    /** 响应头扫描段。 */
    static final String RESPONSE_HEADERS = "response.headers";
    /** 响应体扫描段。 */
    static final String RESPONSE_BODY = "response.body";

    private MessageParser() {
    }

    /** 切分结果：报文不存在时 headers/body 均为 null。 */
    static final class Message {
        final String headers;
        final String body;

        Message(String headers, String body) {
            this.headers = headers;
            this.body = body;
        }
    }

    /** 以第一个空行为界切分，没有空行则整份报文视为体段。 */
    static Message parse(String raw) {
        if (raw == null) {
            return new Message(null, null);
        }
        int index = raw.indexOf("\r\n\r\n");
        int separatorLength = 4;
        int alt = raw.indexOf("\n\n");
        if (alt >= 0 && (index < 0 || alt < index)) {
            index = alt;
            separatorLength = 2;
        }
        if (index < 0) {
            return new Message("", raw);
        }
        return new Message(raw.substring(0, index), raw.substring(index + separatorLength));
    }
}
