package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/struts2.yaml} 的规则测试：Struts2 OGNL 注入相关规则。
 *
 * <p>用例里的报文取自 vulhub struts2 环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class Struts2RuleTest {

    private static final String[] RULE_IDS = {
            "RC-STRUTS2-S2-045-OGNL",
            "RC-STRUTS2-S2-046-FILENAME",
            "RC-STRUTS2-S2-052-XSTREAM",
            "RC-STRUTS2-S2-057-OGNL-NAMESPACE",
            "RC-STRUTS2-S2-061-OGNL",
            "RC-STRUTS2-S2-001-OGNL",
    };

    @Test
    void matchesStruts2S2045OgnlInContentType() {
        String request = "POST / HTTP/1.1\r\nHost: localhost:8080\r\n"
                + "Content-Type: %{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse']"
                + ".addHeader('vulhub',233*233)}.multipart/form-data\r\nContent-Length: 0\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-STRUTS2-S2-045-OGNL");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesStruts2S2046OgnlInFilename() {
        String request = "POST / HTTP/1.1\r\nHost: localhost:8080\r\n"
                + "Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryXd004BVJN9pBYBL2\r\n\r\n"
                + "------WebKitFormBoundaryXd004BVJN9pBYBL2\r\n"
                + "Content-Disposition: form-data; name=\"upload\"; "
                + "filename=\"%{#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse']"
                + ".addHeader('X-Test',233*233)}b\"\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-STRUTS2-S2-046-FILENAME").size());
    }

    @Test
    void matchesStruts2S2052XstreamGadget() {
        String request = "POST /orders/3/edit HTTP/1.1\r\nHost: your-ip:8080\r\n"
                + "Content-Type: application/xml\r\n\r\n"
                + "<map><entry><jdk.nashorn.internal.objects.NativeString><flags>0</flags>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-STRUTS2-S2-052-XSTREAM");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesStruts2S2057OgnlInNamespace() {
        String request = "GET /struts2-showcase/$%7B233*233%7D/actionChain1.action HTTP/1.1\r\n"
                + "Host: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-STRUTS2-S2-057-OGNL-NAMESPACE").size());
    }

    @Test
    void matchesStruts2S2061OgnlInBody() {
        String request = "POST /index.action HTTP/1.1\r\nHost: localhost:8080\r\n"
                + "Content-Type: multipart/form-data; boundary=----WebKitFormBoundary\r\n\r\n"
                + "------WebKitFormBoundary\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n"
                + "%{(#instancemanager=#application[\"org.apache.tomcat.InstanceManager\"]).(#bean=1)}"
                + "\r\n------WebKitFormBoundary--";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-STRUTS2-S2-061-OGNL");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesStruts2S2001OgnlPayload() {
        String request = "GET /index.action HTTP/1.1\r\nHost: localhost:8080\r\n\r\n"
                + "%{#a=(new java.lang.ProcessBuilder(new java.lang.String[]{\"pwd\"}))"
                + ".redirectErrorStream(true).start()}";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-STRUTS2-S2-001-OGNL").size());
    }

    @Test
    void doesNotMatchOrdinaryStrutsRequest() {
        String request = "GET /index.action HTTP/1.1\r\nHost: localhost:8080\r\n"
                + "User-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-045-OGNL").isEmpty());
        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-046-FILENAME").isEmpty());
        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-052-XSTREAM").isEmpty());
        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-057-OGNL-NAMESPACE").isEmpty());
        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-061-OGNL").isEmpty());
        assertTrue(TestSupport.findingsOf(result, "RC-STRUTS2-S2-001-OGNL").isEmpty());
    }

    /** 误报回归。 */

    @Test
    void ordinaryTrafficTriggersNoRule() {
        ScanResult result = TestSupport.scanOrdinaryTraffic();

        TestSupport.assertNoneMatched(result, RULE_IDS);
    }

    /** 元数据。 */

    @Test
    void everyRuleCarriesProductTagAndDescription() {
        TestSupport.assertProductMetadataPresent(RULE_IDS);
    }
}
