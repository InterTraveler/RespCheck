package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/apache.yaml} 的规则测试：Apache HTTP Server 与 Apache Tomcat。
 *
 * <p>引擎自身的行为（去重、排序、截断等）在 {@link RespCheckTest} 里验证。
 */
class ApacheRuleTest {

    /** 版本指纹。 */

    @Test
    void matchesVulnerableHttpdVersionInResponseHeaders() {
        String response = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-APACHE-HTTPD-VULNERABLE-VERSION");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains("2.4.49"));
    }

    @Test
    void matchesSecondVulnerableHttpdVersion() {
        String response = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.50\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-APACHE-HTTPD-VULNERABLE-VERSION").size());
    }

    @Test
    void doesNotMatchPatchedHttpdVersion() {
        String response = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.51\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-APACHE-HTTPD-VULNERABLE-VERSION").isEmpty());
    }

    @Test
    void doesNotMatchOtherWebServers() {
        String response = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-APACHE-HTTPD-VULNERABLE-VERSION").isEmpty());
    }

    /** mod_status。 */

    @Test
    void matchesServerStatusPathInRequest() {
        String request = "GET /server-status?auto HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-APACHE-HTTPD-SERVER-STATUS");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesServerStatusPageInResponseBody() {
        String response = "HTTP/1.1 200 OK\r\n\r\nApache Server Status for demo.local";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-APACHE-HTTPD-SERVER-STATUS");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    /** 版本泄露指纹。 */

    @Test
    void matchesHttpdVersionFingerprintButNotNginx() {
        ScanResult apache = RespCheck.scan(null, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.51\r\n\r\n");
        ScanResult nginx = RespCheck.scan(null, "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n");

        List<Finding> findings = TestSupport.findingsOf(apache, "RC-APACHE-HTTPD-SERVER-VERSION");
        assertEquals(1, findings.size());
        assertTrue(findings.get(0).getMatch().contains("Apache/2.4.51"),
                "命中片段应包含完整版本号: " + findings.get(0).getMatch());
        assertTrue(TestSupport.findingsOf(nginx, "RC-APACHE-HTTPD-SERVER-VERSION").isEmpty(),
                "nginx 的 Server 头不应命中 Apache 规则");
    }

    /** Ghostcat。 */

    @Test
    void matchesGhostcatWebInfRequest() {
        String request = "GET /WEB-INF/web.xml HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-REQUEST");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesGhostcatAjpEncodedPrefix() {
        String request = "GET /?%3E/WEB-INF/web.xml HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-REQUEST").size());
    }

    @Test
    void ghostcatRequestRuleDoesNotMatchResponseBody() {
        String response = "HTTP/1.1 200 OK\r\n\r\nGET /WEB-INF/web.xml HTTP/1.1";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-REQUEST").isEmpty(),
                "该规则限定在 request.headers");
    }

    @Test
    void matchesLeakedWebXmlInResponseBody() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<web-app xmlns=\"http://xmlns.jcp.org/xml/ns/javaee\" version=\"3.1\">";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-FILE");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void leakedWebXmlRuleDoesNotMatchRequest() {
        String request = "GET /x HTTP/1.1\r\n\r\n<web-app version=\"3.1\">";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-FILE").isEmpty(),
                "该规则限定在 response.body");
    }

    /** CVE-2025-24813。 */

    @Test
    void matchesPutWithEncodedPathTraversal() {
        String request = "PUT /foo%2f..%2fwebapps/ROOT/evil.jsp HTTP/1.1\r\n"
                + "Host: demo.local\r\nContent-Length: 12\r\n\r\nhello world";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-TOMCAT-PUT-PATH-TRAVERSAL");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchPlainPutRequest() {
        String request = "PUT /uploads/photo.jpg HTTP/1.1\r\nContent-Length: 12\r\n\r\nhello world";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-PUT-PATH-TRAVERSAL").isEmpty());
    }

    /** CVE-2020-9484。 */

    @Test
    void matchesSessionIdPointingAtFilePath() {
        String request = "GET /app;jsessionid=../../uploaded.jsp HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-TOMCAT-SESSION-PERSISTENCE").size());
    }

    @Test
    void doesNotMatchNormalSessionId() {
        String request = "GET /app;jsessionid=1A2B3C4D5E6F HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-SESSION-PERSISTENCE").isEmpty());
    }

    /** Tomcat 指纹。 */

    @Test
    void matchesCoyoteFingerprint() {
        String response = "HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-TOMCAT-SERVER-FINGERPRINT");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchCoyoteRuleForPlainApache() {
        String response = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.51\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-SERVER-FINGERPRINT").isEmpty());
    }

    /** 元数据。 */

    @Test
    void vulnerableVersionRuleCarriesCveTags() {
        Rule rule = TestSupport.loadRule("RC-APACHE-HTTPD-VULNERABLE-VERSION");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("version", rule.getCategory());
        assertTrue(rule.getTags().contains("cve:CVE-2021-41773"), rule.getTags().toString());
        assertTrue(rule.getTags().contains("cve:CVE-2021-42013"), rule.getTags().toString());
        assertEquals(1, rule.getTargets().size());
        assertTrue(rule.getTargets().contains("response.headers"));
        assertFalse(rule.getDescription().isEmpty());
    }

    @Test
    void payloadRulesDeclareBlockMarkersAsExcludes() {
        Rule rule = TestSupport.loadRule("RC-TOMCAT-AJP-GHOSTCAT-FILE");

        assertNotNull(rule);
        assertEquals(1, rule.getExcludes().size());
        assertTrue(rule.getExcludes().get(0).contains("waf"), rule.getExcludes().get(0));
    }

    @Test
    void excludeSuppressesLeakedWebXmlInSameSection() {
        String response = "HTTP/1.1 403 OK\r\n\r\nwaf blocked: <web-app version=\"3.1\">";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-TOMCAT-AJP-GHOSTCAT-FILE").isEmpty(),
                "excludes 应在本段内抑制该规则");
    }
}
