package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/spring.yaml} 的规则测试：Spring Boot Actuator 与 Spring Cloud 利用载荷。
 *
 * <p>引擎自身的行为（去重、排序、截断等）在 {@link RespCheckTest} 里验证。
 */
class SpringRuleTest {

    /** Actuator。 */

    @Test
    void matchesActuatorEnvPathInRequest() {
        String request = "GET /actuator/env HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-ENV");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesActuatorEnvContentInResponseBody() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"propertySources\":[{\"name\":\"systemProperties\",\"properties\":{}}]}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-ENV");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains("propertySources"));
    }

    @Test
    void matchesActuatorHeapdump() {
        String request = "GET /actuator/heapdump HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-HEAPDUMP");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesOtherActuatorEndpoints() {
        String request = "GET /actuator/beans HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-ENDPOINT").size());
    }

    @Test
    void doesNotMatchHealthEndpointOrEnvEndpoint() {
        String health = "GET /actuator/health HTTP/1.1\r\nHost: demo.local\r\n\r\n";
        String env = "GET /actuator/env HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult healthResult = RespCheck.scan(health, null);
        ScanResult envResult = RespCheck.scan(env, null);

        assertTrue(TestSupport.findingsOf(healthResult, "RC-SPRING-ACTUATOR-ENDPOINT").isEmpty(),
                "health 是常见的公开端点，不在本规则范围内");
        assertTrue(TestSupport.findingsOf(envResult, "RC-SPRING-ACTUATOR-ENDPOINT").isEmpty(),
                "env 由 RC-SPRING-ACTUATOR-ENV 单独负责，不重复报告");
    }

    @Test
    void doesNotMatchMonitoredActuatorEndpoints() {
        String metrics = "GET /actuator/metrics HTTP/1.1\r\nHost: demo.local\r\n\r\n";
        String prometheus = "GET /actuator/prometheus HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult metricsResult = RespCheck.scan(metrics, null);
        ScanResult prometheusResult = RespCheck.scan(prometheus, null);

        assertTrue(TestSupport.findingsOf(metricsResult, "RC-SPRING-ACTUATOR-ENDPOINT").isEmpty(),
                "metrics 由监控系统常规拉取，不在本规则范围内");
        assertTrue(TestSupport.findingsOf(prometheusResult, "RC-SPRING-ACTUATOR-ENDPOINT").isEmpty(),
                "prometheus 是常见的采集端点，不在本规则范围内");
    }

    @Test
    void matchesSecretInActuatorOutput() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"spring.datasource.password\":\"s3cr3t\",\"spring.datasource.url\":\"jdbc:mysql://db/app\"}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-SECRET");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains("s3cr3t"));
        assertFalse(findings.get(0).getMatch().contains("jdbc:mysql"),
                "命中片段不应把后面的配置项一起吞进来");
    }

    @Test
    void doesNotMatchSecretRuleOutsideResponseBody() {
        String request = "POST /x HTTP/1.1\r\n\r\n{\"spring.datasource.password\":\"s3cr3t\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-SPRING-ACTUATOR-SECRET").isEmpty(),
                "该规则限定在 response.body");
    }

    /** Spring4Shell。 */

    @Test
    void matchesSpring4ShellPayload() {
        String request = "POST /x HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "class.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7B%7Di";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-4SHELL");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains("class.module.classLoader"));
    }

    @Test
    void matchesShorterSpring4ShellMarker() {
        String request = "POST /x HTTP/1.1\r\n\r\nclass.module.classLoader";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-SPRING-4SHELL").size());
    }

    @Test
    void excludeSuppressesSpring4ShellInSameSection() {
        String response = "HTTP/1.1 403 OK\r\n\r\nwaf blocked: class.module.classLoader";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-SPRING-4SHELL").isEmpty(),
                "excludes 应在本段内抑制该规则");
    }

    /** Spring Cloud Function。 */

    @Test
    void matchesRoutingExpressionHeader() {
        String request = "POST / HTTP/1.1\r\n"
                + "spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec('id')\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-CLOUD-FUNCTION-SPEL");
        assertFalse(findings.isEmpty());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesSpelRuntimeCallAlone() {
        String request = "POST / HTTP/1.1\r\n\r\nT(java.lang.Runtime).getRuntime().exec('id')";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-SPRING-CLOUD-FUNCTION-SPEL").size());
    }

    /** Spring Cloud Gateway。 */

    @Test
    void gatewayRouteRuleIgnoresOrdinaryRouteCreation() {
        String request = "POST /actuator/gateway/routes/test HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
                + "{\"id\":\"test\",\"uri\":\"http://example.com\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-SPRING-CLOUD-GATEWAY-ROUTE").isEmpty(),
                "正常创建路由是常规运维操作，不应命中路由注入规则");
    }

    @Test
    void matchesGatewaySpelTemplate() {
        String request = "POST /actuator/gateway/routes/test HTTP/1.1\r\n\r\n"
                + "{\"predicates\":[{\"args\":{\"_genkey_0\":\"#{T(java.lang.Runtime).getRuntime().exec('id')}\"}}]}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-SPRING-CLOUD-GATEWAY-ROUTE").isEmpty());
    }

    @Test
    void gatewaySpelTemplateDoesNotAlsoTriggerFunctionRule() {
        String request = "POST /actuator/gateway/routes/test HTTP/1.1\r\n\r\n"
                + "{\"args\":{\"_genkey_0\":\"#{T(java.lang.Runtime).getRuntime().exec('id')}\"}}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-SPRING-CLOUD-FUNCTION-SPEL").isEmpty(),
                "带 #{ 前缀的 SpEL 属于网关路由场景，不应重复计入 Function 规则");
    }

    /** Spring Cloud Config Server。 */

    @Test
    void matchesConfigServerPathTraversal() {
        String request = "GET /actuator/env/..;/env HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SPRING-CLOUD-CONFIG-PATH-TRAVERSAL");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesUrlEncodedPathTraversal() {
        String request = "GET /actuator/env/..%3b/env HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-SPRING-CLOUD-CONFIG-PATH-TRAVERSAL").size());
    }

    @Test
    void doesNotMatchPlainDotDotSegment() {
        String request = "GET /static/../index.html HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-SPRING-CLOUD-CONFIG-PATH-TRAVERSAL").isEmpty(),
                "普通 ../ 属于正常路径归一化，不应命中");
    }

    /** 元数据。 */

    @Test
    void fourShellRuleCarriesCveTag() {
        Rule rule = TestSupport.loadRule("RC-SPRING-4SHELL");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("injection", rule.getCategory());
        assertTrue(rule.getTags().contains("cve:CVE-2022-22965"), rule.getTags().toString());
        assertEquals(1, rule.getExcludes().size());
    }

    @Test
    void cloudFunctionRuleCarriesCveTag() {
        Rule rule = TestSupport.loadRule("RC-SPRING-CLOUD-FUNCTION-SPEL");

        assertNotNull(rule);
        assertTrue(rule.getTags().contains("cve:CVE-2022-22963"), rule.getTags().toString());
    }

    @Test
    void gatewayRuleCarriesCveTag() {
        Rule rule = TestSupport.loadRule("RC-SPRING-CLOUD-GATEWAY-ROUTE");

        assertNotNull(rule);
        assertTrue(rule.getTags().contains("cve:CVE-2022-22947"), rule.getTags().toString());
    }
}
