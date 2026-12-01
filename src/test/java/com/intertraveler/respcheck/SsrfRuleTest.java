package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/ssrf.yaml} 的规则测试：服务端请求伪造。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class SsrfRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-SSRF-CLOUD-METADATA",
            "RC-GENERIC-SSRF-INTERNAL-PROTOCOL",
    };

    @Test
    void matchesCloudMetadataTarget() {
        String request = "GET /api/fetch?url=http://169.254.169.254/latest/meta-data/iam/"
                + "security-credentials/ HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GENERIC-SSRF-CLOUD-METADATA");
        assertFalse(findings.isEmpty());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesAliyunMetadataTarget() {
        String request = "POST /proxy HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"url\":\"http://100.100.100.200/latest/meta-data/ram/security-credentials/\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-CLOUD-METADATA").isEmpty());
    }

    @Test
    void matchesGoogleMetadataTarget() {
        String request = "GET /api/fetch?url=http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-CLOUD-METADATA").isEmpty());
    }

    @Test
    void ssrfRuleIgnoresOrdinaryHttpCall() {
        String request = "GET /api/fetch?url=http://api.example.com/v1/items HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-CLOUD-METADATA").isEmpty(),
                "普通外网调用不应命中");
    }

    @Test
    void matchesGopherProtocolTarget() {
        String request = "GET /api/fetch?url=gopher://127.0.0.1:6379/_%2A1%0D%0A$4%0APING%0D%0A HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-INTERNAL-PROTOCOL").isEmpty());
    }

    @Test
    void matchesFileProtocolTarget() {
        String request = "GET /api/fetch?url=file:///etc/passwd HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-INTERNAL-PROTOCOL").isEmpty());
    }

    @Test
    void ssrfRuleIgnoresOrdinaryHttpsUrl() {
        String request = "GET /api/fetch?url=https://cdn.example.com/avatar.png HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-SSRF-INTERNAL-PROTOCOL").isEmpty(),
                "普通 https 资源不应命中");
    }

    /** 误报回归：普通业务流量不应命中任何 SSRF 规则。 */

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

    @Test
    void genericRulesAreTaggedAsGeneric() {
        for (String ruleId : RULE_IDS) {
            Rule rule = TestSupport.loadRule(ruleId);
            assertNotNull(rule, "规则应能从内置规则集加载: " + ruleId);
            assertTrue(rule.getTags().contains("product:generic"), ruleId + " 应标记为通用规则");
            assertNotNull(rule.getSeverity(), "规则应有 severity: " + ruleId);
        }
    }
}
