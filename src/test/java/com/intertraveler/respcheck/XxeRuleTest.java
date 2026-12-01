package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/xxe.yaml} 的规则测试：XML 外部实体注入。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class XxeRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-XXE-ENTITY",
            "RC-GENERIC-XXE-FILE-READ",
    };

    @Test
    void matchesExternalEntityDeclaration() {
        String request = "POST /upload HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n"
                + "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GENERIC-XXE-ENTITY");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void xxeEntityRuleIgnoresPlainXml() {
        String request = "POST /upload HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n"
                + "<?xml version=\"1.0\"?><note><to>demo</to></note>";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-XXE-ENTITY").isEmpty());
    }

    @Test
    void matchesLeakedPasswdFile() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n"
                + "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GENERIC-XXE-FILE-READ");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void xxeFileReadRuleIgnoresOrdinaryResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"code\":0,\"data\":{\"id\":88123}}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-XXE-FILE-READ").isEmpty());
    }

    /** 误报回归：普通业务流量不应命中任何 XXE 规则。 */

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
