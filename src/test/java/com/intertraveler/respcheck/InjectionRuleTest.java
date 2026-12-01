package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/injection.yaml} 的规则测试：命令注入 / 模板注入 / 表达式注入 / 文件包含。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class InjectionRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-CMD-INJECTION",
            "RC-GENERIC-TEMPLATE-INJECTION",
            "RC-GENERIC-EL-INJECTION",
            "RC-GENERIC-PHP-FILTER-CHAIN",
    };

    // ============ 命令注入 ============

    @Test
    void matchesSemicolonCommandInjection() {
        String request = "GET /ping?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-CMD-INJECTION").isEmpty());
    }

    @Test
    void matchesCommandSubstitutionPayload() {
        String request = "POST /run HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"cmd\":\"$(whoami)\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-CMD-INJECTION").isEmpty());
    }

    @Test
    void cmdInjectionRuleIgnoresPipeInBusinessText() {
        String request = "POST /notes HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"note\":\"a | b\",\"title\":\"who | what\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-CMD-INJECTION").isEmpty(),
                "业务文本里的竖线不应被当成命令注入");
    }

    // ============ 模板注入 ============

    @Test
    void matchesJinja2ArithmeticTemplate() {
        String request = "GET /?name={{7*7}} HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-TEMPLATE-INJECTION").isEmpty());
    }

    @Test
    void matchesFreeMarkerAssign() {
        String request = "GET /?tpl=%3C%23assign%20x%3D%22freemarker%22%3E HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-TEMPLATE-INJECTION").isEmpty());
    }

    @Test
    void templateInjectionRuleIgnoresVueInterpolationInResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                + "<div>{{ user.name }}</div>";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-TEMPLATE-INJECTION").isEmpty(),
                "响应里的前端模板插值不是漏洞，不应命中");
    }

    // ============ 表达式注入 ============

    @Test
    void matchesElArithmeticExpression() {
        String request = "GET /?id=${7*7} HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-EL-INJECTION").isEmpty());
    }

    @Test
    void elInjectionRuleIgnoresPlainPlaceholder() {
        String request = "GET /?id=${id} HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-EL-INJECTION").isEmpty(),
                "普通占位符不应命中");
    }

    // ============ 文件包含 ============

    @Test
    void matchesPhpFilterChain() {
        String request = "GET /index.php?page=php://filter/convert.base64-encode/resource=index.php HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-PHP-FILTER-CHAIN").isEmpty());
    }

    @Test
    void phpFilterRuleIgnoresOrdinaryWrapper() {
        String request = "GET /index.php?page=php://input HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-PHP-FILTER-CHAIN").isEmpty(),
                "普通 php:// 包装器不应命中");
    }

    /** 误报回归：普通业务流量不应命中任何注入规则。 */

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
