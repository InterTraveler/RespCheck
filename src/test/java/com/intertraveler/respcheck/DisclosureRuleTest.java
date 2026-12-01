package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/disclosure.yaml} 的规则测试：敏感信息暴露。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class DisclosureRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-BACKUP-FILE-EXPOSURE",
            "RC-GENERIC-PHPINFO-EXPOSURE",
            "RC-GENERIC-DEBUG-CONSOLE",
            "RC-GENERIC-GRAPHQL-INTROSPECTION",
    };

    // ============ 备份文件 ============

    @Test
    void matchesBackupFileRequest() {
        String request = "GET /WEB-INF/classes/application.properties.bak HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-BACKUP-FILE-EXPOSURE").isEmpty());
    }

    @Test
    void matchesTildeBackupFile() {
        String request = "GET /config/application.yml~ HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-BACKUP-FILE-EXPOSURE").isEmpty());
    }

    @Test
    void backupFileRuleIgnoresOrdinaryPath() {
        String request = "GET /api/v1/orders/12345/items HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-BACKUP-FILE-EXPOSURE").isEmpty());
    }

    // ============ phpinfo ============

    @Test
    void matchesPhpinfoPage() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                + "<h1>phpinfo()</h1><tr><td>PHP Version </td><td>8.1.2</td></tr>";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-PHPINFO-EXPOSURE").isEmpty());
    }

    @Test
    void phpinfoRuleIgnoresOrdinaryResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-PHPINFO-EXPOSURE").isEmpty());
    }

    // ============ 调试页 ============

    @Test
    void matchesWerkzeugDebugger() {
        String response = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n"
                + "<title>Werkzeug Debugger</title>";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-DEBUG-CONSOLE").isEmpty());
    }

    @Test
    void matchesDjangoDebugPage() {
        String response = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n"
                + "You are seeing this error because you have <code>settings.DEBUG = True</code>";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-DEBUG-CONSOLE").isEmpty());
    }

    @Test
    void debugConsoleRuleIgnoresOrdinaryErrorPage() {
        String response = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n"
                + "{\"code\":500,\"msg\":\"internal error\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-DEBUG-CONSOLE").isEmpty());
    }

    // ============ GraphQL 自省 ============

    @Test
    void matchesGraphqlIntrospection() {
        String request = "POST /graphql HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"query\":\"query { __schema { types { name } } }\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-GRAPHQL-INTROSPECTION").isEmpty());
    }

    @Test
    void graphqlRuleIgnoresOrdinaryQuery() {
        String request = "POST /graphql HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"query\":\"query { orders { id } }\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-GRAPHQL-INTROSPECTION").isEmpty());
    }

    /** 误报回归：普通业务流量不应命中任何暴露规则。 */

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
