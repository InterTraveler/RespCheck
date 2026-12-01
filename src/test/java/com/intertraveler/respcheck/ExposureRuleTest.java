package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/exposure.yaml} 的规则测试：敏感信息暴露与通用凭据。
 *
 * <p>引擎自身的行为（去重、排序、截断等）在 {@link RespCheckTest} 里验证。
 */
class ExposureRuleTest {

    private static final String[] RULE_IDS = {
            "RC-EXPOSURE-AWS-ACCESS-KEY",
            "RC-EXPOSURE-AWS-SECRET-KEY",
            "RC-EXPOSURE-GITHUB-TOKEN",
            "RC-EXPOSURE-SLACK-TOKEN",
            "RC-EXPOSURE-OPENAI-KEY",
            "RC-EXPOSURE-PRIVATE-KEY",
            "RC-EXPOSURE-DB-CREDENTIALS",
            "RC-EXPOSURE-PASSWORD-FIELD",
            "RC-EXPOSURE-GITLAB-TOKEN",
            "RC-EXPOSURE-GOOGLE-API-KEY",
            "RC-EXPOSURE-ALIYUN-ACCESS-KEY",
            "RC-EXPOSURE-TENCENT-ACCESS-KEY",
            "RC-EXPOSURE-WEBHOOK-TOKEN",
            "RC-EXPOSURE-NPM-TOKEN",
            "RC-EXPOSURE-STRIPE-SECRET",
            "RC-EXPOSURE-GCP-SERVICE-ACCOUNT",
            "RC-EXPOSURE-JAVA-SERIALIZED-OBJECT",
            "RC-EXPOSURE-SQL-ERROR",
            "RC-EXPOSURE-JAVA-STACKTRACE",
            "RC-EXPOSURE-DEBUG-PAGE",
            "RC-EXPOSURE-SWAGGER-UI",
            "RC-EXPOSURE-GIT-DIRECTORY",
            "RC-EXPOSURE-ENV-FILE",
    };

    /** 云厂商与平台凭据。 */

    @Test
    void matchesAwsAccessKeyId() {
        String response = "HTTP/1.1 200 OK\r\n\r\naws_access_key_id = AKIAIOSFODNN7EXAMPLE";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-EXPOSURE-AWS-ACCESS-KEY");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchSimilarLookingAwsKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nAKIASHORT";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-AWS-ACCESS-KEY").isEmpty());
    }

    @Test
    void matchesAwsSecretKey() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"aws_secret_access_key\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-AWS-SECRET-KEY").size());
    }

    @Test
    void matchesGitHubToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "token=ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-GITHUB-TOKEN").size());
    }

    @Test
    void matchesSlackToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\nxoxb-123456789012-abcdefghijkl";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-SLACK-TOKEN").size());
    }

    @Test
    void matchesOpenAiKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nsk-ant-api03-0123456789abcdefghijklmnop";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-OPENAI-KEY").size());
    }

    @Test
    void matchesPrivateKeyBlock() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-PRIVATE-KEY").size());
    }

    @Test
    void matchesDatabaseUrlWithPassword() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "jdbc:mysql://db.internal:3306/app?user=root&password=P%40ssw0rd";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-DB-CREDENTIALS").size());
    }

    @Test
    void matchesDatabaseUrlSchemeWithPassword() {
        String response = "HTTP/1.1 200 OK\r\n\r\nredis://cache.internal:6379/0";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-DB-CREDENTIALS").isEmpty(),
                "不带口令的连接串不应命中");
    }

    @Test
    void matchesPlainPasswordFieldInResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"username\":\"admin\",\"password\":\"plaintext\"}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-EXPOSURE-PASSWORD-FIELD");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void maskedPasswordIsExcluded() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"username\":\"admin\",\"password\":\"***\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-PASSWORD-FIELD").isEmpty(),
                "掩码后的口令不应报出");
    }

    @Test
    void placeholderPasswordIsNotReported() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"username\":\"admin\",\"password\":\"changeme\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-PASSWORD-FIELD").isEmpty(),
                "占位符口令不应报出");
    }

    @Test
    void passwordFieldRuleDoesNotMatchRequestBody() {
        String request = "POST /login HTTP/1.1\r\n\r\n{\"username\":\"admin\",\"password\":\"plaintext\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-PASSWORD-FIELD").isEmpty(),
                "该规则限定在 response.body");
    }

    /** 新增的令牌类型。 */

    @Test
    void matchesGitLabToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\nprivate_token=glpat-Ab3dEf9hIjKlMnOpQrStUvWxYz0123456789";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-GITLAB-TOKEN").size());
    }

    @Test
    void doesNotMatchShortGitLabToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\nprivate_token=glpat-short";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-GITLAB-TOKEN").isEmpty());
    }

    @Test
    void matchesGoogleApiKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nkey=AIza0123456789abcdefghijklmnopqrstuvwxy";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-GOOGLE-API-KEY").size());
    }

    @Test
    void doesNotMatchShortGoogleApiKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nkey=AIzaShort";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-GOOGLE-API-KEY").isEmpty());
    }

    @Test
    void matchesAliyunAccessKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\naccess_key_id=LTAI5tR8kPqW2zXcVb";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-ALIYUN-ACCESS-KEY").size());
    }

    @Test
    void doesNotMatchShortAliyunAccessKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\naccess_key_id=LTAIshort";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-ALIYUN-ACCESS-KEY").isEmpty());
    }

    @Test
    void matchesTencentSecretId() {
        String response = "HTTP/1.1 200 OK\r\n\r\nsecret_id=AKIDz8krPqW2zXcVbNm4sT7uY";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-TENCENT-ACCESS-KEY").size());
    }

    @Test
    void doesNotMatchShortTencentSecretId() {
        String response = "HTTP/1.1 200 OK\r\n\r\nsecret_id=AKIDshort";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-TENCENT-ACCESS-KEY").isEmpty());
    }

    @Test
    void matchesSlackWebhookUrl() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "callback=https://hooks.slack.com/services/T00000000/B00000000/"
                + "XXXXXXXXXXXXXXXXXXXXXXXX";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-WEBHOOK-TOKEN").size());
    }

    @Test
    void matchesDiscordWebhookUrl() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "callback=https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-WEBHOOK-TOKEN").size());
    }

    @Test
    void matchesTelegramBotToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\nbot_token=123456789:AAHqwertyuiopasdfghjklzxcvbnm123456";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-WEBHOOK-TOKEN").size());
    }

    @Test
    void doesNotMatchOrdinaryCallbackUrl() {
        String response = "HTTP/1.1 200 OK\r\n\r\ncallback=https://example.com/notify/order";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-WEBHOOK-TOKEN").isEmpty());
    }

    @Test
    void matchesNpmToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "//registry.npmjs.org/:_authToken=npm_0123456789abcdefghijklmnopqrstuvwxyz";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-NPM-TOKEN").size());
    }

    @Test
    void doesNotMatchShortNpmToken() {
        String response = "HTTP/1.1 200 OK\r\n\r\n//registry.npmjs.org/:_authToken=npm_short";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-NPM-TOKEN").isEmpty());
    }

    @Test
    void matchesStripeSecretKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nSTRIPE_SECRET_KEY=sk_live_"
                + "4eC39HqLyjWDarjtT1zdp7dc";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-STRIPE-SECRET").size());
    }

    @Test
    void doesNotMatchShortStripeSecretKey() {
        String response = "HTTP/1.1 200 OK\r\n\r\nSTRIPE_SECRET_KEY=sk_live_short";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-STRIPE-SECRET").isEmpty());
    }

    @Test
    void matchesGcpServiceAccount() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"type\":\"service_account\",\"private_key_id\":\"0123456789abcdef0123456789abcdef01234567\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-EXPOSURE-GCP-SERVICE-ACCOUNT").isEmpty());
    }

    @Test
    void doesNotMatchOrdinaryJsonTypeField() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"type\":\"order\",\"id\":88123}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-GCP-SERVICE-ACCOUNT").isEmpty());
    }

    /** 会话与序列化数据。 */

    @Test
    void matchesJavaSerializedObjectBase64() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=rO0ABXNyABFqYXZhLmFwaQ==\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-EXPOSURE-JAVA-SERIALIZED-OBJECT");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    /** 报错与调试信息。 */

    @Test
    void matchesSqlError() {
        String response = "HTTP/1.1 500 Internal Server Error\r\n\r\n"
                + "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-SQL-ERROR").size());
    }

    @Test
    void sqlErrorRuleDoesNotMatchRequestBody() {
        String request = "POST /search HTTP/1.1\r\n\r\n"
                + "{\"q\":\"You have an error in your SQL syntax\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-SQL-ERROR").isEmpty(),
                "报错回显只发生在响应侧，规则已限定到响应段");
    }

    @Test
    void matchesJavaStackTrace() {
        String response = "HTTP/1.1 500 Internal Server Error\r\n\r\n"
                + "java.lang.NullPointerException\n\tat com.example.Service.handle(Service.java:42)";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-EXPOSURE-JAVA-STACKTRACE");
        assertFalse(findings.isEmpty());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void javaStackTraceRuleDoesNotMatchRequestBody() {
        String request = "POST /echo HTTP/1.1\r\n\r\n"
                + "{\"msg\":\"java.lang.NullPointerException at com.example.Service.handle(Service.java:42)\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-JAVA-STACKTRACE").isEmpty(),
                "异常栈出现在请求体里只是业务数据，不应命中");
    }

    @Test
    void matchesPythonTraceback() {
        String response = "HTTP/1.1 500 Internal Server Error\r\n\r\n"
                + "Traceback (most recent call last):\n  File \"/app/main.py\", line 10, in <module>";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-DEBUG-PAGE").size());
    }

    @Test
    void debugPageRuleDoesNotMatchRequestBody() {
        String request = "POST /echo HTTP/1.1\r\n\r\n"
                + "{\"msg\":\"PHP Warning: include(): failed to open stream\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-EXPOSURE-DEBUG-PAGE").isEmpty(),
                "调试文本出现在请求体里只是业务数据，不应命中");
    }

    /** 目录与文件暴露。 */

    @Test
    void matchesSwaggerUi() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Swagger UI</title>";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-SWAGGER-UI").size());
    }

    @Test
    void matchesGitDirectoryListing() {
        String response = "HTTP/1.1 200 OK\r\n\r\nIndex of /.git";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-GIT-DIRECTORY").size());
    }

    @Test
    void matchesGitConfigContent() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "[core]\n\trepositoryformatversion = 0\n[branch \"master\"]\n\tremote = origin";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-GIT-DIRECTORY").size());
    }

    @Test
    void matchesEnvFileContent() {
        String response = "HTTP/1.1 200 OK\r\n\r\n"
                + "DB_PASSWORD=sup3rs3cret\nAPP_SECRET=another-secret-value";

        ScanResult result = RespCheck.scan(null, response);

        // 两行各自命中一次 —— 一条 finding = 一次命中
        assertEquals(2, TestSupport.findingsOf(result, "RC-EXPOSURE-ENV-FILE").size());
    }

    @Test
    void matchesSingleEnvVariable() {
        String response = "HTTP/1.1 200 OK\r\n\r\nDB_PASSWORD=sup3rs3cret";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXPOSURE-ENV-FILE").size());
    }

    /** 误报回归。 */

    @Test
    void ordinaryTrafficTriggersNoRule() {
        ScanResult result = TestSupport.scanOrdinaryTraffic();

        TestSupport.assertNoneMatched(result, RULE_IDS);
    }

    /** 元数据。 */

    @Test
    void awsRuleCarriesCweTags() {
        Rule rule = TestSupport.loadRule("RC-EXPOSURE-AWS-ACCESS-KEY");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("credentials", rule.getCategory());
        assertTrue(rule.getTags().contains("cwe:CWE-798"), rule.getTags().toString());
        assertFalse(rule.getDescription().isEmpty());
    }

    @Test
    void serializedObjectRuleIsCriticalAndTargetsAllSections() {
        Rule rule = TestSupport.loadRule("RC-EXPOSURE-JAVA-SERIALIZED-OBJECT");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("deserialization", rule.getCategory());
        assertTrue(rule.getTargets().isEmpty(), "未限定 targets 时应扫描全部扫描段");
    }

    @Test
    void errorLeakRulesAreLimitedToResponseSections() {
        for (String ruleId : new String[]{
                "RC-EXPOSURE-SQL-ERROR", "RC-EXPOSURE-JAVA-STACKTRACE", "RC-EXPOSURE-DEBUG-PAGE"}) {
            Rule rule = TestSupport.loadRule(ruleId);
            assertNotNull(rule, ruleId);
            assertFalse(rule.getTargets().contains("request.body"), ruleId + " 不应扫请求体");
            assertFalse(rule.getTargets().contains("request.headers"), ruleId + " 不应扫请求头");
        }
    }

    @Test
    void everyRuleCarriesProductTagAndDescription() {
        TestSupport.assertProductMetadataPresent(RULE_IDS);
    }
}
