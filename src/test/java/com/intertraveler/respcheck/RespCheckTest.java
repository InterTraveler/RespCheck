package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 引擎与对外 API 的行为测试。
 *
 * <p>只验证与具体漏洞无关的通用机制：报文切分、扫描段划分、命中去重、结果排序、
 * 片段截断、输出结构、普通流量零误报。规则自身的命中行为在 Log4jRuleTest / ShiroRuleTest 里验证，
 * 命中源统一用 rules/test.yaml 里的 RC-TEST-* 夹具规则。
 */
class RespCheckTest {

    /** 不限定 targets 的夹具规则，四个扫描段都能命中。 */
    private static final String ANY_SECTION = "RC-TEST-MARKER";
    /** 夹具标记：与 rules/test.yaml 里 RC-TEST-MARKER 的 pattern 一致。 */
    private static final String MARKER = "__RESPCHECK_TEST_MARKER__";
    /** 带 excludes 的夹具规则，用于验证段级排除。 */
    private static final String EXCLUDED = "RC-TEST-EXCLUDE-SCOPED";
    /** 限定 request.headers 的夹具规则。 */
    private static final String REQUEST_HEADER_ONLY = "RC-TEST-REQUEST-HEADER";
    /** 超长匹配规则，用于验证片段截断。 */
    private static final String LONG_MATCH = "RC-TEST-LONG-MATCH";

    /** 输入处理。 */

    @Test
    void nullRequestAndResponseYieldEmptyResult() {
        ScanResult result = RespCheck.scan(null, null);

        assertTrue(result.getFindings().isEmpty());
        assertTrue(result.getErrors().isEmpty());
    }

    @Test
    void emptyStringsYieldEmptyResult() {
        ScanResult result = RespCheck.scan("", "");

        assertTrue(result.getFindings().isEmpty());
        assertTrue(result.getErrors().isEmpty());
    }

    /** 没有空行分隔符时，整份报文被当作体段扫描。 */
    @Test
    void messageWithoutSeparatorIsTreatedAsBody() {
        ScanResult result = RespCheck.scan(null, MARKER);

        List<Finding> findings = TestSupport.findingsOf(result, ANY_SECTION);
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    /** 只有 \n\n 分隔（无 CR）的报文也能正确切分。 */
    @Test
    void messageWithLfOnlySeparatorIsSplitNormally() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\nX-Note: " + MARKER + "\n\nbody");

        List<Finding> findings = TestSupport.findingsOf(result, ANY_SECTION);
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    /** 四个扫描段各自独立匹配：同一条规则在四处命中就是四条 finding。 */
    @Test
    void eachScanSectionIsMatchedIndependently() {
        String request = "POST /x HTTP/1.1\r\nX-Note: " + MARKER + "\r\n\r\n" + MARKER;
        String response = "HTTP/1.1 200 OK\r\nX-Note: " + MARKER + "\r\n\r\n" + MARKER;

        ScanResult result = RespCheck.scan(request, response);

        List<Finding> findings = TestSupport.findingsOf(result, ANY_SECTION);
        assertEquals(4, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
        assertEquals("request.headers", findings.get(1).getTargets().get(0));
        assertEquals("response.body", findings.get(2).getTargets().get(0));
        assertEquals("response.headers", findings.get(3).getTargets().get(0));
    }

    /** 规则声明了 targets 就只扫指定段，不声明则四段全扫。 */
    @Test
    void targetsRestrictWhichSectionsAreScanned() {
        String request = "POST /x HTTP/1.1\r\nX-Debug-Token: abc\r\n\r\n" + MARKER;

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, REQUEST_HEADER_ONLY);
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    /** 匹配行为。 */

    /** 段内出现 excludes 命中时，该规则在这一段整段不报。 */
    @Test
    void excludeSuppressesTheWholeSection() {
        String response = "HTTP/1.1 403 OK\r\n\r\ndebug-mode enabled waf blocked";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, EXCLUDED).isEmpty(),
                "excludes should suppress the rule in this section");
    }

    /** 排除只作用于命中所在的那一段。 */
    @Test
    void excludeAppliesOnlyToTheSectionWhereItAppears() {
        String request = "POST /x HTTP/1.1\r\n\r\ndebug-mode";
        String response = "HTTP/1.1 200 OK\r\n\r\ndebug-mode waf blocked";

        ScanResult result = RespCheck.scan(request, response);

        List<Finding> findings = TestSupport.findingsOf(result, EXCLUDED);
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    /** 去重键是「规则 id + 扫描段 + 命中内容」，内容一样就只报一次。 */
    @Test
    void duplicateMatchesAreDeduplicated() {
        String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER + " and " + MARKER;

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, ANY_SECTION).size());
    }

    /** 去重键含扫描段，跨段不会被合并。 */
    @Test
    void sameRuleInDifferentSectionsProducesSeparateFindings() {
        String request = "POST /x HTTP/1.1\r\n\r\n" + MARKER;
        String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER;

        ScanResult result = RespCheck.scan(request, response);

        List<Finding> findings = TestSupport.findingsOf(result, ANY_SECTION);
        assertEquals(2, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
        assertEquals("response.body", findings.get(1).getTargets().get(0));
    }

    /** 命中片段超过 500 字符时截断，并以省略号结尾。 */
    @Test
    void longMatchIsTruncatedToFiveHundredCharacters() {
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < 600; i++) {
            body.append('x');
        }

        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\n\r\n" + body);

        Finding finding = TestSupport.findingsOf(result, LONG_MATCH).get(0);
        assertEquals(500, finding.getMatch().length());
        assertTrue(finding.getMatch().endsWith("…"), "truncated match should end with ellipsis");
    }

    /** 排序。 */

    /** 结果按 severity 排序，严重的排在前面；同 severity 按 id 升序。 */
    @Test
    void findingsAreSortedBySeverityThenId() {
        // 夹具规则的 severity：EXCLUDED=medium, ANY_SECTION=low, REQUEST_HEADER_ONLY=info
        String request = "POST /x HTTP/1.1\r\nX-Debug-Token: abc\r\n\r\ndebug-mode";
        String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER;

        ScanResult result = RespCheck.scan(request, response);

        List<Finding> findings = result.getFindings();
        assertEquals(3, findings.size());
        assertEquals(EXCLUDED, findings.get(0).getId());
        assertEquals(ANY_SECTION, findings.get(1).getId());
        assertEquals(REQUEST_HEADER_ONLY, findings.get(2).getId());
    }

    @Test
    void findingsWithSameSeverityAreSortedById() {
        String request = "POST /x HTTP/1.1\r\nX-Debug-Token: abc\r\n\r\n";
        String response = "HTTP/1.1 200 OK\r\n\r\ndebug-flag";

        ScanResult result = RespCheck.scan(request, response);

        List<Finding> findings = result.getFindings();
        assertEquals(2, findings.size());
        assertEquals("RC-TEST-REQUEST-HEADER", findings.get(0).getId());
        assertEquals("RC-TEST-RESPONSE-BODY-EXCLUDE", findings.get(1).getId());
    }

    /** 输出结构。 */

    /** JSON 顶层只有 findings 和 errors 两个字段。 */
    @Test
    void jsonContainsOnlyFindingsAndErrors() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\n\r\n" + MARKER);

        String json = result.toJson();

        assertTrue(json.contains("\"findings\""), json);
        assertTrue(json.contains("\"errors\""), json);
        assertFalse(json.contains("summary"), json);
        assertFalse(json.contains("\"location\""), json);
    }

    /** 规则定义的 description 原样透传到输出里。 */
    @Test
    void descriptionIsPresentWhenRuleDefinesIt() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\n\r\n" + MARKER);

        String json = result.toJson();

        assertTrue(json.contains("\"description\""), json);
        assertTrue(json.contains(ANY_SECTION), json);
    }

    /** 缩进版和紧凑版 JSON 的字段结构一致，只有排版不同。 */
    @Test
    void prettyJsonContainsTheSameFieldsAsCompactJson() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\n\r\n" + MARKER);

        String pretty = result.toPrettyJson();
        String compact = result.toJson();

        assertTrue(pretty.contains("\"findings\""), pretty);
        assertTrue(pretty.contains("\"errors\""), pretty);
        assertTrue(compact.contains("\"findings\""), compact);
        assertTrue(compact.contains("\"errors\""), compact);
    }

    /** 误报回归。 */

    /** 普通业务流量不应命中任何内置规则。 */
    @Test
    void ordinaryTrafficTriggersNoFinding() {
        ScanResult result = TestSupport.scanOrdinaryTraffic();

        assertTrue(result.getFindings().isEmpty(),
                "普通流量不应产生命中: " + result.getFindings());
    }
}
