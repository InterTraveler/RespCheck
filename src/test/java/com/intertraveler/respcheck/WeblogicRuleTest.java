package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/weblogic.yaml} 的规则测试：WebLogic 相关规则。
 *
 * <p>用例里的报文取自 vulhub weblogic 环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class WeblogicRuleTest {

    private static final String[] RULE_IDS = {
            "RC-WEBLOGIC-WLS-WSAT-XMLDECODER",
            "RC-WEBLOGIC-CONSOLE-AUTH-BYPASS",
            "RC-WEBLOGIC-CONSOLE-HANDLE-RCE",
            "RC-WEBLOGIC-UTC-FILE-UPLOAD",
    };

    @Test
    void matchesWeblogicXmlDecoderPayload() {
        String request = "POST /wls-wsat/CoordinatorPortType HTTP/1.1\r\nHost: your-ip:7001\r\n"
                + "Content-Type: text/xml\r\n\r\n"
                + "<soapenv:Envelope><work:WorkContext>"
                + "<java version=\"1.4.0\" class=\"java.beans.XMLDecoder\">"
                + "<void class=\"java.lang.ProcessBuilder\"><array class=\"java.lang.String\" length=\"3\">"
                + "</array><void method=\"start\"/></void></java>"
                + "</work:WorkContext></soapenv:Envelope>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-WEBLOGIC-WLS-WSAT-XMLDECODER");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesWeblogicConsoleAuthBypass() {
        String request = "GET /console/css/%252e%252e%252fconsole.portal HTTP/1.1\r\nHost: your-ip:7001\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-WEBLOGIC-CONSOLE-AUTH-BYPASS");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesWeblogicConsoleHandleRce() {
        String request = "GET /console/css/%252e%252e%252fconsole.portal?_nfpb=true&_pageLabel="
                + "&handle=com.tangosol.coherence.mvel2.sh.ShellSession("
                + "\"java.lang.Runtime.getRuntime().exec('touch%20/tmp/success1');\") HTTP/1.1\r\n"
                + "Host: your-ip:7001\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-WEBLOGIC-CONSOLE-HANDLE-RCE");
        assertEquals(1, findings.size());
        assertTrue(findings.get(0).getMatch().contains("ShellSession"));
    }

    @Test
    void matchesWeblogicUtcFileUpload() {
        String request = "GET /ws_utc/css/config/keystore/evil.jsp HTTP/1.1\r\nHost: your-ip:7001\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-WEBLOGIC-UTC-FILE-UPLOAD").size());
    }

    @Test
    void matchesWeblogicUtcConfigDoWithUploadParam() {
        String request = "GET /ws_utc/config.do?req=abc&fileName=shell.jsp HTTP/1.1\r\n"
                + "Host: your-ip:7001\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-WEBLOGIC-UTC-FILE-UPLOAD").size());
    }

    @Test
    void weblogicUtcRuleIgnoresOrdinaryConfigPage() {
        String request = "GET /ws_utc/config.do HTTP/1.1\r\nHost: your-ip:7001\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-WEBLOGIC-UTC-FILE-UPLOAD").isEmpty(),
                "打开测试页本身不是上传行为，不应命中");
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
