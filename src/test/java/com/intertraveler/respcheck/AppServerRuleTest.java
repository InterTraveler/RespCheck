package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/app-server.yaml} 的规则测试：中间件与应用服务器相关规则
 * （JBoss / Jetty / JSF / Solr / GeoServer / OFBiz）。
 *
 * <p>用例里的报文取自 vulhub 各漏洞环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class AppServerRuleTest {

    private static final String[] RULE_IDS = {
            "RC-JBOSS-INVOKER-READONLY",
            "RC-JBOSS-JMXINVOKERSERVLET",
            "RC-JETTY-PATH-TRAVERSAL",
            "RC-JSF-VIEWSTATE-DESERIALIZATION",
            "RC-SOLR-DIH-SCRIPT",
            "RC-SOLR-VELOCITY-TEMPLATE",
            "RC-SOLR-SSRF-REPLICATION",
            "RC-GEOSERVER-JIFFLE-INJECTION",
            "RC-GEOSERVER-WFS-EVAL",
            "RC-OFBIZ-XMLRPC-DESERIALIZATION",
            "RC-OFBIZ-PROGRAMEXPORT-GROOVY",
    };

    // ============ JBoss / Jetty / JSF ============

    @Test
    void matchesJbossReadonlyInvoker() {
        String request = "POST /invoker/readonly HTTP/1.1\r\nHost: your-ip:8080\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-JBOSS-INVOKER-READONLY").size());
    }

    @Test
    void matchesJbossJmxInvokerServlet() {
        String request = "POST /invoker/JMXInvokerServlet HTTP/1.1\r\nHost: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-JBOSS-JMXINVOKERSERVLET").size());
    }

    @Test
    void matchesJettyPathTraversal() {
        String request = "GET /%2e/WEB-INF/web.xml HTTP/1.1\r\nHost: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-JETTY-PATH-TRAVERSAL").size());
    }

    @Test
    void matchesJsfViewStatePayload() {
        String request = "POST /index.xhtml HTTP/1.1\r\nHost: your-ip:8080\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "javax.faces.ViewState=H4sIAAVGF18AA61WzW8bRRR%2FYye2Y9zmo%2FlsaZvQlnxAd";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JSF-VIEWSTATE-DESERIALIZATION");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    // ============ Solr / GeoServer / OFBiz ============

    @Test
    void matchesSolrDihScript() {
        String request = "POST /solr/demo/dataimport?_=1708782956647&indent=on&wt=json HTTP/1.1\r\n"
                + "Host: your-ip:8983\r\nContent-type: application/x-www-form-urlencoded\r\n\r\n"
                + "command=full-import&verbose=false&clean=false&commit=true&debug=true&core=demo"
                + "&dataConfig=%3CdataConfig%3E%3Cscript%3E%3C!%5BCDATA%5Bfunction+poc()%7B+"
                + "java.lang.Runtime.getRuntime().exec(%22touch+%2Ftmp%2Fsuccess%22)%3B%7D%5D%5D%3E"
                + "%3C%2Fscript%3E%3C%2FdataConfig%3E&name=dataimport";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SOLR-DIH-SCRIPT");
        assertFalse(findings.isEmpty());
        assertTrue(findings.get(0).getMatch().contains("Runtime.getRuntime()"));
    }

    @Test
    void matchesSolrVelocityTemplate() {
        String request = "GET /solr/demo/select?q=1&&wt=velocity&v.template=custom"
                + "&v.template.custom=%23set($x=%27%27)+%23set($rt=$x.class.forName(%27java.lang.Runtime%27))"
                + "+%23set($ex=$rt.getRuntime().exec(%27id%27)) HTTP/1.1\r\nHost: your-ip:8983\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SOLR-VELOCITY-TEMPLATE");
        assertFalse(findings.isEmpty());
        assertTrue(findings.get(0).getMatch().contains("v.template.custom"));
    }

    @Test
    void matchesSolrReplicationHandler() {
        String request = "GET /solr/demo/replication?command=details&wt=json HTTP/1.1\r\n"
                + "Host: your-ip:8983\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-SOLR-SSRF-REPLICATION");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void solrVelocityRuleIgnoresOrdinaryQuery() {
        String request = "GET /solr/demo/select?q=iphone&wt=json HTTP/1.1\r\nHost: your-ip:8983\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-SOLR-VELOCITY-TEMPLATE").isEmpty(),
                "普通 Solr 查询不应命中模板注入规则");
    }

    @Test
    void matchesGeoServerJiffleInjection() {
        String request = "POST /geoserver/wms HTTP/1.1\r\nHost: localhost:8080\r\n"
                + "Content-Type: application/xml\r\n\r\n"
                + "<wps:Execute><ows:Identifier>ras:Jiffle</ows:Identifier>"
                + "<wps:LiteralData>dest = y() - (500); /**</wps:LiteralData></wps:Execute>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GEOSERVER-JIFFLE-INJECTION");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesGeoServerWfsEval() {
        String request = "GET /geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue"
                + "&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),"
                + "'touch%20/tmp/success1') HTTP/1.1\r\nHost: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-GEOSERVER-WFS-EVAL").size());
    }

    @Test
    void matchesOfbizXmlRpcDeserialization() {
        String request = "POST /webtools/control/xmlrpc HTTP/1.1\r\nHost: your-ip\r\n"
                + "Content-Type: application/xml\r\n\r\n"
                + "<?xml version=\"1.0\"?><methodCall><methodName>ProjectDiscovery</methodName><params><param>"
                + "<value><struct><member><name>test</name><value>"
                + "<serializable xmlns=\"http://ws.apache.org/xmlrpc/namespaces/extensions\">"
                + "rO0ABXNyABFqYXZhLmFwaQ==</serializable></value></member></struct></value></param></params>"
                + "</methodCall>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-OFBIZ-XMLRPC-DESERIALIZATION");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesOfbizGroovyProgramExport() {
        String request = "POST /webtools/control/ProgramExport/?USERNAME=&PASSWORD=&requirePasswordChange=Y HTTP/1.1\r\n"
                + "Host: localhost:8443\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "groovyProgram=throw+new+Exception('id'.execute().text);";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-OFBIZ-PROGRAMEXPORT-GROOVY");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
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
