package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 规则加载测试：解析、合并、校验、正则编译、外部文件降级。
 */
class RuleLoaderTest {

    private static RuleLoader.CompiledRule byId(List<RuleLoader.CompiledRule> rules, String id) {
        for (RuleLoader.CompiledRule rule : rules) {
            if (rule.rule.getId().equals(id)) {
                return rule;
            }
        }
        return null;
    }

    private static int countById(List<RuleLoader.CompiledRule> rules, String id) {
        int count = 0;
        for (RuleLoader.CompiledRule rule : rules) {
            if (rule.rule.getId().equals(id)) {
                count++;
            }
        }
        return count;
    }

    /** 规则在排序结果中的下标，找不到返回 -1。 */
    private static int indexOf(List<RuleLoader.CompiledRule> rules, String id) {
        for (int i = 0; i < rules.size(); i++) {
            if (rules.get(i).rule.getId().equals(id)) {
                return i;
            }
        }
        return -1;
    }

    @Test
    void loadsBuiltinRulesWithoutErrors() {
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(null, errors);

        assertTrue(errors.isEmpty(), "builtin rules should load cleanly: " + errors);
        // 不校验规则总数：内置规则库会随产品扩充持续增加
        assertNotNull(byId(rules, "RC-JVM-LOG4J-JNDI"));
        assertNotNull(byId(rules, "RC-JVM-SHIRO-REMEMBERME"));
        // critical 排在 high 前面。用相对位置断言而不是写死下标：
        // 规则库扩充后新增的 critical 规则会排到更前面，绝对下标不再稳定。
        assertTrue(indexOf(rules, "RC-JVM-LOG4J-JNDI") < indexOf(rules, "RC-JVM-SHIRO-REMEMBERME"),
                "critical 规则应排在 high 规则前面");
    }

    /** 内置规则库里的每条规则都应写全 id、patterns 与 description。 */
    @Test
    void everyBuiltinRuleIsWellFormed() {
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(null, errors);

        assertFalse(rules.isEmpty());
        for (RuleLoader.CompiledRule rule : rules) {
            String id = rule.rule.getId();
            assertTrue(id.startsWith("RC-"), "规则 id 应以 RC- 开头: " + id);
            assertNotNull(rule.rule.getSeverity(), "规则应有 severity: " + id);
            assertFalse(rule.rule.getPatterns().isEmpty(), "规则应有 patterns: " + id);
            assertNotNull(rule.rule.getDescription(), "规则应有 description: " + id);
            assertFalse(rule.rule.getDescription().isEmpty(), "规则应有 description: " + id);
        }
    }

    @Test
    void builtinRuleKeepsAllMetadata() {
        List<ScanResult.ScanError> errors = new ArrayList<>();

        RuleLoader.CompiledRule rule = byId(RuleLoader.load(null, errors), "RC-JVM-LOG4J-JNDI");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.rule.getSeverity());
        assertEquals("injection", rule.rule.getCategory());
        assertEquals(1, rule.rule.getPatterns().size());
        assertEquals(1, rule.rule.getExcludes().size());
        assertEquals(4, rule.rule.getTargets().size());
        assertTrue(rule.rule.getTags().contains("cve:CVE-2021-44228"));
        assertNotNull(rule.rule.getDescription());
    }

    @Test
    void externalRuleOverridesBuiltinByIdWithFieldLevelMerge(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("ext.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-JVM-LOG4J-JNDI\n"
                + "    severity: low\n"
                + "    patterns:\n"
                + "      - 'only-this'\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertTrue(errors.isEmpty(), "unexpected errors: " + errors);
        RuleLoader.CompiledRule log4j = byId(rules, "RC-JVM-LOG4J-JNDI");
        assertNotNull(log4j);
        // 显式覆盖的字段
        assertEquals(Rule.Severity.LOW, log4j.rule.getSeverity());
        assertEquals(1, log4j.rule.getPatterns().size());
        // 未写出的字段沿用内置
        assertEquals("injection", log4j.rule.getCategory());
        assertEquals(1, log4j.rule.getExcludes().size());
        assertTrue(log4j.rule.getTags().contains("cve:CVE-2021-44228"));
        assertNotNull(log4j.rule.getDescription());
        // 其它内置规则不受影响
        assertNotNull(byId(rules, "RC-JVM-SHIRO-REMEMBERME"));
    }

    @Test
    void externalDirectoryLoadsAllYamlFiles(@TempDir Path dir) throws IOException {
        Files.write(dir.resolve("a.yaml"), ("rules:\n"
                + "  - id: RC-EXT-A\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '外部规则 A'\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("b.yaml"), ("rules:\n"
                + "  - id: RC-EXT-B\n"
                + "    severity: medium\n"
                + "    category: exposure\n"
                + "    description: '外部规则 B'\n"
                + "    patterns: ['bbb']\n").getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("ignored.txt"), "not a rule file".getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(dir.toString(), errors);

        assertTrue(errors.isEmpty(), "unexpected errors: " + errors);
        assertNotNull(byId(rules, "RC-EXT-A"));
        assertNotNull(byId(rules, "RC-EXT-B"));
    }

    @Test
    void duplicateIdInsideSameFileIsMergedNotDuplicated(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("dup.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-DUP\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '重复 id 合并后的描述'\n"
                + "    patterns: ['aaa']\n"
                + "  - id: RC-DUP\n"
                + "    severity: high\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertTrue(errors.isEmpty(), "unexpected errors: " + errors);
        RuleLoader.CompiledRule dup = byId(rules, "RC-DUP");
        assertNotNull(dup);
        assertEquals(1, countById(rules, "RC-DUP"));
        // 后出现的字段覆盖先出现的，未出现的沿用先出现的
        assertEquals(Rule.Severity.HIGH, dup.rule.getSeverity());
        assertEquals("exposure", dup.rule.getCategory());
        assertEquals(1, dup.rule.getPatterns().size());
    }

    /**
     * 两个同层的文件定义同一个 id：后者的字段会静默顶掉前者，
     * 这类错误（尤其是规则文件拆分后残留的旧副本）必须报出来，不能悄悄生效。
     */
    @Test
    void duplicateIdAcrossFilesOfSameLayerIsReported(@TempDir Path dir) throws IOException {
        Files.write(dir.resolve("a.yaml"), ("rules:\n"
                + "  - id: RC-DUP-ACROSS\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '来自 a.yaml'\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("b.yaml"), ("rules:\n"
                + "  - id: RC-DUP-ACROSS\n"
                + "    severity: high\n"
                + "    category: exposure\n"
                + "    description: '来自 b.yaml'\n"
                + "    patterns: ['bbb']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(dir.toString(), errors);

        assertEquals(1, errors.size(), "跨文件重复 id 应记一条错误: " + errors);
        assertEquals("rule_validate", errors.get(0).getStage());
        assertEquals("RC-DUP-ACROSS", errors.get(0).getRuleId());
        assertTrue(errors.get(0).getMessage().contains("duplicate rule id"), errors.get(0).getMessage());
        // 规则仍然加载，后出现的字段覆盖先出现的
        assertEquals(1, countById(rules, "RC-DUP-ACROSS"));
        RuleLoader.CompiledRule compiledRule = byId(rules, "RC-DUP-ACROSS");
        if (compiledRule != null) {
            assertEquals(Rule.Severity.HIGH, compiledRule.rule.getSeverity());
        }
    }

    @Test
    void invalidRegexIsReportedAndRuleSkipped(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("bad.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-BAD-REGEX\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '正则非法，应在编译阶段报错'\n"
                + "    patterns: ['[unclosed']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-BAD-REGEX"));
        assertEquals(1, errors.size());
        assertEquals("rule_compile", errors.get(0).getStage());
        assertEquals("RC-BAD-REGEX", errors.get(0).getRuleId());
    }

    @Test
    void invalidSeverityIsReportedAndRuleSkipped(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("bad.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-BAD-SEVERITY\n"
                + "    severity: super-critical\n"
                + "    category: exposure\n"
                + "    description: 'severity 非法，应在反序列化阶段报错'\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-BAD-SEVERITY"));
        assertEquals(1, errors.size());
        assertEquals("rule_validate", errors.get(0).getStage());
    }

    /** description 是必填字段：缺失的规则被跳过，并记一条 rule_validate 错误。 */
    @Test
    void missingDescriptionIsReportedAndRuleSkipped(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("no-desc.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-NO-DESC\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-NO-DESC"));
        assertEquals(1, errors.size());
        assertEquals("rule_validate", errors.get(0).getStage());
        assertEquals("RC-NO-DESC", errors.get(0).getRuleId());
        assertTrue(errors.get(0).getMessage().contains("description"), errors.get(0).getMessage());
    }

    /** 纯空白的 description 等同于缺失。 */
    @Test
    void blankDescriptionIsReportedAndRuleSkipped(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("blank-desc.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-BLANK-DESC\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '   '\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-BLANK-DESC"));
        assertEquals(1, errors.size());
        assertEquals("rule_validate", errors.get(0).getStage());
    }

    /** 覆盖内置规则时把 description 清空，等同于缺失：该规则应被跳过。 */
    @Test
    void blankingDescriptionOnOverrideSkipsTheRule(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("blank-override.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-JVM-LOG4J-JNDI\n"
                + "    description: ''\n"
                + "    patterns: ['only-this']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-JVM-LOG4J-JNDI"));
        assertEquals(1, errors.size());
        assertEquals("rule_validate", errors.get(0).getStage());
        assertEquals("RC-JVM-LOG4J-JNDI", errors.get(0).getRuleId());
    }

    @Test
    void severityAndCategoryAreOptional(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("minimal.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-MINIMAL\n"
                + "    description: '只写必填字段的最简规则'\n"
                + "    patterns: ['aaa']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertTrue(errors.isEmpty(), "unexpected errors: " + errors);
        RuleLoader.CompiledRule minimal = byId(rules, "RC-MINIMAL");
        assertNotNull(minimal);
        // severity 缺省归一为 MEDIUM，category 缺省为空，description 原样保留
        assertEquals(Rule.Severity.MEDIUM, minimal.rule.getSeverity());
        assertNull(minimal.rule.getCategory());
        assertEquals("只写必填字段的最简规则", minimal.rule.getDescription());
    }

    @Test
    void nestedQuantifierPatternIsRejected(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("redos.yaml");
        Files.write(file, ("rules:\n"
                + "  - id: RC-REDOS\n"
                + "    severity: low\n"
                + "    category: exposure\n"
                + "    description: '嵌套量词，应被 ReDoS 启发式拦下'\n"
                + "    patterns: ['(a+)+$']\n").getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertNull(byId(rules, "RC-REDOS"));
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).getMessage().contains("ReDoS"), errors.get(0).getMessage());
    }

    @Test
    void missingExternalPathIsReportedButBuiltinStillLoads() {
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load("no/such/path.yaml", errors);

        assertEquals(1, errors.size());
        assertEquals("rule_load", errors.get(0).getStage());
        assertNotNull(byId(rules, "RC-JVM-LOG4J-JNDI"));
        assertFalse(rules.isEmpty());
    }

    @Test
    void malformedYamlIsReportedButBuiltinStillLoads(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("broken.yaml");
        Files.write(file, "rules: [ unclosed".getBytes(StandardCharsets.UTF_8));
        List<ScanResult.ScanError> errors = new ArrayList<>();

        List<RuleLoader.CompiledRule> rules = RuleLoader.load(file.toString(), errors);

        assertEquals(1, errors.size());
        assertEquals("rule_load", errors.get(0).getStage());
        assertNotNull(byId(rules, "RC-JVM-LOG4J-JNDI"));
        assertNotNull(byId(rules, "RC-JVM-SHIRO-REMEMBERME"));
    }
}
