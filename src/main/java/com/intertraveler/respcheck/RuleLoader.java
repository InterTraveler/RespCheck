package com.intertraveler.respcheck;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.JarURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 规则加载：读取内置规则与外部规则文件，按 id 合并，然后校验并编译正则。
 *
 * <p>任何单点失败只记录一条 {@link ScanResult.ScanError}，不影响其它规则。
 */
final class RuleLoader {

    /** 编译后的规则：规则定义 + 已编译的正则。 */
    static final class CompiledRule {
        final Rule rule;
        final List<Pattern> patterns;
        final List<Pattern> excludes;

        CompiledRule(Rule rule, List<Pattern> patterns, List<Pattern> excludes) {
            this.rule = rule;
            this.patterns = patterns;
            this.excludes = excludes;
        }

        /** 规则未限定 targets 时适用于全部扫描段。 */
        boolean appliesTo(String target) {
            return rule.getTargets().isEmpty() || rule.getTargets().contains(target);
        }
    }

    private static final int MAX_PATTERN_LENGTH = 1000;

    private static final Set<String> VALID_TARGETS = Collections.unmodifiableSet(
            new LinkedHashSet<>(Arrays.asList(
                    MessageParser.REQUEST_HEADERS,
                    MessageParser.REQUEST_BODY,
                    MessageParser.RESPONSE_HEADERS,
                    MessageParser.RESPONSE_BODY)));

    /** 嵌套量词启发式：命中即拒绝该正则。 */
    private static final Pattern NESTED_QUANTIFIER = Pattern.compile(
            "\\((?:[^()]*[+*][^()]*|\\.\\*|\\.\\+)\\)\\s*[+*]");

    /** 只用 Jackson 解析 YAML，不直接调用 snakeyaml 的 API。 */
    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    private RuleLoader() {
    }

    /** 规则登记簿：按 id 保存规则节点及其来源。 */
    private static final class Registry {
        final Map<String, ObjectNode> nodes = new LinkedHashMap<>();
        final Map<String, String> sources = new LinkedHashMap<>();

        void put(String id, ObjectNode node, String source) {
            ObjectNode base = nodes.get(id);
            nodes.put(id, base == null ? node : merge(base, node));
            sources.put(id, source);
        }

        /** 该来源是不是内置规则文件（外部规则覆盖内置是既定行为，不算重复）。 */
        boolean isBuiltin(String source) {
            return source != null && source.startsWith("rules/");
        }
    }

    /**
     * 加载规则集。
     *
     * @param rulesPath 外部规则文件或目录，可为 null（只用内置规则）
     * @param errors    收集加载过程中的问题
     */
    static List<CompiledRule> load(String rulesPath, List<ScanResult.ScanError> errors) {
        Registry registry = new Registry();
        loadBuiltin(registry, errors);
        if (rulesPath != null && !rulesPath.trim().isEmpty()) {
            loadExternal(rulesPath, registry, errors);
        }
        return bind(registry, errors);
    }

    /** 内置规则。 */
    private static void loadBuiltin(Registry registry, List<ScanResult.ScanError> errors) {
        for (String name : listBuiltinFiles()) {
            String source = "rules/" + name;
            try (InputStream in = RuleLoader.class.getResourceAsStream("/rules/" + name)) {
                if (in == null) {
                    errors.add(new ScanResult.ScanError("rule_load", source, null, "resource not found"));
                    continue;
                }
                parseInto(readAll(in), source, registry, errors);
            } catch (IOException e) {
                errors.add(new ScanResult.ScanError("rule_load", source, null, "cannot read resource: " + e.getMessage()));
            }
        }
    }

    /**
     * 列出 classpath 下所有 /rules 目录中的 YAML 文件（开发态目录与打包态 jar 均支持）。
     *
     * <p>遍历全部而非只取第一个：测试夹具在 src/test/resources/rules/ 下，与主资源目录
     * 同处 classpath，只认第一个会漏掉另一侧。
     */
    private static List<String> listBuiltinFiles() {
        Set<String> names = new LinkedHashSet<>();
        try {
            Enumeration<URL> urls = RuleLoader.class.getClassLoader().getResources("rules");
            while (urls.hasMoreElements()) {
                collectBuiltinFiles(urls.nextElement(), names);
            }
        } catch (Exception e) {
            // 列举失败时静默跳过，结果表现为「无内置规则」
        }
        List<String> sorted = new ArrayList<>(names);
        Collections.sort(sorted);
        return sorted;
    }

    /** 收集单个 /rules 目录中的 YAML 文件名。 */
    private static void collectBuiltinFiles(URL url, Set<String> names) {
        try {
            String protocol = url.getProtocol();
            if ("file".equals(protocol)) {
                File dir = new File(URLDecoder.decode(url.getFile(), "UTF-8"));
                File[] list = dir.listFiles();
                if (list != null) {
                    for (File file : list) {
                        if (file.isFile() && isYamlName(file.getName())) {
                            names.add(file.getName());
                        }
                    }
                }
            } else if ("jar".equals(protocol)) {
                JarURLConnection connection = (JarURLConnection) url.openConnection();
                connection.setUseCaches(false);
                JarFile jar = connection.getJarFile();
                Enumeration<JarEntry> entries = jar.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement().getName();
                    if (name.startsWith("rules/") && isYamlName(name)) {
                        names.add(name.substring("rules/".length()));
                    }
                }
            }
        } catch (Exception e) {
            // 单个目录列举失败不影响其它目录
        }
    }

    private static boolean isYamlName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".yaml") || lower.endsWith(".yml");
    }

    /** 外部规则。 */

    private static void loadExternal(String rulesPath, Registry registry, List<ScanResult.ScanError> errors) {
        Path path;
        try {
            path = Paths.get(rulesPath);
        } catch (Exception e) {
            errors.add(new ScanResult.ScanError("rule_load", rulesPath, null, "invalid path: " + e.getMessage()));
            return;
        }
        if (!Files.exists(path)) {
            errors.add(new ScanResult.ScanError("rule_load", rulesPath, null, "path not found"));
            return;
        }

        List<Path> files = new ArrayList<>();
        if (Files.isDirectory(path)) {
            File[] list = path.toFile().listFiles();
            if (list != null) {
                for (File file : list) {
                    if (file.isFile() && isYamlName(file.getName())) {
                        files.add(file.toPath());
                    }
                }
            }
            Collections.sort(files);
            if (files.isEmpty()) {
                errors.add(new ScanResult.ScanError("rule_load", rulesPath, null, "no .yaml/.yml file found in directory"));
            }
        } else {
            files.add(path);
        }

        for (Path file : files) {
            String content;
            try {
                content = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
            } catch (IOException e) {
                errors.add(new ScanResult.ScanError("rule_load", file.toString(), null, "cannot read file: " + e.getMessage()));
                continue;
            }
            parseInto(content, file.toString(), registry, errors);
        }
    }

    /** 解析与合并。 */

    private static void parseInto(String content, String source, Registry registry, List<ScanResult.ScanError> errors) {
        JsonNode root;
        try {
            root = YAML.readTree(content);
        } catch (Exception e) {
            errors.add(new ScanResult.ScanError("rule_load", source, null, "invalid YAML: " + e.getMessage()));
            return;
        }
        if (root == null || root.isMissingNode() || root.isNull()) {
            errors.add(new ScanResult.ScanError("rule_load", source, null, "empty rule file"));
            return;
        }
        if (!root.isObject()) {
            errors.add(new ScanResult.ScanError("rule_load", source, null, "document root must be a mapping"));
            return;
        }
        JsonNode rules = root.get("rules");
        if (rules == null || rules.isNull()) {
            errors.add(new ScanResult.ScanError("rule_load", source, null, "missing 'rules' key"));
            return;
        }
        if (!rules.isArray()) {
            errors.add(new ScanResult.ScanError("rule_load", source, null, "'rules' must be a list"));
            return;
        }

        for (JsonNode node : rules) {
            if (node == null || !node.isObject()) {
                errors.add(new ScanResult.ScanError("rule_validate", source, null, "rule entry must be a mapping"));
                continue;
            }
            ObjectNode object = (ObjectNode) node;
            JsonNode idNode = object.get("id");
            if (idNode == null || !idNode.isTextual() || idNode.asText().trim().isEmpty()) {
                errors.add(new ScanResult.ScanError("rule_validate", source, null, "rule entry missing 'id'"));
                continue;
            }
            String id = idNode.asText().trim();
            // 同一个文件里重复 id 是既定合并行为，不报。
            // 但两个同层的文件（都是内置、或都是外部）定义同一个 id 时，
            // 后者的字段会静默顶掉前者 —— 规则文件一多，这类残留极易发生，必须报出来。
            // 外部规则覆盖内置规则是既定能力，两层不同，不算重复。
            String previous = registry.sources.get(id);
            if (previous != null && !previous.equals(source)
                    && registry.isBuiltin(previous) == registry.isBuiltin(source)) {
                errors.add(new ScanResult.ScanError("rule_validate", source, id,
                        "duplicate rule id in rule files of the same layer, the later file overrides the earlier one: "
                                + previous + " -> " + source));
            }
            registry.put(id, object, source);
        }
    }

    /** 字段级合并：外部规则写了哪些字段就覆盖哪些字段，没写的沿用原值。 */
    private static ObjectNode merge(ObjectNode base, ObjectNode external) {
        ObjectNode merged = base.deepCopy();
        for (Map.Entry<String, JsonNode> field : external.properties()) {
            merged.set(field.getKey(), field.getValue().deepCopy());
        }
        return merged;
    }

    /** 校验与编译。 */

    private static List<CompiledRule> bind(Registry registry, List<ScanResult.ScanError> errors) {
        List<CompiledRule> compiled = new ArrayList<>();
        for (Map.Entry<String, ObjectNode> entry : registry.nodes.entrySet()) {
            String id = entry.getKey();
            String source = registry.sources.get(id);

            Rule rule;
            try {
                rule = YAML.treeToValue(entry.getValue(), Rule.class);
            } catch (Exception e) {
                errors.add(new ScanResult.ScanError("rule_validate", source, id, "invalid rule definition: " + e.getMessage()));
                continue;
            }

            String problem = validate(rule);
            if (problem != null) {
                errors.add(new ScanResult.ScanError("rule_validate", source, id, problem));
                continue;
            }

            List<Pattern> patterns = compileAll(rule.getPatterns(), source, id, "patterns", errors);
            if (patterns == null) {
                continue;
            }
            List<Pattern> excludes = compileAll(rule.getExcludes(), source, id, "excludes", errors);
            if (excludes == null) {
                continue;
            }
            compiled.add(new CompiledRule(rule, patterns, excludes));
        }

        // severity 的 ordinal 越小越严重（CRITICAL=0），升序即严重优先
        compiled.sort((left, right) -> {
            int bySeverity = left.rule.getSeverity().ordinal() - right.rule.getSeverity().ordinal();
            return bySeverity != 0 ? bySeverity : left.rule.getId().compareTo(right.rule.getId());
        });
        return compiled;
    }

    private static String validate(Rule rule) {
        if (rule.getId() == null || rule.getId().trim().isEmpty()) {
            return "missing 'id'";
        }
        if (rule.getDescription() == null || rule.getDescription().trim().isEmpty()) {
            return "missing 'description'";
        }
        if (rule.getPatterns().isEmpty()) {
            return "'patterns' must not be empty";
        }
        for (String pattern : rule.getPatterns()) {
            if (pattern == null || pattern.trim().isEmpty()) {
                return "'patterns' contains an empty entry";
            }
            if (pattern.length() > MAX_PATTERN_LENGTH) {
                return "pattern exceeds " + MAX_PATTERN_LENGTH + " characters";
            }
            if (NESTED_QUANTIFIER.matcher(pattern).find()) {
                return "pattern rejected by ReDoS heuristic (nested quantifier): " + pattern;
            }
        }
        for (String target : rule.getTargets()) {
            if (!VALID_TARGETS.contains(target)) {
                return "invalid target: " + target;
            }
        }
        return null;
    }

    private static List<Pattern> compileAll(List<String> regexes, String source, String ruleId, String field,
                                             List<ScanResult.ScanError> errors) {
        List<Pattern> compiled = new ArrayList<>();
        for (String regex : regexes) {
            try {
                compiled.add(Pattern.compile(regex));
            } catch (PatternSyntaxException e) {
                errors.add(new ScanResult.ScanError("rule_compile", source, ruleId,
                        "invalid regex in '" + field + "': " + e.getMessage()));
                return null;
            }
        }
        return compiled;
    }

    /** 工具。 */

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }
}
