package com.intertraveler.respcheck;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 匹配引擎：扫描段 × 规则，产出一组命中结果。
 */
final class Engine {

    /** 命中片段的最大长度。 */
    private static final int MAX_MATCH_LENGTH = 500;

    private final List<RuleLoader.CompiledRule> rules;

    Engine(List<RuleLoader.CompiledRule> rules) {
        this.rules = rules;
    }

    /** 一个待扫描的段。 */
    private static final class Section {
        final String name;
        final String text;

        Section(String name, String text) {
            this.name = name;
            this.text = text;
        }
    }

    /** 命中记录：排序要读规则的 severity，最后再转成 Finding。 */
    private static final class Hit {
        final RuleLoader.CompiledRule compiled;
        final Section section;
        final String matched;

        Hit(RuleLoader.CompiledRule compiled, Section section, String matched) {
            this.compiled = compiled;
            this.section = section;
            this.matched = matched;
        }
    }

    List<Finding> scan(String request, String response) {
        MessageParser.Message req = MessageParser.parse(request);
        MessageParser.Message resp = MessageParser.parse(response);

        List<Section> sections = new ArrayList<Section>();
        sections.add(new Section(MessageParser.REQUEST_HEADERS, req.headers));
        sections.add(new Section(MessageParser.REQUEST_BODY, req.body));
        sections.add(new Section(MessageParser.RESPONSE_HEADERS, resp.headers));
        sections.add(new Section(MessageParser.RESPONSE_BODY, resp.body));

        List<Hit> hits = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        for (RuleLoader.CompiledRule compiled : rules) {
            for (Section section : sections) {
                if (section.text == null || section.text.isEmpty()) {
                    continue;
                }
                if (!compiled.appliesTo(section.name)) {
                    continue;
                }
                if (isExcluded(compiled.excludes, section.text)) {
                    continue;
                }
                collect(compiled, section, hits, seen);
            }
        }

        // severity 的 ordinal 越小越严重（CRITICAL=0），升序即严重优先
        hits.sort((left, right) -> {
            int bySeverity = left.compiled.rule.getSeverity().ordinal()
                    - right.compiled.rule.getSeverity().ordinal();
            if (bySeverity != 0) {
                return bySeverity;
            }
            int byId = left.compiled.rule.getId().compareTo(right.compiled.rule.getId());
            if (byId != 0) {
                return byId;
            }
            return left.section.name.compareTo(right.section.name);
        });

        List<Finding> findings = new ArrayList<Finding>(hits.size());
        for (Hit hit : hits) {
            Rule rule = hit.compiled.rule;
            findings.add(new Finding(
                    rule.getId(),
                    Collections.singletonList(hit.section.name),
                    truncate(hit.matched),
                    rule.getTags(),
                    rule.getDescription()));
        }
        return findings;
    }

    private void collect(RuleLoader.CompiledRule compiled, Section section, List<Hit> hits, Set<String> seen) {
        String id = compiled.rule.getId();
        for (Pattern pattern : compiled.patterns) {
            Matcher matcher = pattern.matcher(section.text);
            while (matcher.find()) {
                String matched = matcher.group();
                if (matched.isEmpty()) {
                    continue;
                }
                String key = id + '|' + section.name + '|' + matched;
                if (seen.add(key)) {
                    hits.add(new Hit(compiled, section, matched));
                }
            }
        }
    }

    /** 段级排除：任一 exclude 正则在该段任意位置命中即视为排除。 */
    private static boolean isExcluded(List<Pattern> excludes, String text) {
        for (Pattern exclude : excludes) {
            if (exclude.matcher(text).find()) {
                return true;
            }
        }
        return false;
    }

    private static String truncate(String value) {
        if (value.length() <= MAX_MATCH_LENGTH) {
            return value;
        }
        return value.substring(0, MAX_MATCH_LENGTH - 1) + '…';
    }
}
