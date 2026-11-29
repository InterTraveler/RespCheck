package com.intertraveler.respcheck;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonValue;

import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 一条检测规则，字段对应 YAML 规则文件中的同名键，未知字段一律忽略。
 *
 * <p>{@code id} 与 {@code description} 是必填字段，由 {@link RuleLoader} 在加载时校验；
 * 缺失的规则会被跳过并记一条 {@code rule_validate} 错误。
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class Rule {

    /** 严重级别，未写 severity 时按 {@link Severity#MEDIUM} 处理。 */
    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW, INFO;

        /** 允许 YAML 使用小写形式，如 {@code severity: critical}。 */
        @JsonCreator
        public static Severity fromString(String value) {
            if (value == null) {
                return null;
            }
            return Severity.valueOf(value.trim().toUpperCase(Locale.ROOT));
        }

        @JsonValue
        public String json() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    private final String id;
    private final Severity severity;
    private final String category;
    private final List<String> patterns;
    private final List<String> excludes;
    private final Set<String> targets;
    private final List<String> tags;
    private final String description;

    @JsonCreator
    public Rule(
            @JsonProperty("id") String id,
            @JsonProperty("severity") Severity severity,
            @JsonProperty("category") String category,
            @JsonProperty("patterns") List<String> patterns,
            @JsonProperty("excludes") List<String> excludes,
            @JsonProperty("targets") Set<String> targets,
            @JsonProperty("tags") List<String> tags,
            @JsonProperty("description") String description) {
        this.id = id;
        this.severity = severity == null ? Severity.MEDIUM : severity;
        this.category = category;
        this.patterns = unmodifiable(patterns);
        this.excludes = unmodifiable(excludes);
        this.targets = unmodifiable(targets);
        this.tags = unmodifiable(tags);
        this.description = description;
    }

    private static <T> List<T> unmodifiable(List<T> value) {
        return value == null ? Collections.emptyList() : Collections.unmodifiableList(value);
    }

    private static <T> Set<T> unmodifiable(Set<T> value) {
        return value == null ? Collections.emptySet() : Collections.unmodifiableSet(value);
    }

    public String getId() {
        return id;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getCategory() {
        return category;
    }

    public List<String> getPatterns() {
        return patterns;
    }

    public List<String> getExcludes() {
        return excludes;
    }

    public Set<String> getTargets() {
        return targets;
    }

    public List<String> getTags() {
        return tags;
    }

    public String getDescription() {
        return description;
    }
}
