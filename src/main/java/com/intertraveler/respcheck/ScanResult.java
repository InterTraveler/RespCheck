package com.intertraveler.respcheck;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 扫描结果，序列化后只有两个顶层字段：{@code findings} 与 {@code errors}。
 */
public final class ScanResult {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** 运行期问题（规则加载失败、校验失败、正则编译失败等）。 */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class ScanError {
        /** 阶段：rule_load / rule_validate / rule_compile。 */
        private final String stage;
        /** 来源：内置规则文件名或外部规则路径。 */
        private final String source;
        /** 相关规则 ID，无法确定时为 null。 */
        private final String ruleId;
        private final String message;

        @JsonCreator
        public ScanError(
                @JsonProperty("stage") String stage,
                @JsonProperty("source") String source,
                @JsonProperty("ruleId") String ruleId,
                @JsonProperty("message") String message) {
            this.stage = stage;
            this.source = source;
            this.ruleId = ruleId;
            this.message = message;
        }

        public String getStage() {
            return stage;
        }

        public String getSource() {
            return source;
        }

        public String getRuleId() {
            return ruleId;
        }

        public String getMessage() {
            return message;
        }
    }

    private final List<Finding> findings;
    private final List<ScanError> errors;

    @JsonCreator
    public ScanResult(
            @JsonProperty("findings") List<Finding> findings,
            @JsonProperty("errors") List<ScanError> errors) {
        this.findings = findings == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<Finding>(findings));
        this.errors = errors == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<ScanError>(errors));
    }

    public List<Finding> getFindings() {
        return findings;
    }

    public List<ScanError> getErrors() {
        return errors;
    }

    /** 序列化为 JSON 字符串。 */
    public String toJson() {
        return write(MAPPER.writer());
    }

    /** 序列化为带缩进的 JSON 字符串，便于人工查看。 */
    public String toPrettyJson() {
        return write(MAPPER.writerWithDefaultPrettyPrinter());
    }

    private String write(ObjectWriter writer) {
        try {
            return writer.writeValueAsString(this);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("failed to serialize scan result", e);
        }
    }
}
