package com.intertraveler.respcheck;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 一条命中结果：一条规则在某处命中了某段文本。
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public final class Finding {

    private final String id;
    private final List<String> targets;
    private final String match;
    private final List<String> tags;
    private final String description;

    @JsonCreator
    public Finding(
            @JsonProperty("id") String id,
            @JsonProperty("targets") List<String> targets,
            @JsonProperty("match") String match,
            @JsonProperty("tags") List<String> tags,
            @JsonProperty("description") String description) {
        this.id = id;
        this.targets = targets == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(targets));
        this.match = match;
        this.tags = tags == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(tags));
        this.description = description;
    }

    public String getId() {
        return id;
    }

    public List<String> getTargets() {
        return targets;
    }

    public String getMatch() {
        return match;
    }

    public List<String> getTags() {
        return tags;
    }

    public String getDescription() {
        return description;
    }
}
