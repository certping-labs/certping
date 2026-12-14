// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

package com.certmanagement.service.cbom;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectWriter;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.cyclonedx.Version;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * Writes a CycloneDX 1.6 JSON document whose {@code components} array, then {@code dependencies}
 * array, are produced one {@link Component} and one dependency at a time (components through the
 * library's own version-aware mapper), so the output matches {@link BomJsonGenerator#toJsonString()}
 * without holding every component in memory.
 * The document is only well-formed once {@link #finish()} has run: a failure part-way through
 * leaves the output visibly truncated instead of a valid document with missing components.
 */
final class CycloneDxJsonWriter extends BomJsonGenerator implements AutoCloseable {

    private static final String COMPONENTS = "components";
    private static final String DEPENDENCIES = "dependencies";

    private final JsonGenerator generator;
    private final ObjectWriter componentWriter;
    private boolean inDependencies;

    CycloneDxJsonWriter(Bom envelope, OutputStream out) throws IOException {
        super(envelope, Version.VERSION_16);
        JsonNode head = toJsonNode();
        // cyclonedx-core-java still uses Jackson 2, so this writer stays on its mapper and types.
        generator = mapper.getFactory().createGenerator(out)
                .useDefaultPrettyPrinter()
                .disable(JsonGenerator.Feature.AUTO_CLOSE_JSON_CONTENT);
        componentWriter = mapper.writerFor(Component.class).without(SerializationFeature.FLUSH_AFTER_WRITE_VALUE);

        generator.writeStartObject();
        for (Iterator<Map.Entry<String, JsonNode>> fields = head.properties().iterator(); fields.hasNext(); ) {
            Map.Entry<String, JsonNode> field = fields.next();
            if (!COMPONENTS.equals(field.getKey()) && !DEPENDENCIES.equals(field.getKey())) {
                generator.writeFieldName(field.getKey());
                generator.writeTree(field.getValue());
            }
        }
        generator.writeArrayFieldStart(COMPONENTS);
    }

    void write(Component component) throws IOException {
        if (inDependencies) {
            throw new IllegalStateException("components are written before the dependencies");
        }
        componentWriter.writeValue(generator, component);
    }

    /** Closes {@code components} and opens {@code dependencies}; components cannot follow. */
    void startDependencies() throws IOException {
        generator.writeEndArray();
        generator.writeArrayFieldStart(DEPENDENCIES);
        inDependencies = true;
    }

    /** One {@code {"ref": ..., "dependsOn": [...]}} entry, as the 1.6 schema has it. */
    void writeDependency(String ref, List<String> dependsOn) throws IOException {
        if (!inDependencies) {
            throw new IllegalStateException("startDependencies() first");
        }
        generator.writeStartObject();
        generator.writeStringField("ref", ref);
        generator.writeArrayFieldStart("dependsOn");
        for (String target : dependsOn) {
            generator.writeString(target);
        }
        generator.writeEndArray();
        generator.writeEndObject();
    }

    void finish() throws IOException {
        if (!inDependencies) {
            startDependencies();
        }
        generator.writeEndArray();
        generator.writeEndObject();
    }

    @Override
    public void close() throws IOException {
        generator.close();
    }
}
