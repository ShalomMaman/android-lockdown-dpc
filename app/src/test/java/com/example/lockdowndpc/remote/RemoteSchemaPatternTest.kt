package com.example.lockdowndpc.remote

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * #161: on Android, Pattern refuses UNICODE_CHARACTER_CLASS, so every schema
 * pattern used to throw and a DNS host failed with an empty-path error. The JVM
 * accepts the flag, so the Android refusal is simulated here.
 */
class RemoteSchemaPatternTest {
    private val androidLike: (String) -> java.util.regex.Pattern = {
        throw IllegalArgumentException("Unsupported flags: 256")
    }

    @Test fun everySchemaPatternCompilesWithoutTheUnicodeFlag() {
        val schema = File("src/main/assets/v1.schema.json").readText()
        val patterns = Regex(""""pattern": "((?:[^"\\]|\\.)*)"""").findAll(schema)
            .map { WireJson.parse("\"${it.groupValues[1]}\"".toByteArray()) as String }.toSet()
        assertTrue(patterns.size > 10)
        patterns.forEach { compilePattern(it, androidLike) }
    }

    @Test fun aFamilyFilterHostMatchesOnTheAndroidPath() {
        val host = """^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\s\S])"""
        val compiled = compilePattern(host, androidLike)
        assertTrue(compiled.matcher("adult-filter-dns.cleanbrowsing.org").find())
        assertFalse(compiled.matcher("100.101.102.103").find())
    }

    @Test fun theDocumentFromTheFieldValidates() {
        val schema = RemoteSchema(File("src/main/assets/v1.schema.json").readBytes())
        val document = schema.decode(("{\"schemaVersion\":1,\"filter\":{\"familyDns\":{\"enabled\":true," +
            "\"host\":\"adult-filter-dns.cleanbrowsing.org\"}}}").toByteArray())
        schema.requireValid("localPolicy", document)
    }

    // The shared samples below run on the device too (RemoteOnArtTest).
    private val schemaBytes = File("src/main/assets/v1.schema.json").readBytes()

    @Test fun everySchemaPatternHasSamplesThatHoldOnTheJvm() = RemoteSchemaSamples.compileEveryPattern(schemaBytes)

    @Test fun everySchemaPatternHasSamplesThatHoldWithoutTheUnicodeFlag() =
        RemoteSchemaSamples.compileEveryPattern(schemaBytes) { compilePattern(it, androidLike) }

    @Test fun namedPatternDefinitionsValidate() = RemoteSchemaSamples.namedDefinitionsValidate(RemoteSchema(schemaBytes))

    @Test fun localPolicySamplesAgainstTheSchema() = RemoteSchemaSamples.localPoliciesAgainstSchema(RemoteSchema(schemaBytes))
}
