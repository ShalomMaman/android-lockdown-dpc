package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public final class KioskWebCompatTest {

    private static final class FakeTarget implements KioskWebCompat.Target {
        boolean supported;
        boolean throwOnAdd;
        final List<String> documentStart = new ArrayList<>();
        final List<Set<String>> rules = new ArrayList<>();
        final List<String> evaluated = new ArrayList<>();

        @Override public boolean documentStartSupported() {
            return supported;
        }

        @Override public void addDocumentStartScript(String script, Set<String> originRules) {
            if (throwOnAdd) {
                throw new UnsupportedOperationException("old WebView");
            }
            documentStart.add(script);
            rules.add(originRules);
        }

        @Override public void evaluate(String script) {
            evaluated.add(script);
        }
    }

    @Test
    public void thePolyfillIsRegisteredAtDocumentStartForEveryOrigin() {
        FakeTarget target = new FakeTarget();
        target.supported = true;
        assertTrue(KioskWebCompat.install(target));
        assertEquals(List.of(KioskWebCompat.SCRIPT), target.documentStart);
        assertEquals(List.of(Set.of("*")), target.rules);
        // Registered once: nothing more on each page.
        KioskWebCompat.onPageStarted(target, true);
        assertEquals(List.of(), target.evaluated);
    }

    @Test
    public void withoutDocumentStartScriptsItRunsOnEveryPageStart() {
        FakeTarget target = new FakeTarget();
        boolean installed = KioskWebCompat.install(target);
        assertFalse(installed);
        assertEquals(List.of(), target.documentStart);
        KioskWebCompat.onPageStarted(target, installed);
        KioskWebCompat.onPageStarted(target, installed);
        assertEquals(List.of(KioskWebCompat.SCRIPT, KioskWebCompat.SCRIPT), target.evaluated);
    }

    @Test
    public void aRefusedRegistrationFallsBackToPageStart() {
        FakeTarget target = new FakeTarget();
        target.supported = true;
        target.throwOnAdd = true;
        assertFalse(KioskWebCompat.install(target));
    }

    @Test
    public void theScriptIsFeatureDetectedAndDefinesOnlyAbortSignalTimeout() {
        String script = KioskWebCompat.SCRIPT;
        assertTrue(script, script.startsWith(
                "if(typeof AbortSignal!==\"undefined\"&&typeof AbortSignal.timeout!==\"function\")"));
        assertTrue(script.contains("AbortSignal.timeout=function(ms)"));
        assertTrue(script.contains("new DOMException(\"signal timed out\",\"TimeoutError\")"));
        assertFalse("no bridge to the app", script.contains("Android") || script.contains("prompt("));
    }
}
