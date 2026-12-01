package com.example.lockdowndpc.kiosk;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The student-facing kiosk screens take every visible string from resources and
 * mirror through start/end only. This guard fails the build on a hard-coded
 * string literal or a left/right-only layout call in the kiosk host.
 */
public class KioskUiSourceGuardTest {
    private static final Pattern LITERAL = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");
    /** Literals that are not user-visible: colours, date skeletons, language tags, the log tag, a joiner. */
    private static final Pattern ALLOWED = Pattern.compile(
            "|#[0-9A-Fa-f]{6,8}|Hm|hm|EEEEdMMMM|EEEEHm|EEEEhm|iw|he|, |KioskHost|deprecation");

    private static Path source(String name) {
        Path path = Path.of("src/main/java/com/example/lockdowndpc/kiosk", name);
        return Files.exists(path) ? path : Path.of("app").resolve(path);
    }

    /** The student and administrator screens drawn inside the kiosk. */
    private static final List<String> SCREENS = List.of("KioskHostActivity.java", "KioskAdminSheet.java");

    @Test
    public void theKioskHostHasNoHardCodedUserVisibleStrings() throws IOException {
        List<String> offenders = new ArrayList<>();
        for (String screen : SCREENS) {
            offenders.addAll(literals(screen));
        }
        assertEquals("Move these to res/values/strings.xml (and values-iw)", List.of(), offenders);
    }

    private static List<String> literals(String screen) throws IOException {
        List<String> offenders = new ArrayList<>();
        List<String> lines = Files.readAllLines(source(screen), StandardCharsets.UTF_8);
        boolean inLog = false;
        for (int index = 0; index < lines.size(); index++) {
            String line = lines.get(index).trim();
            if (line.startsWith("*") || line.startsWith("//") || line.startsWith("/*")) {
                continue;
            }
            // Log text is for adb, never for students; a call may span lines.
            if (line.contains("Log.")) {
                inLog = true;
            }
            if (!inLog) {
                Matcher literal = LITERAL.matcher(line);
                while (literal.find()) {
                    if (!ALLOWED.matcher(literal.group(1)).matches()) {
                        offenders.add(screen + ":" + (index + 1) + ": " + literal.group());
                    }
                }
            }
            if (inLog && line.endsWith(";")) {
                inLog = false;
            }
        }
        return offenders;
    }

    @Test
    public void theKioskHostMirrorsThroughStartAndEndOnly() throws IOException {
        List<String> offenders = new ArrayList<>();
        for (String screen : SCREENS) {
            List<String> lines = Files.readAllLines(source(screen), StandardCharsets.UTF_8);
            for (int index = 0; index < lines.size(); index++) {
                String line = lines.get(index);
                if (line.contains(".setPadding(") || line.contains("Gravity.LEFT") || line.contains("Gravity.RIGHT")
                        || line.contains("leftMargin") || line.contains("rightMargin")) {
                    offenders.add(screen + ":" + (index + 1) + ": " + line.trim());
                }
            }
        }
        assertEquals(List.of(), offenders);
    }
}
