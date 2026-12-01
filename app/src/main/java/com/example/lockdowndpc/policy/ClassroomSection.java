package com.example.lockdowndpc.policy;

import android.content.Context;

import java.util.ArrayList;
import java.util.List;

/**
 * Writes a validated classroom section of a local policy document through the
 * console's own writers ({@link AuthorizedPolicyWriter}), one switch at a time,
 * skipping a value that is already stored so an exported document re-applies as
 * {@code unchanged}.
 */
public final class ClassroomSection {
    private ClassroomSection() {}

    /**
     * @return the switches that changed
     * @throws IllegalStateException {@code classroom:<switch>:save-failed} when a writer refused
     */
    public static List<String> save(Context context, LocalPolicyDocument.ClassroomPlan plan,
                                     AdminAuthority authority) {
        List<String> changed = new ArrayList<>();
        if (plan.deviceName != null && !plan.deviceName.equals(ClassroomStore.readDeviceName(context))) {
            require(AuthorizedPolicyWriter.setDeviceName(context, authority, plan.deviceName), "device-name");
            changed.add("device-name");
        }
        com.example.lockdowndpc.classroom.SessionReset currentReset = ClassroomStore.readSessionReset(context);
        com.example.lockdowndpc.classroom.SessionReset reset = plan.sessionReset(currentReset);
        if (!reset.equals(currentReset)) {
            require(AuthorizedPolicyWriter.setSessionReset(context, authority, reset), "session-reset");
            changed.add("session-reset");
        }
        if (plan.schoolHours != null && !plan.schoolHours.equals(ClassroomStore.readSchoolHours(context))) {
            require(AuthorizedPolicyWriter.setSchoolHours(context, authority, plan.schoolHours), "school-hours");
            changed.add("school-hours");
        }
        com.example.lockdowndpc.classroom.UpdateRollout currentRollout = ClassroomStore.readUpdateRollout(context);
        com.example.lockdowndpc.classroom.UpdateRollout rollout;
        try {
            rollout = plan.updateRollout(currentRollout);
        } catch (IllegalArgumentException invalid) {
            throw new IllegalStateException("classroom:" + invalid.getMessage());
        }
        if (!rollout.equals(currentRollout)) {
            require(AuthorizedPolicyWriter.setUpdateRollout(context, authority, rollout), "update-ring");
            changed.add("update-ring");
        }
        return changed;
    }

    private static void require(boolean saved, String name) {
        if (!saved) {
            throw new IllegalStateException("classroom:" + name + ":save-failed");
        }
    }
}
