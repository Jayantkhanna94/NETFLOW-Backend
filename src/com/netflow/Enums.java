package com.netflow;


import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Constant lists used everywhere (roles, device types, statuses, severities). */
final class Enums {
    private Enums() { }

    // ===== Role (was Role.java) =====
    enum Role { ADMIN, FACULTY, STUDENT }

    // ===== Severity (was Severity.java) =====
    enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    // ===== DeviceType (was DeviceType.java) =====
    enum DeviceType { ROUTER, SWITCH, ACCESS_POINT, FIREWALL, SERVER, PRINTER }

    // ===== DeviceStatus (was DeviceStatus.java) =====
    enum DeviceStatus { ONLINE, WARNING, OFFLINE }

    // ===== IncidentStatus (was IncidentStatus.java) =====
    enum IncidentStatus { OPEN, IN_PROGRESS, RESOLVED }

    // ===== BookingStatus (was BookingStatus.java) =====
    enum BookingStatus { PENDING, APPROVED, REJECTED, CANCELLED }
}
