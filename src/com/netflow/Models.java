package com.netflow;

import java.time.LocalDate;
import java.time.LocalDateTime;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Data classes (User, Device, Booking, ...), small interfaces and the two custom exceptions. */
final class Models {
    private Models() { }

    // ===== Entity (was Entity.java) =====
    /** Anything stored in a database table with a numeric id (0 = not saved yet). */
    interface Entity {
        int id();
    }

    // ===== Exportable (was Exportable.java) =====
    /** Interface: anything that can be written as one CSV line. Has an abstract, a default and a static method. */
    interface Exportable {
        String toCsvRow();                                   // abstract: implementers must provide it

        default String csvLine() { return toCsvRow() + "\n"; }   // default: shared behaviour

        /** Quotes a value for CSV and neutralises spreadsheet formula injection (=, +, -, @). */
        static String escape(String v) {
            if (!v.isEmpty() && "=+-@".indexOf(v.charAt(0)) >= 0 && !v.matches("-?\\d+(\\.\\d+)?")) v = "'" + v;
            if (v.contains(",") || v.contains("\"") || v.contains("\n")) return "\"" + v.replace("\"", "\"\"") + "\"";
            return v;
        }
    }

    // ===== User (was User.java) =====
    record User(int id, String name, String email, String salt, String passwordHash, Role role, boolean active)
            implements Entity {
        User withName(String v) { return new User(id, v, email, salt, passwordHash, role, active); }
        User withRole(Role v) { return new User(id, name, email, salt, passwordHash, v, active); }
        User withActive(boolean v) { return new User(id, name, email, salt, passwordHash, role, v); }
        User withPassword(String newSalt, String hash) { return new User(id, name, email, newSalt, hash, role, active); }
    }

    // ===== Device (was Device.java) =====
    record Device(int id, String name, DeviceType type, String ip, String location, DeviceStatus status,
                  int cpu, int mem, int latencyMs, double packetLoss)
            implements Entity, Exportable, Comparable<Device> {
        Device withDetails(String n, DeviceType t, String i, String l, DeviceStatus s) {
            return new Device(id, n, t, i, l, s, cpu, mem, latencyMs, packetLoss);
        }
        Device withStatus(DeviceStatus s) { return new Device(id, name, type, ip, location, s, cpu, mem, latencyMs, packetLoss); }
        Device withMetrics(int c, int m, int lat, double loss, DeviceStatus s) {
            return new Device(id, name, type, ip, location, s, c, m, lat, loss);
        }

        @Override
        public String toCsvRow() {
            return String.join(",", String.valueOf(id), Exportable.escape(name), type.name(), ip, Exportable.escape(location),
                    status.name(), String.valueOf(cpu), String.valueOf(mem), String.valueOf(latencyMs), String.valueOf(packetLoss));
        }

        /** Natural order: by name (case-insensitive). */
        @Override
        public int compareTo(Device other) { return name.compareToIgnoreCase(other.name); }
    }

    // ===== DeviceProfile (was DeviceProfile.java) =====
    /**
     * OOP showcase: abstract class + inheritance + polymorphism.
     * Device is a record (cannot extend a class), so a DeviceProfile wraps one and adds type-specific behaviour.
     */
    static abstract class DeviceProfile {
        private static int created = 0;              // static: shared by all objects
        static { created = 0; }                      // static initialiser block

        protected final Device device;

        protected DeviceProfile(Device device) {     // constructor
            this.device = device;                    // this = the object being built
            created++;
        }

        static int created() { return created; }

        /** Factory: picks the right subclass for the device type. */
        static DeviceProfile of(Device d) {
            return switch (d.type()) {
                case ROUTER -> new RouterProfile(d);
                case SWITCH -> new SwitchProfile(d);
                case ACCESS_POINT -> new AccessPointProfile(d);
                case FIREWALL -> new FirewallProfile(d);
                case SERVER -> new ServerProfile(d);
                case PRINTER -> new PrinterProfile(d);
            };
        }

        /** Abstract methods: every subclass must implement them (each has its own formula). */
        abstract String role();

        abstract double penalty();

        /** Health 0-100. Offline devices score 0. */
        final int healthScore() {                    // final: cannot be overridden
            if (device.status() == DeviceStatus.OFFLINE) return 0;
            return (int) Math.max(0, Math.min(100, Math.round(100 - penalty())));
        }

        String summary() {
            return String.format("%-18s %-12s health %3d/100", device.name(), role(), healthScore());
        }

        @Override
        public String toString() { return summary(); }

        // ---------------------------------------------------------------- subclasses (static nested classes)

        static final class RouterProfile extends DeviceProfile {
            RouterProfile(Device d) { super(d); }
            @Override String role() { return "Router"; }
            @Override double penalty() { return device.cpu() * 0.3 + device.packetLoss() * 6 + device.latencyMs() * 0.1; }
        }

        static final class SwitchProfile extends DeviceProfile {
            SwitchProfile(Device d) { super(d); }
            @Override String role() { return "Switch"; }
            @Override double penalty() { return device.cpu() * 0.25 + device.packetLoss() * 8; }
        }

        static final class AccessPointProfile extends DeviceProfile {
            AccessPointProfile(Device d) { super(d); }
            @Override String role() { return "Access point"; }
            @Override double penalty() { return device.cpu() * 0.25 + device.latencyMs() * 0.25 + device.packetLoss() * 5; }
            @Override String summary() {                 // overrides AND reuses the parent version
                return super.summary() + (device.latencyMs() > 50 ? "  (slow Wi-Fi)" : "");
            }
        }

        static final class FirewallProfile extends DeviceProfile {
            FirewallProfile(Device d) { super(d); }
            @Override String role() { return "Firewall"; }
            @Override double penalty() { return device.cpu() * 0.4 + device.mem() * 0.15; }
        }

        static final class PrinterProfile extends DeviceProfile {
            PrinterProfile(Device d) { super(d); }
            @Override String role() { return "Printer"; }
            @Override double penalty() { return device.cpu() * 0.2 + device.packetLoss() * 3; }
        }

        static final class ServerProfile extends DeviceProfile {
            ServerProfile(Device d) { super(d); }
            @Override String role() { return "Server"; }
            @Override double penalty() { return device.cpu() * 0.3 + device.mem() * 0.3; }
        }
    }

    // ===== Booking (was Booking.java) =====
    record Booking(int id, int resourceId, int userId, LocalDate date, String slot, String purpose,
                   BookingStatus status) implements Entity {
        Booking withStatus(BookingStatus s) { return new Booking(id, resourceId, userId, date, slot, purpose, s); }
        boolean active() { return status == BookingStatus.PENDING || status == BookingStatus.APPROVED; }
    }

    // ===== Incident (was Incident.java) =====
    record Incident(int id, String title, Severity severity, IncidentStatus status, int deviceId, int reportedBy,
                    LocalDateTime createdAt, LocalDateTime resolvedAt)
            implements Entity, Exportable, Comparable<Incident> {
        Incident withStatus(IncidentStatus s, LocalDateTime resolved) {
            return new Incident(id, title, severity, s, deviceId, reportedBy, createdAt, resolved);
        }

        @Override
        public String toCsvRow() {
            return String.join(",", String.valueOf(id), Exportable.escape(title), severity.name(), status.name(),
                    String.valueOf(deviceId), String.valueOf(reportedBy), createdAt.toString(),
                    resolvedAt == null ? "" : resolvedAt.toString());
        }

        /** Natural order = triage order: most severe first, then oldest first. */
        @Override
        public int compareTo(Incident other) {
            int bySeverity = other.severity.compareTo(severity);
            return bySeverity != 0 ? bySeverity : createdAt.compareTo(other.createdAt);
        }
    }

    // ===== Resource (was Resource.java) =====
    record Resource(int id, String name, String type, int capacity, String location) implements Entity { }

    // ===== Settings (was Settings.java) =====
    record Settings(int refreshSeconds, boolean notifyOffline, boolean notifyCritical, int minPasswordLen) { }

    // ===== TrafficSample (was TrafficSample.java) =====
    /** One traffic measurement of a device: megabits per second received and sent. */
    record TrafficSample(int id, int deviceId, double mbpsIn, double mbpsOut, LocalDateTime sampledAt) implements Entity {
        double total() { return mbpsIn + mbpsOut; }
    }

    // ===== NetworkSummary (was NetworkSummary.java) =====
    record NetworkSummary(int total, int online, int warning, int offline,
                          double avgCpu, double avgMem, double avgLatency, double avgLoss) { }

    // ===== DbException (was DbException.java) =====
    /** Unchecked wrapper for SQLException so the rest of the program does not need try/catch around every query. */
    static final class DbException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        DbException(String message, Throwable cause) { super(message, cause); }
    }

    // ===== ImportException (was ImportException.java) =====
    /** CHECKED exception (extends Exception): callers must catch it or declare "throws". Wraps the original cause. */
    static final class ImportException extends Exception {
        private static final long serialVersionUID = 1L;

        ImportException(String message) { super(message); }

        ImportException(String message, Throwable cause) { super(message, cause); }
    }
}
