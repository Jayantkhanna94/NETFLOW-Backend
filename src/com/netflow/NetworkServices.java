package com.netflow;

import java.time.LocalDateTime;
import java.util.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.PriorityQueue;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Devices, incidents and the real ping monitoring. */
final class NetworkServices {
    private NetworkServices() { }

    // ===== DeviceService (was DeviceService.java) =====
    static final class DeviceService {
        private final Repository repo;

        DeviceService(Repository repo) { this.repo = repo; }

        List<Device> all() { return repo.devices(); }

        Optional<Device> find(int id) { return repo.findDevice(id); }

        Device require(int id) {
            return find(id).orElseThrow(() -> new IllegalArgumentException("No device with id " + id));
        }

        List<Device> search(String query, DeviceStatus status) { return repo.searchDevices(query, status); }

        Device add(String name, DeviceType type, String ip, String location) {
            String n = Validate.text(name, "Name", 60);
            String addr = Validate.ip(ip);
            String loc = Validate.text(location, "Location", 60);
            ensureUniqueIp(addr, -1);
            return repo.insert(new Device(0, n, type, addr, loc, DeviceStatus.ONLINE, 0, 0, 0, 0.0));
        }

        Device update(Device existing, String name, DeviceType type, String ip, String location, DeviceStatus status) {
            String n = Validate.text(name, "Name", 60);
            String addr = Validate.ip(ip);
            String loc = Validate.text(location, "Location", 60);
            ensureUniqueIp(addr, existing.id());
            Device updated = existing.withDetails(n, type, addr, loc, status);
            repo.update(updated);
            return updated;
        }

        void delete(int id) {
            require(id);
            repo.deleteDevice(id);
        }

        /** TreeMap keeps the keys sorted: number of devices per location. */
        Map<String, Integer> countByLocation() {
            Map<String, Integer> counts = new TreeMap<>();
            for (Device d : repo.devices()) counts.merge(d.location(), 1, Integer::sum);
            return counts;
        }

        /** Collections.sort uses Device.compareTo (Comparable): sorted by name. */
        List<Device> sortedByName() {
            List<Device> copy = new ArrayList<>(repo.devices());
            Collections.sort(copy);
            return copy;
        }

        /** Collections.max with a Comparator: the device with the highest CPU. */
        Optional<Device> busiest() {
            List<Device> all = repo.devices();
            return all.isEmpty() ? Optional.empty() : Optional.of(Collections.max(all, Comparator.comparingInt(Device::cpu)));
        }

        /** LinkedHashSet = no duplicates, keeps the order in which the types were first seen. */
        LinkedHashSet<DeviceType> typesInUse() {
            LinkedHashSet<DeviceType> set = new LinkedHashSet<>();
            for (Device d : repo.devices()) set.add(d.type());
            return set;
        }

        /** TreeSet = sorted set without duplicates. */
        TreeSet<String> locations() {
            TreeSet<String> set = new TreeSet<>();
            for (Device d : repo.devices()) set.add(d.location());
            return set;
        }

        private void ensureUniqueIp(String ip, int ignoreId) {
            if (repo.findDeviceByIp(ip).filter(d -> d.id() != ignoreId).isPresent()) {
                throw new IllegalArgumentException("Another device already uses IP " + ip);
            }
        }
    }

    // ===== IncidentService (was IncidentService.java) =====
    static final class IncidentService {
        private final Repository repo;

        IncidentService(Repository repo) { this.repo = repo; }

        List<Incident> all() {
            return repo.incidents().stream()
                    .sorted(Comparator.comparing((Incident i) -> i.severity().ordinal()).reversed()
                            .thenComparing(Incident::createdAt, Comparator.reverseOrder()))
                    .toList();
        }

        List<Incident> bySeverity(Severity s) { return all().stream().filter(i -> i.severity() == s).toList(); }

        Incident report(String title, Severity severity, int deviceId, int reporterId) {
            String t = Validate.text(title, "Title", 100);
            if (deviceId != 0) {
                Device d = repo.findDevice(deviceId)
                        .orElseThrow(() -> new IllegalArgumentException("No device with id " + deviceId));
                if (severity == Severity.CRITICAL && d.status() == DeviceStatus.ONLINE) {
                    repo.update(d.withStatus(DeviceStatus.WARNING));
                }
            }
            Incident i = repo.insert(new Incident(0, t, severity, IncidentStatus.OPEN, deviceId, reporterId,
                    LocalDateTime.now().withNano(0), null));
            if (severity == Severity.CRITICAL && repo.settings().notifyCritical()) {
                repo.notify("CRITICAL incident #" + i.id() + ": " + t);
            }
            return i;
        }

        Incident setStatus(int id, IncidentStatus status) {
            Incident i = repo.findIncident(id)
                    .orElseThrow(() -> new IllegalArgumentException("No incident with id " + id));
            Incident updated = i.withStatus(status,
                    status == IncidentStatus.RESOLVED ? LocalDateTime.now().withNano(0) : null);
            repo.update(updated);
            return updated;
        }

        /** PriorityQueue uses Incident.compareTo, so poll() always returns the most urgent open incident. */
        List<Incident> triageOrder() {
            PriorityQueue<Incident> queue = new PriorityQueue<>();
            for (Incident i : repo.incidents()) if (i.status() != IncidentStatus.RESOLVED) queue.add(i);
            List<Incident> order = new ArrayList<>();
            while (!queue.isEmpty()) order.add(queue.poll());
            return order;
        }

        Map<Severity, Long> openBySeverity() { return repo.openIncidentsBySeverity(); }
    }

    // ===== NetworkService (was NetworkService.java) =====
    /** Uses real ICMP reachability checks for registered devices; it never invents device telemetry. */
    static final class NetworkService {
        private final Repository repo;
        NetworkService(Repository repo) { this.repo = repo; }

        void tick() {
            Settings settings = repo.settings();
            for (Device first : repo.devices()) {
                // Read the newest row just before pinging and save it right after, so CPU/RAM values that an agent
                // reported meanwhile are never overwritten with old numbers.
                Device d = repo.findDevice(first.id()).orElse(first);
                Device updated = probe(d);
                String msg = changeMessage(d, updated, settings);
                if (msg != null) repo.notify(msg);
                repo.updateMetrics(List.of(updated));
            }
        }

        /** Status/latency/loss come from the ping. CPU and memory are kept as they are. */
        private Device probe(Device d) {
            if (d.ip() == null || d.ip().isBlank()) return d.withMetrics(d.cpu(), d.mem(), 0, 100.0, DeviceStatus.OFFLINE);
            int sent = 1, received = 0, totalMs = 0;
            for (int i = 0; i < sent; i++) {
                long start = System.nanoTime();
                try {
                    boolean ok = ping(d.ip(), 900);
                    if (ok) { received++; totalMs += (int)Math.max(1, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)); }
                } catch (Exception ignored) { }
            }
            double loss = (sent - received) * 100.0 / sent;
            if (received == 0) return d.withMetrics(d.cpu(), d.mem(), 0, 100.0, DeviceStatus.OFFLINE);
            int latency = Math.max(1, totalMs / received);
            DeviceStatus status = (loss > 0 || latency > 150) ? DeviceStatus.WARNING : DeviceStatus.ONLINE;
            return d.withMetrics(d.cpu(), d.mem(), latency, loss, status);
        }

        boolean ping(String host, int timeoutMs) throws Exception {
            boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win");
            ProcessBuilder pb = windows
                    ? new ProcessBuilder("ping", "-n", "1", "-w", String.valueOf(timeoutMs), host)
                    : new ProcessBuilder("ping", "-c", "1", "-W", String.valueOf(Math.max(1, timeoutMs / 1000)), host);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            boolean ended = process.waitFor(timeoutMs + 500L, TimeUnit.MILLISECONDS);
            if (!ended) { process.destroyForcibly(); return false; }
            String output = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            return process.exitValue() == 0 && (output.toLowerCase(Locale.ROOT).contains("ttl=") || output.toLowerCase(Locale.ROOT).contains("bytes from"));
        }

        String changeMessage(Device before, Device after, Settings settings) {
            if (after.status() == before.status()) return null;
            return switch (after.status()) {
                case OFFLINE -> settings.notifyOffline() ? before.name() + " is unreachable (ICMP)" : null;
                case WARNING -> before.name() + " has packet loss or high latency";
                case ONLINE -> before.name() + " is reachable again";
            };
        }

        NetworkSummary summary() {
            List<Device> ds = repo.devices();
            long online = ds.stream().filter(d -> d.status() == DeviceStatus.ONLINE).count();
            long warn = ds.stream().filter(d -> d.status() == DeviceStatus.WARNING).count();
            long off = ds.stream().filter(d -> d.status() == DeviceStatus.OFFLINE).count();
            List<Device> live = ds.stream().filter(d -> d.status() != DeviceStatus.OFFLINE).toList();
            return new NetworkSummary(ds.size(), (int) online, (int) warn, (int) off,
                    live.stream().mapToInt(Device::cpu).average().orElse(0),
                    live.stream().mapToInt(Device::mem).average().orElse(0),
                    live.stream().mapToInt(Device::latencyMs).average().orElse(0),
                    live.stream().mapToDouble(Device::packetLoss).average().orElse(0));
        }

        List<String> topology() {
            List<String> out = new ArrayList<>(); out.add("[Network]");
            Map<String,List<Device>> byLoc = repo.devices().stream().sorted(Comparator.comparing(Device::name))
                    .collect(Collectors.groupingBy(Device::location, LinkedHashMap::new, Collectors.toList()));
            for (var e : byLoc.entrySet()) { out.add("  |-- " + e.getKey()); for (Device d : e.getValue())
                out.add("      |-- [" + d.status() + "] " + d.name() + " " + d.ip() + (d.status()==DeviceStatus.OFFLINE?"":" "+d.latencyMs()+"ms")); }
            return out;
        }
    }
}
