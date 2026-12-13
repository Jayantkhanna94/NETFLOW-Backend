package com.netflow;

import com.sun.management.OperatingSystemMXBean;
import java.lang.management.ManagementFactory;
import java.net.*;
import java.time.LocalDateTime;
import java.util.*;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Queue;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Real CPU/RAM/network readings, traffic samples and the background producer/consumer threads. */
final class MetricsServices {
    private MetricsServices() { }

    // ===== LocalMetricsService (was LocalMetricsService.java) =====
    /** Reads real metrics from the Windows machine running the NetFlow Java backend. */
    static final class LocalMetricsService {
        private final OperatingSystemMXBean os = (OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
        private long previousRx = -1, previousTx = -1, previousAt = -1;
        private double rxMbps = -1, txMbps = -1;

        synchronized Map<String,Object> snapshot() {
            long total = os.getTotalMemorySize();
            long free = os.getFreeMemorySize();
            double cpu = os.getCpuLoad();
            if (cpu < 0) cpu = 0;
            List<String> addresses = new ArrayList<>();
            try {
                Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
                while (interfaces.hasMoreElements()) {
                    NetworkInterface ni = interfaces.nextElement();
                    if (!ni.isUp() || ni.isLoopback()) continue;
                    Enumeration<InetAddress> ips = ni.getInetAddresses();
                    while (ips.hasMoreElements()) {
                        InetAddress ip = ips.nextElement();
                        if (ip instanceof Inet4Address && !ip.isLoopbackAddress()) addresses.add(ip.getHostAddress());
                    }
                }
            } catch (Exception ignored) { }
            Map<String,Object> result = new LinkedHashMap<>();
            result.put("hostname", System.getenv().getOrDefault("COMPUTERNAME", "Local computer"));
            result.put("platform", System.getProperty("os.name"));
            result.put("cpuPercent", Math.round(cpu * 1000.0) / 10.0);
            result.put("memoryTotalBytes", total);
            result.put("memoryUsedBytes", Math.max(0, total - free));
            result.put("memoryPercent", total > 0 ? Math.round((total - free) * 1000.0 / total) / 10.0 : 0);
            result.put("ipAddresses", addresses);
            long[] counters = windowsNetworkCounters();
            if (counters != null) {
                long now = System.nanoTime();
                if (previousAt > 0 && now > previousAt && counters[0] >= previousRx && counters[1] >= previousTx) {
                    double seconds = (now - previousAt) / 1_000_000_000.0;
                    rxMbps = ((counters[0] - previousRx) * 8.0 / seconds) / 1_000_000.0;
                    txMbps = ((counters[1] - previousTx) * 8.0 / seconds) / 1_000_000.0;
                }
                previousRx = counters[0]; previousTx = counters[1]; previousAt = now;
            }
            result.put("downloadMbps", rxMbps < 0 ? null : Math.round(rxMbps * 100.0) / 100.0);
            result.put("uploadMbps", txMbps < 0 ? null : Math.round(txMbps * 100.0) / 100.0);
            result.put("networkCountersAvailable", counters != null);
            result.put("sampledAt", java.time.Instant.now().toString());
            result.put("source", "OperatingSystemMXBean (actual local host metrics)");
            return result;
        }

        private long[] windowsNetworkCounters() {
            if (!System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win")) return null;
            String script = "$s=Get-NetAdapterStatistics | Where-Object {$_.ReceivedBytes -ne $null}; $rx=($s | Measure-Object -Property ReceivedBytes -Sum).Sum; $tx=($s | Measure-Object -Property SentBytes -Sum).Sum; Write-Output ($rx.ToString() + ',' + $tx.ToString())";
            try {
                Process p = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).redirectErrorStream(true).start();
                if (!p.waitFor(4, java.util.concurrent.TimeUnit.SECONDS)) { p.destroyForcibly(); return null; }
                String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
                String[] parts = out.split(",");
                if (p.exitValue() != 0 || parts.length != 2) return null;
                return new long[]{Long.parseLong(parts[0].trim()), Long.parseLong(parts[1].trim())};
            } catch (Exception e) { return null; }
        }
    }

    // ===== TrafficService (was TrafficService.java) =====
    /** Persists measured traffic only. No random or synthetic bandwidth samples are generated. */
    static final class TrafficService {
        private final Repository repo;
        private final LocalMetricsService local = new LocalMetricsService();
        TrafficService(Repository repo) { this.repo = repo; }

        synchronized List<TrafficSample> record() {
            Map<String,Object> snapshot = local.snapshot();
            Object down = snapshot.get("downloadMbps"), up = snapshot.get("uploadMbps");
            if (!(down instanceof Number) || !(up instanceof Number)) return List.of();
            Set<String> localIps = new HashSet<>();
            Object ips = snapshot.get("ipAddresses");
            if (ips instanceof List<?> list) for (Object ip : list) localIps.add(String.valueOf(ip));
            Optional<Device> host = repo.devices().stream().filter(d -> localIps.contains(d.ip())).findFirst();
            if (host.isEmpty()) return List.of();
            TrafficSample sample = new TrafficSample(0, host.get().id(), ((Number)down).doubleValue(), ((Number)up).doubleValue(), LocalDateTime.now().withNano(0));
            repo.insertTraffic(List.of(sample));
            return List.of(sample);
        }

        List<TrafficSample> latest() { return repo.latestTraffic(); }
        List<TrafficSample> history(int deviceId, int limit) { return repo.trafficHistory(deviceId, limit); }
        List<double[]> topTalkers(int limit) { return repo.topTalkers(limit); }
        String spikeMessage(TrafficSample t, String deviceName) {
            return t.total() > 900 ? String.format("Measured traffic spike on %s: %.0f Mbps", deviceName, t.total()) : null;
        }
    }

    // ===== BoundedBuffer (was BoundedBuffer.java) =====
    /**
     * Thread-safe bounded queue built with synchronized + wait()/notifyAll() (the classic producer-consumer buffer).
     * put() waits while the buffer is full; take() waits while it is empty.
     */
    static final class BoundedBuffer<T> {
        private final Queue<T> queue = new LinkedList<>();
        private final int capacity;

        BoundedBuffer(int capacity) { this.capacity = capacity; }

        synchronized void put(T item) throws InterruptedException {
            while (queue.size() == capacity) {
                wait();                       // releases the lock and sleeps until notified
            }
            queue.add(item);
            notifyAll();                      // wake up waiting consumers
        }

        synchronized T take() throws InterruptedException {
            while (queue.isEmpty()) {
                wait();
            }
            T item = queue.remove();
            notifyAll();                      // wake up waiting producers
            return item;
        }

        synchronized int size() { return queue.size(); }
    }

    // ===== MonitorManager (was MonitorManager.java) =====
    /**
     * Background monitoring with two threads:
     *   producer  - periodically performs real ICMP checks and records available measured host traffic
     *   consumer  - takes messages from the buffer and stores them as notifications
     * Shows: Runnable, Thread, start, sleep, interrupt, join, daemon, priority, volatile, synchronized, wait/notify.
     */
    static final class MonitorManager {
        /** Counters touched by both threads: every access is synchronized. */
        static final class Stats {
            private int produced;
            private int consumed;
            synchronized void produced() { produced++; }
            synchronized void consumed() { consumed++; }
            synchronized String text() { return "produced=" + produced + ", consumed=" + consumed; }
        }

        private final Repository repo;
        private final NetworkService network;
        private final TrafficService traffic;
        private final BoundedBuffer<String> buffer = new BoundedBuffer<>(10);
        private final Stats stats = new Stats();

        private Thread producer;
        private Thread consumer;
        private volatile boolean running;       // volatile: other threads always see the latest value
        private volatile String lastError = "";

        MonitorManager(Repository repo, NetworkService network, TrafficService traffic) {
            this.repo = repo;
            this.network = network;
            this.traffic = traffic;
        }

        synchronized void start(int intervalSeconds) {
            if (running) throw new IllegalStateException("Monitoring is already running");
            running = true;
            lastError = "";
            producer = new Thread(() -> produce(intervalSeconds), "telemetry-producer");
            consumer = new Thread(this::consume, "alert-consumer");
            producer.setDaemon(true);           // daemon threads do not keep the JVM alive
            consumer.setDaemon(true);
            producer.setPriority(Thread.NORM_PRIORITY);
            consumer.setPriority(Thread.NORM_PRIORITY + 1);
            producer.start();
            consumer.start();
        }

        synchronized void stop() {
            if (!running) return;
            running = false;
            producer.interrupt();               // wakes a sleeping/waiting thread with InterruptedException
            consumer.interrupt();
            try {
                producer.join(2000);            // wait for the threads to finish
                consumer.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        boolean isRunning() { return running; }

        String status() {
            if (producer == null) return "Monitoring has not been started.";
            return (running ? "RUNNING" : "STOPPED") + " | " + stats.text() + " | queued=" + buffer.size()
                    + " | producer=" + producer.getState() + ", consumer=" + consumer.getState()
                    + (lastError.isEmpty() ? "" : " | last error: " + lastError);
        }

        private void produce(int intervalSeconds) {
            try {
                while (running && !Thread.currentThread().isInterrupted()) {
                    network.tick();
                    traffic.record();
                    stats.produced();
                    Thread.sleep(intervalSeconds * 1000L);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (RuntimeException e) {
                lastError = String.valueOf(e.getMessage());
                running = false;
            }
        }

        private void consume() {
            try {
                while (running || buffer.size() > 0) {
                    String msg = buffer.take();
                    repo.notify(msg);
                    stats.consumed();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (RuntimeException e) {
                lastError = String.valueOf(e.getMessage());
                running = false;
            }
        }
    }
}
