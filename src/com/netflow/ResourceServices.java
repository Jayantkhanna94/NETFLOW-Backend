package com.netflow;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.StreamTokenizer;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.IntSummaryStatistics;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Resource rules, CSV/report/file handling. */
final class ResourceServices {
    private ResourceServices() { }

    // ===== ResourceService (was ResourceService.java) =====
    static final class ResourceService {
        static final List<String> SLOTS = List.of("08:00 AM – 10:00 AM", "10:00 AM – 12:00 PM", "01:00 PM – 03:00 PM", "03:00 PM – 05:00 PM", "05:00 PM – 07:00 PM");
        private final Repository repo;

        ResourceService(Repository repo) { this.repo = repo; }

        Resource requireResource(int id) {
            return repo.findResource(id).orElseThrow(() -> new IllegalArgumentException("No resource with id " + id));
        }

        Booking requireBooking(int id) {
            return repo.findBooking(id).orElseThrow(() -> new IllegalArgumentException("No booking with id " + id));
        }

        List<Resource> allResources() { return repo.resources(); }

        Resource addResource(String name, String type, int capacity, String location) {
            if (capacity < 1) throw new IllegalArgumentException("Capacity must be at least 1");
            return repo.insert(new Resource(0, Validate.text(name, "Name", 60), Validate.text(type, "Type", 30),
                    capacity, Validate.text(location, "Location", 60)));
        }

        void deleteResource(int id) {
            requireResource(id);
            if (repo.countActiveBookings(id) > 0) {
                throw new IllegalStateException("Resource has active bookings. Cancel them first.");
            }
            repo.deleteResource(id);
        }

        List<String> freeSlots(int resourceId, LocalDate date) {
            return SLOTS.stream().filter(s -> !repo.isSlotTaken(resourceId, date, s)).toList();
        }

        int activeBookingsOn(int resourceId, LocalDate date) { return repo.countActiveBookings(resourceId, date); }

        /** Admin/faculty bookings are approved immediately; student bookings wait for approval. */
        Booking book(int resourceId, User user, LocalDate date, String slot, String purpose) {
            requireResource(resourceId);
            if (date.isBefore(LocalDate.now())) throw new IllegalArgumentException("Date cannot be in the past");
            if (!SLOTS.contains(slot)) throw new IllegalArgumentException("Unknown time slot");
            if (repo.isSlotTaken(resourceId, date, slot)) throw new IllegalStateException("That slot is already booked");
            BookingStatus status = user.role() == Role.STUDENT ? BookingStatus.PENDING : BookingStatus.APPROVED;
            return repo.insert(new Booking(0, resourceId, user.id(), date, slot,
                    Validate.text(purpose, "Purpose", 100), status));
        }

        Booking decide(int bookingId, boolean approve) {
            Booking b = requireBooking(bookingId);
            if (b.status() != BookingStatus.PENDING) throw new IllegalStateException("Only pending bookings can be decided");
            Booking updated = b.withStatus(approve ? BookingStatus.APPROVED : BookingStatus.REJECTED);
            repo.update(updated);
            return updated;
        }

        Booking cancel(int bookingId, User actor) {
            Booking b = requireBooking(bookingId);
            if (b.userId() != actor.id() && actor.role() != Role.ADMIN) {
                throw new IllegalStateException("You can only cancel your own bookings");
            }
            if (!b.active()) throw new IllegalStateException("Booking is already " + b.status());
            Booking updated = b.withStatus(BookingStatus.CANCELLED);
            repo.update(updated);
            return updated;
        }

        /** Two-dimensional array: rows = resources, columns = time slots. */
        String[][] availabilityGrid(LocalDate date) {
            List<Resource> all = repo.resources();
            String[][] grid = new String[all.size()][SLOTS.size() + 1];
            for (int row = 0; row < all.size(); row++) {
                grid[row][0] = all.get(row).name();
                for (int col = 0; col < SLOTS.size(); col++) {
                    grid[row][col + 1] = repo.isSlotTaken(all.get(row).id(), date, SLOTS.get(col)) ? "BOOKED" : "free";
                }
            }
            return grid;
        }

        List<Booking> forUser(int userId) { return repo.bookingsForUser(userId); }

        List<Booking> allBookings() { return repo.bookings(); }

        List<Booking> pending() { return repo.bookingsByStatus(BookingStatus.PENDING); }
    }

    // ===== ReportService (was ReportService.java) =====
    static final class ReportService {
        private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
        private final Repository repo;
        private final NetworkService network;
        private final Path dir;

        ReportService(Repository repo, NetworkService network, Path dir) {
            this.repo = repo;
            this.network = network;
            this.dir = dir;
        }

        Path exportDevices() {
            return exportAll("devices", "ID,Name,Type,IP,Location,Status,CPU%,Mem%,LatencyMs,PacketLoss%", repo.devices());
        }

        Path exportIncidents() {
            return exportAll("incidents", "ID,Title,Severity,Status,DeviceId,ReportedBy,Created,Resolved", repo.incidents());
        }

        /** Generic + interface: works for any list of Exportable objects (wildcard "? extends"). */
        private Path exportAll(String name, String header, List<? extends Exportable> items) {
            StringBuilder sb = new StringBuilder(header).append('\n');
            for (Exportable e : items) sb.append(e.csvLine());
            return write(name, "csv", sb.toString());
        }

        Path exportBookings() {
            StringBuilder sb = new StringBuilder("ID,ResourceId,UserId,Date,Slot,Purpose,Status\n");
            for (Booking b : repo.bookings()) {
                sb.append(row(b.id(), b.resourceId(), b.userId(), b.date(), b.slot(), b.purpose(), b.status()));
            }
            return write("bookings", "csv", sb.toString());
        }

        String summaryText() {
            NetworkSummary s = network.summary();
            long openInc = repo.countOpenIncidents();
            long pending = repo.bookingsByStatus(BookingStatus.PENDING).size();
            return "NETFLOW OPERATIONAL SUMMARY\n"
                    + "Generated: " + LocalDateTime.now().withNano(0) + "\n\n"
                    + "Devices: " + s.total() + " total, " + s.online() + " online, " + s.warning()
                    + " warning, " + s.offline() + " offline\n"
                    + String.format("Average CPU: %.1f%%  Memory: %.1f%%  Latency: %.1f ms  Packet loss: %.2f%%%n",
                            s.avgCpu(), s.avgMem(), s.avgLatency(), s.avgLoss())
                    + "Open incidents: " + openInc + "\n"
                    + "Pending bookings: " + pending + "\n"
                    + "Users: " + repo.countUsers() + "\n";
        }

        /** Stream API: filter / map / sorted / limit / distinct / groupingBy / partitioningBy / summaryStatistics. */
        List<String> analytics() {
            List<Device> devices = repo.devices();
            List<String> out = new ArrayList<>();

            Map<String, Double> cpuByLocation = devices.stream()
                    .filter(d -> d.status() != DeviceStatus.OFFLINE)
                    .collect(Collectors.groupingBy(Device::location, TreeMap::new, Collectors.averagingInt(Device::cpu)));
            out.add("Average CPU per location (groupingBy + averagingInt):");
            cpuByLocation.forEach((loc, avg) -> out.add(String.format("   %-16s %5.1f%%", loc, avg)));

            out.add("Top 3 busiest devices (sorted + limit):");
            devices.stream().sorted(Comparator.comparingInt(Device::cpu).reversed()).limit(3)
                    .forEach(d -> out.add("   " + d.name() + "  CPU " + d.cpu() + "%"));

            out.add("Device types in use (map + distinct + sorted + joining): " + devices.stream()
                    .map(d -> d.type().name()).distinct().sorted().collect(Collectors.joining(", ")));

            Map<Boolean, Long> split = devices.stream()
                    .collect(Collectors.partitioningBy(d -> d.status() == DeviceStatus.ONLINE, Collectors.counting()));
            out.add("Online vs not online (partitioningBy): " + split.get(true) + " / " + split.get(false));

            IntSummaryStatistics lat = devices.stream().filter(d -> d.status() != DeviceStatus.OFFLINE)
                    .mapToInt(Device::latencyMs).summaryStatistics();
            out.add("Latency ms (summaryStatistics): min " + lat.getMin() + ", max " + lat.getMax()
                    + String.format(", avg %.1f", lat.getAverage()));

            out.add("Any device above 90% CPU (anyMatch): " + devices.stream().anyMatch(d -> d.cpu() > 90));
            out.add("Incidents per severity (database GROUP BY): " + repo.openIncidentsBySeverity());
            return out;
        }

        Path saveSummary() { return write("summary", "txt", summaryText()); }

        private Path write(String base, String ext, String content) {
            try {
                Files.createDirectories(dir);
                Path p = dir.resolve(base + "-" + LocalDateTime.now().format(STAMP) + "." + ext);
                Files.writeString(p, content, StandardCharsets.UTF_8);
                return p;
            } catch (IOException e) {
                throw new UncheckedIOException("Could not write report: " + e.getMessage(), e);
            }
        }

        private static String row(Object... cells) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < cells.length; i++) {
                if (i > 0) sb.append(',');
                sb.append(csv(String.valueOf(cells[i])));
            }
            return sb.append('\n').toString();
        }

        /** Quotes for CSV and neutralises spreadsheet formula injection. */
        private static String csv(String v) {
            if (!v.isEmpty() && "=+-@".indexOf(v.charAt(0)) >= 0 && !v.matches("-?\\d+(\\.\\d+)?")) v = "'" + v;
            if (v.contains(",") || v.contains("\"") || v.contains("\n")) return "\"" + v.replace("\"", "\"\"") + "\"";
            return v;
        }
    }

    // ===== FileService (was FileService.java) =====
    /** File handling: byte streams, character streams, StreamTokenizer, CSV import with validation. */
    static final class FileService {
        /** Result of a CSV import: how many rows were saved and why the other rows were rejected. */
        record ImportResult(int added, List<String> errors) { }

        private final DeviceService devices;
        private final IncidentService incidents;
        private final Repository repo;

        FileService(DeviceService devices, IncidentService incidents, Repository repo) {
            this.devices = devices;
            this.incidents = incidents;
            this.repo = repo;
        }

        // ------------------------------------------------------------------ byte streams

        /** Copies any file byte by byte (FileInputStream -> FileOutputStream). Returns the backup path. */
        Path backup(Path source) throws ImportException {
            if (!Files.isRegularFile(source)) throw new ImportException("File not found: " + source);
            Path target = Path.of(source + ".bak");
            byte[] buffer = new byte[4096];
            long total = 0;
            try (InputStream in = new BufferedInputStream(new FileInputStream(source.toFile()));
                 OutputStream out = new BufferedOutputStream(new FileOutputStream(target.toFile()))) {
                int n;
                while ((n = in.read(buffer)) != -1) {
                    out.write(buffer, 0, n);
                    total += n;
                }
            } catch (IOException e) {
                throw new ImportException("Backup failed: " + e.getMessage(), e);
            }
            return target;
        }

        // ------------------------------------------------------------------ character streams

        /** Copies a text file line by line (FileReader -> BufferedReader, FileWriter -> BufferedWriter), upper-casing nothing. */
        int copyText(Path source, Path target) throws ImportException {
            if (!Files.isRegularFile(source)) throw new ImportException("File not found: " + source);
            int lines = 0;
            try (BufferedReader in = new BufferedReader(new FileReader(source.toFile(), StandardCharsets.UTF_8));
                 BufferedWriter out = new BufferedWriter(new FileWriter(target.toFile(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    out.write(line);
                    out.newLine();
                    lines++;
                }
            } catch (IOException e) {
                throw new ImportException("Copy failed: " + e.getMessage(), e);
            }
            return lines;
        }

        // ------------------------------------------------------------------ CSV import

        /** Expected columns: name,type,ip,location . Bad rows are reported, good rows are saved. */
        ImportResult importDevices(Path csv) throws ImportException {
            if (!Files.isRegularFile(csv)) throw new ImportException("File not found: " + csv);
            int added = 0;
            List<String> errors = new ArrayList<>();
            Set<String> seenIps = new HashSet<>();            // HashSet.add() returns false for a duplicate
            try (BufferedReader in = new BufferedReader(new FileReader(csv.toFile(), StandardCharsets.UTF_8))) {
                String header = in.readLine();
                if (header == null) throw new ImportException("The file is empty");
                int lineNo = 1;
                String line;
                while ((line = in.readLine()) != null) {
                    lineNo++;
                    if (line.isBlank()) continue;
                    try {
                        List<String> c = splitCsv(line);
                        if (c.size() != 4) throw new IllegalArgumentException("expected 4 columns but found " + c.size());
                        DeviceType type = DeviceType.valueOf(c.get(1).strip().toUpperCase());
                        if (!seenIps.add(c.get(2))) throw new IllegalArgumentException("IP " + c.get(2) + " appears twice in this file");
                        devices.add(c.get(0), type, c.get(2), c.get(3));
                        added++;
                    } catch (IllegalArgumentException | IllegalStateException e) {   // multi-catch: bad enum, bad IP, duplicate IP
                        errors.add("line " + lineNo + ": " + e.getMessage());
                    }
                }
            } catch (IOException e) {
                throw new ImportException("Could not read " + csv + ": " + e.getMessage(), e);
            }
            return new ImportResult(added, errors);
        }

        /** Small CSV parser: handles commas inside "quoted, values" and doubled quotes. */
        static List<String> splitCsv(String line) {
            List<String> cells = new ArrayList<>();
            StringBuilder cell = new StringBuilder();
            boolean quoted = false;
            for (int i = 0; i < line.length(); i++) {
                char ch = line.charAt(i);
                if (quoted) {
                    if (ch == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cell.append('"'); i++; }
                    else if (ch == '"') quoted = false;
                    else cell.append(ch);
                } else if (ch == '"') {
                    quoted = true;
                } else if (ch == ',') {
                    cells.add(cell.toString().strip());
                    cell.setLength(0);
                } else {
                    cell.append(ch);
                }
            }
            cells.add(cell.toString().strip());
            return cells;
        }

        // ------------------------------------------------------------------ StreamTokenizer

        /**
         * Runs a small script with StreamTokenizer. One command per line, '#' starts a comment:
         *   STATUS 3 OFFLINE
         *   INCIDENT "Cable cut in lab" HIGH 3
         *   NOTIFY "Maintenance tonight"
         */
        List<String> runScript(Path script, User actor) throws ImportException {
            if (!Files.isRegularFile(script)) throw new ImportException("File not found: " + script);
            List<String> log = new ArrayList<>();
            try (BufferedReader reader = Files.newBufferedReader(script, StandardCharsets.UTF_8)) {
                StreamTokenizer st = new StreamTokenizer(reader);
                st.eolIsSignificant(true);
                st.commentChar('#');
                st.quoteChar('"');
                List<Object> tokens = new ArrayList<>();
                int lineNo = 1;
                while (true) {
                    int t = st.nextToken();
                    if (t == StreamTokenizer.TT_EOL || t == StreamTokenizer.TT_EOF) {
                        if (!tokens.isEmpty()) log.add("line " + lineNo + ": " + execute(tokens, actor));
                        tokens.clear();
                        if (t == StreamTokenizer.TT_EOF) break;
                        lineNo++;
                    } else if (t == StreamTokenizer.TT_NUMBER) {
                        tokens.add((int) st.nval);                 // numbers arrive as double
                    } else {
                        tokens.add(st.sval);                       // words and "quoted strings"
                    }
                }
            } catch (IOException e) {
                throw new ImportException("Could not read " + script + ": " + e.getMessage(), e);
            }
            return log;
        }

        private String execute(List<Object> t, User actor) {
            try {
                String cmd = String.valueOf(t.get(0)).toUpperCase();
                switch (cmd) {
                    case "STATUS" -> {
                        Device d = devices.require((Integer) t.get(1));
                        DeviceStatus s = DeviceStatus.valueOf(String.valueOf(t.get(2)).toUpperCase());
                        repo.update(d.withStatus(s));
                        return "device " + d.name() + " -> " + s;
                    }
                    case "INCIDENT" -> {
                        Severity sev = Severity.valueOf(String.valueOf(t.get(2)).toUpperCase());
                        Incident i = incidents.report(String.valueOf(t.get(1)), sev, (Integer) t.get(3), actor.id());
                        return "incident #" + i.id() + " created";
                    }
                    case "NOTIFY" -> {
                        repo.notify(String.valueOf(t.get(1)));
                        return "notification stored";
                    }
                    default -> { return "ERROR unknown command " + cmd; }
                }
            } catch (IndexOutOfBoundsException | ClassCastException e) {
                return "ERROR wrong arguments for " + t.get(0);
            } catch (IllegalArgumentException e) {
                return "ERROR " + e.getMessage();
            }
        }
    }
}
