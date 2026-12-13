package com.netflow;

import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import static com.netflow.Console.r;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Menu-driven terminal front end. Mirrors the pages of the NetFlow React app. */
final class App {
    record Item(String label, Set<Role> roles, Runnable action) { }

    private static final Set<Role> ALL = EnumSet.allOf(Role.class);
    private static final Set<Role> STAFF = EnumSet.of(Role.ADMIN, Role.FACULTY);
    private static final Set<Role> ADMIN = EnumSet.of(Role.ADMIN);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final int MAX_LOGIN_FAILURES = 5;

    private final Repository repo;
    private final AuthService auth;
    private final DeviceService devices;
    private final NetworkService network;
    private final ResourceService resources;
    private final IncidentService incidents;
    private final UserService users;
    private final ReportService reports;
    private final TrafficService traffic;
    private final MonitorManager monitor;
    private final FileService files;
    private final Deque<String> history = new ArrayDeque<>();     // newest first, max 10

    private int meId = 0;
    private int failedLogins = 0;

    App(Repository repo) {
        this.repo = repo;
        this.auth = new AuthService(repo);
        this.devices = new DeviceService(repo);
        this.network = new NetworkService(repo);
        this.resources = new ResourceService(repo);
        this.incidents = new IncidentService(repo);
        this.users = new UserService(repo, auth);
        this.reports = new ReportService(repo, network, Path.of("reports"));
        this.traffic = new TrafficService(repo);
        this.monitor = new MonitorManager(repo, network, traffic);
        this.files = new FileService(devices, incidents, repo);
    }

    // =================================================================== lifecycle

    void run() {
        Console.banner();
        try {
            boolean running = true;
            while (running) {
                running = meId == 0 ? authMenu() : mainMenu();
            }
        } catch (NoSuchElementException e) {
            System.out.println("\nInput closed. Exiting.");
        } finally {
            monitor.stop();                       // stop the background threads cleanly
        }
    }

    private boolean authMenu() {
        System.out.println("\n  1) Login\n  2) Sign up\n  0) Exit");
        int c = Console.askInt("Choose", 0, 2);
        switch (c) {
            case 1 -> guard(this::login);
            case 2 -> guard(this::signup);
            default -> {
                System.out.println("Goodbye.");
                return false;
            }
        }
        if (failedLogins >= MAX_LOGIN_FAILURES) {
            Console.error("Too many failed login attempts. Exiting.");
            return false;
        }
        return true;
    }

    private void login() {
        Console.title("Login");
        String email = Console.ask("Email");
        String password = Console.askPassword("Password");
        Optional<User> user = auth.login(email, password);
        if (user.isPresent()) {
            failedLogins = 0;
            meId = user.get().id();
            Console.success("Welcome back, " + user.get().name() + "!");
        } else {
            failedLogins++;
            Console.error("Invalid email or password.");
        }
    }

    private void signup() {
        Console.title("Sign up (student account)");
        String name = Console.ask("Full name");
        String email = Console.ask("Email");
        String pw = Console.askPassword("Password");
        String pw2 = Console.askPassword("Confirm password");
        if (!pw.equals(pw2)) throw new IllegalArgumentException("Passwords do not match");
        User u = auth.signup(name, email, pw, Role.STUDENT);
        meId = u.id();
        Console.success("Account created. You are logged in as " + u.name() + ".");
    }

    private boolean mainMenu() {
        List<Item> items = List.of(
                new Item("Dashboard", ALL, this::dashboard),
                new Item("Devices", STAFF, this::devicesMenu),
                new Item("Network monitoring", STAFF, this::networkMenu),
                new Item("Resources", ALL, this::resourcesMenu),
                new Item("Bookings", ALL, this::bookingsMenu),
                new Item("Incidents", STAFF, this::incidentsMenu),
                new Item("Reports", STAFF, this::reportsMenu),
                new Item("Users", ADMIN, this::usersMenu),
                new Item("Settings", ADMIN, this::settingsMenu),
                new Item("Profile", ALL, this::profileMenu),
                new Item("Notifications", ALL, this::notificationsMenu));
        runMenu("MAIN MENU - " + me().name() + " [" + me().role() + "]", "Logout", items);
        meId = 0;
        Console.info("Logged out.");
        return true;
    }

    private void runMenu(String title, String backLabel, List<Item> all) {
        List<Item> items = all.stream().filter(i -> i.roles().contains(me().role())).toList();
        while (true) {
            Console.title(title);
            for (int i = 0; i < items.size(); i++) System.out.printf("  %2d) %s%n", i + 1, items.get(i).label());
            System.out.printf("   0) %s%n", backLabel);
            int c = Console.askInt("Choose", 0, items.size());
            if (c == 0) return;
            remember(title.split(" \\(| -")[0] + " > " + items.get(c - 1).label());
            guard(items.get(c - 1).action());
        }
    }

    /** Keeps the last 10 menu choices in a Deque (push to the front, drop from the back). */
    private void remember(String entry) {
        history.addFirst(java.time.LocalTime.now().withNano(0) + "  " + entry);
        while (history.size() > 10) history.removeLast();
    }

    /** Runs an action and reports validation / database errors instead of crashing. */
    private void guard(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException | IllegalStateException | UncheckedIOException | DbException e) {
            Console.error(e.getMessage());
        }
    }

    private User me() {
        return repo.findUser(meId)
                .orElseThrow(() -> new IllegalStateException("Session expired"));
    }

    // =================================================================== dashboard

    private void dashboard() {
        NetworkSummary s = network.summary();
        Console.title("Dashboard");
        Console.info("Devices: " + s.total() + " total | " + s.online() + " online | "
                + s.warning() + " warning | " + s.offline() + " offline");
        Console.info("CPU     " + Console.bar(s.avgCpu()));
        Console.info("Memory  " + Console.bar(s.avgMem()));
        Console.info(String.format("Avg latency: %.1f ms | Avg packet loss: %.2f%%", s.avgLatency(), s.avgLoss()));
        long pending = resources.pending().size();
        Console.info("Pending bookings: " + pending + " | Notifications: " + repo.countNotifications());
        Console.info("Background monitoring: " + (monitor.isRunning() ? "RUNNING" : "stopped"));
        if (STAFF.contains(me().role())) {
            Console.info("Open incidents by severity: " + incidents.openBySeverity());
            Console.info("\nRecent incidents:");
            printIncidents(incidents.all().stream().limit(5).toList());
        }
    }

    // =================================================================== devices

    private void devicesMenu() {
        runMenu("DEVICES", "Back", List.of(
                new Item("List all devices", STAFF, () -> printDevices(devices.all())),
                new Item("Search / filter devices", STAFF, this::searchDevices),
                new Item("View device details", STAFF, this::deviceDetails),
                new Item("Add device", ADMIN, this::addDevice),
                new Item("Edit device", ADMIN, this::editDevice),
                new Item("Delete device", ADMIN, this::deleteDevice),
                new Item("Device health scores (inheritance + polymorphism)", STAFF, this::healthScores),
                new Item("Devices per location (TreeMap / TreeSet)", STAFF, this::perLocation),
                new Item("List devices sorted by name (Comparable)", STAFF, this::sortedByName),
                new Item("Export devices to CSV", STAFF, () -> Console.success("Saved " + reports.exportDevices()))));
    }

    private void healthScores() {
        Console.info("Each device type is a different subclass of DeviceProfile with its own formula (worst first):");
        devices.all().stream().map(DeviceProfile::of)
                .sorted(Comparator.comparingInt(DeviceProfile::healthScore))
                .forEach(p -> Console.info("  " + p.summary()));
    }

    private void perLocation() {
        Console.info("Devices per location (TreeMap, sorted by name):");
        devices.countByLocation().forEach((loc, n) -> Console.info(String.format("  %-16s %d", loc, n)));
        Console.info("Distinct locations (TreeSet): " + devices.locations());
        Console.info("Device types in use (LinkedHashSet): " + devices.typesInUse());
    }

    private void sortedByName() {
        printDevices(devices.sortedByName());
        Console.info("Highest CPU (Collections.max): " + devices.busiest().map(d -> d.name() + " " + d.cpu() + "%").orElse("-"));
    }

    private void printDevices(List<Device> list) {
        Console.table(List.of("ID", "Name", "Type", "IP", "Location", "Status", "CPU%", "Mem%", "Lat(ms)", "Loss%"),
                list.stream().map(d -> r(d.id(), d.name(), d.type(), d.ip(), d.location(), d.status(),
                        d.cpu(), d.mem(), d.latencyMs(), d.packetLoss())).toList());
    }

    private void searchDevices() {
        String q = Console.ask("Search text for name/IP/location (Enter to skip)");
        String st = Console.ask("Status filter: ONLINE / WARNING / OFFLINE (Enter for any)").toUpperCase();
        DeviceStatus status = null;
        if (!st.isEmpty()) {
            try {
                status = DeviceStatus.valueOf(st);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown status: " + st);
            }
        }
        printDevices(devices.search(q, status));
    }

    private void deviceDetails() {
        Device d = devices.require(Console.askInt("Device id", 1, Integer.MAX_VALUE));
        Console.info("Name: " + d.name() + "\nType: " + d.type() + "\nIP: " + d.ip() + "\nLocation: " + d.location()
                + "\nStatus: " + d.status());
        Console.info("CPU    " + Console.bar(d.cpu()) + "\nMemory " + Console.bar(d.mem())
                + "\nLatency: " + d.latencyMs() + " ms | Packet loss: " + d.packetLoss() + "%");
        List<Incident> related = incidents.all().stream().filter(i -> i.deviceId() == d.id()).toList();
        Console.info("Related incidents: " + related.size());
        printIncidents(related);
    }

    private void addDevice() {
        String name = Console.ask("Device name");
        DeviceType type = Console.askEnum("Type", DeviceType.class, null);
        String ip = Console.ask("IP address");
        String loc = Console.ask("Location");
        Device d = devices.add(name, type, ip, loc);
        Console.success("Added device #" + d.id() + " (" + d.name() + ")");
    }

    private void editDevice() {
        Device d = devices.require(Console.askInt("Device id to edit", 1, Integer.MAX_VALUE));
        Console.info("Press Enter to keep the current value.");
        String name = Console.askKeep("Name", d.name());
        DeviceType type = Console.askEnum("Type", DeviceType.class, d.type());
        String ip = Console.askKeep("IP", d.ip());
        String loc = Console.askKeep("Location", d.location());
        DeviceStatus st = Console.askEnum("Status", DeviceStatus.class, d.status());
        devices.update(d, name, type, ip, loc, st);
        Console.success("Device updated");
    }

    private void deleteDevice() {
        Device d = devices.require(Console.askInt("Device id to delete", 1, Integer.MAX_VALUE));
        if (Console.confirm("Delete " + d.name() + "?")) {
            devices.delete(d.id());
            Console.success("Device deleted");
        }
    }

    // =================================================================== network

    private void networkMenu() {
        runMenu("NETWORK MONITORING", "Back", List.of(
                new Item("Live telemetry (simulated refresh)", STAFF, this::liveTelemetry),
                new Item("Campus topology", STAFF, () -> network.topology().forEach(Console::info)),
                new Item("Latency & packet-loss snapshot", STAFF, this::latencySnapshot),
                new Item("Traffic: current throughput per device", STAFF, this::currentTraffic),
                new Item("Traffic: record a new sample now", STAFF, this::recordTraffic),
                new Item("Traffic: top talkers", STAFF, this::topTalkers),
                new Item("Traffic: history of one device", STAFF, this::trafficHistory),
                new Item("Background monitoring: START (2 threads)", STAFF, this::startMonitoring),
                new Item("Background monitoring: STOP", STAFF, this::stopMonitoring),
                new Item("Background monitoring: status", STAFF, () -> Console.info(monitor.status())),
                new Item("Recent alerts", STAFF, () -> {
                    List<String> n = repo.latestNotifications(10);
                    if (n.isEmpty()) Console.info("  (no alerts)");
                    n.forEach(Console::info);
                })));
    }

    private void liveTelemetry() {
        int n = Console.askInt("Number of refreshes (1-30)", 1, 30);
        int wait = repo.settings().refreshSeconds();
        for (int i = 1; i <= n; i++) {
            network.tick();
            Console.title("Telemetry refresh " + i + "/" + n);
            printDevices(devices.all());
            NetworkSummary s = network.summary();
            Console.info("CPU " + Console.bar(s.avgCpu()) + "   Mem " + Console.bar(s.avgMem()));
            if (i < n) {
                try {
                    Thread.sleep(wait * 1000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    // ----- traffic

    private void currentTraffic() {
        Console.table(List.of("Device", "In (Mbps)", "Out (Mbps)", "Total", "Sampled at"),
                traffic.latest().stream().map(t -> r(deviceName(t.deviceId()), t.mbpsIn(), t.mbpsOut(),
                        String.format("%.1f", t.total()), t.sampledAt().toString().replace('T', ' '))).toList());
    }

    private void recordTraffic() {
        List<TrafficSample> fresh = traffic.record();
        for (TrafficSample t : fresh) {
            String spike = traffic.spikeMessage(t, deviceName(t.deviceId()));
            if (spike != null) repo.notify(spike);
        }
        Console.success("Recorded " + fresh.size() + " samples (offline devices have no traffic)");
        currentTraffic();
    }

    private void topTalkers() {
        Console.info("Average traffic over all samples (SQL GROUP BY, busiest first):");
        Console.table(List.of("Device", "Avg in (Mbps)", "Avg out (Mbps)", "Avg total"),
                traffic.topTalkers(5).stream().map(a -> r(deviceName((int) a[0]), String.format("%.1f", a[1]),
                        String.format("%.1f", a[2]), String.format("%.1f", a[1] + a[2]))).toList());
    }

    private void trafficHistory() {
        Device d = devices.require(Console.askInt("Device id", 1, Integer.MAX_VALUE));
        Console.info("Last 10 samples of " + d.name() + ":");
        Console.table(List.of("Time", "In (Mbps)", "Out (Mbps)"),
                traffic.history(d.id(), 10).stream().map(t -> r(t.sampledAt().toString().replace('T', ' '),
                        t.mbpsIn(), t.mbpsOut())).toList());
    }

    // ----- background threads

    private void startMonitoring() {
        monitor.start(repo.settings().refreshSeconds());
        Console.success("Started 2 threads (telemetry-producer, alert-consumer). Check 'status' and 'Recent alerts' after a few seconds.");
    }

    private void stopMonitoring() {
        if (!monitor.isRunning()) throw new IllegalStateException("Monitoring is not running");
        monitor.stop();
        Console.success("Monitoring stopped. " + monitor.status());
    }

    private void latencySnapshot() {
        Console.table(List.of("Device", "IP", "Status", "Latency(ms)", "Packet loss%"),
                devices.all().stream().map(d -> r(d.name(), d.ip(), d.status(), d.latencyMs(), d.packetLoss())).toList());
    }

    // =================================================================== resources

    private void resourcesMenu() {
        runMenu("RESOURCES", "Back", List.of(
                new Item("List resources (today's usage)", ALL, this::listResources),
                new Item("Check availability for a date", ALL, this::availability),
                new Item("Availability grid for a date (2D array)", ALL, this::availabilityGrid),
                new Item("Add resource", ADMIN, this::addResource),
                new Item("Delete resource", ADMIN, this::deleteResource)));
    }

    private void listResources() {
        LocalDate today = LocalDate.now();
        Console.table(List.of("ID", "Name", "Type", "Capacity", "Location", "Booked today"),
                resources.allResources().stream().map(x -> r(x.id(), x.name(), x.type(), x.capacity(), x.location(),
                        resources.activeBookingsOn(x.id(), today) + "/" + ResourceService.SLOTS.size())).toList());
    }

    private void availability() {
        Resource res = resources.requireResource(Console.askInt("Resource id", 1, Integer.MAX_VALUE));
        LocalDate date = Console.askDate("Date");
        Console.info(res.name() + " on " + date + " - free slots: " + resources.freeSlots(res.id(), date));
    }

    private void availabilityGrid() {
        String[][] grid = resources.availabilityGrid(Console.askDate("Date"));
        List<String> headers = new ArrayList<>();
        headers.add("Resource");
        headers.addAll(ResourceService.SLOTS);
        List<List<String>> rows = new ArrayList<>();
        for (String[] row : grid) rows.add(Arrays.asList(row));
        Console.table(headers, rows);
    }

    private void addResource() {
        String name = Console.ask("Name");
        String type = Console.ask("Type (Lab / Hall / Auditorium / Meeting Room ...)");
        int cap = Console.askInt("Capacity", 1, 100000);
        String loc = Console.ask("Location");
        Resource res = resources.addResource(name, type, cap, loc);
        Console.success("Added resource #" + res.id());
    }

    private void deleteResource() {
        Resource res = resources.requireResource(Console.askInt("Resource id to delete", 1, Integer.MAX_VALUE));
        if (Console.confirm("Delete " + res.name() + "?")) {
            resources.deleteResource(res.id());
            Console.success("Resource deleted");
        }
    }

    // =================================================================== bookings

    private void bookingsMenu() {
        runMenu("BOOKINGS", "Back", List.of(
                new Item("New booking", ALL, this::newBooking),
                new Item("My bookings", ALL, () -> printBookings(resources.forUser(meId))),
                new Item("All bookings", STAFF, () -> printBookings(resources.allBookings())),
                new Item("Pending approvals", STAFF, () -> printBookings(resources.pending())),
                new Item("Approve / reject a booking", STAFF, this::decideBooking),
                new Item("Cancel a booking", ALL, this::cancelBooking),
                new Item("Export bookings to CSV", STAFF, () -> Console.success("Saved " + reports.exportBookings()))));
    }

    private void newBooking() {
        listResources();
        Resource res = resources.requireResource(Console.askInt("Resource id", 1, Integer.MAX_VALUE));
        LocalDate date = Console.askDate("Date");
        List<String> free = resources.freeSlots(res.id(), date);
        if (free.isEmpty()) throw new IllegalStateException("No free slots on " + date);
        for (int i = 0; i < free.size(); i++) Console.info("  " + (i + 1) + ") " + free.get(i));
        String slot = free.get(Console.askInt("Slot", 1, free.size()) - 1);
        String purpose = Console.ask("Purpose");
        Booking b = resources.book(res.id(), me(), date, slot, purpose);
        Console.success("Booking #" + b.id() + " created - status " + b.status());
    }

    private void printBookings(List<Booking> list) {
        Console.table(List.of("ID", "Resource", "User", "Date", "Slot", "Purpose", "Status"),
                list.stream().map(b -> r(b.id(), resourceName(b.resourceId()), userName(b.userId()),
                        b.date(), b.slot(), b.purpose(), b.status())).toList());
    }

    private void decideBooking() {
        Booking b = resources.requireBooking(Console.askInt("Booking id", 1, Integer.MAX_VALUE));
        Console.info("Booking #" + b.id() + ": " + resourceName(b.resourceId()) + " on " + b.date() + " " + b.slot()
                + " (" + b.status() + ")");
        boolean approve = Console.confirm("Approve? (n = reject)");
        Console.success("Booking is now " + resources.decide(b.id(), approve).status());
    }

    private void cancelBooking() {
        Booking b = resources.requireBooking(Console.askInt("Booking id to cancel", 1, Integer.MAX_VALUE));
        if (Console.confirm("Cancel booking #" + b.id() + "?")) {
            resources.cancel(b.id(), me());
            Console.success("Booking cancelled");
        }
    }

    // =================================================================== incidents

    private void incidentsMenu() {
        runMenu("INCIDENTS", "Back", List.of(
                new Item("List incidents (most severe first)", STAFF, () -> printIncidents(incidents.all())),
                new Item("Filter by severity", STAFF, () -> printIncidents(
                        incidents.bySeverity(Console.askEnum("Severity", Severity.class, null)))),
                new Item("Triage queue (PriorityQueue)", STAFF, () -> printIncidents(incidents.triageOrder())),
                new Item("Report new incident", STAFF, this::reportIncident),
                new Item("Update status / resolve", ADMIN, this::updateIncident),
                new Item("Export incidents to CSV", STAFF, () -> Console.success("Saved " + reports.exportIncidents()))));
    }

    private void printIncidents(List<Incident> list) {
        Console.table(List.of("ID", "Title", "Severity", "Status", "Device", "Reported", "Created"),
                list.stream().map(i -> r(i.id(), i.title(), i.severity(), i.status(), deviceName(i.deviceId()),
                        userName(i.reportedBy()), i.createdAt().format(TS))).toList());
    }

    private void reportIncident() {
        String title = Console.ask("Title");
        Severity sev = Console.askEnum("Severity", Severity.class, null);
        int dev = Console.askInt("Related device id (0 for none)", 0, Integer.MAX_VALUE);
        Incident i = incidents.report(title, sev, dev, meId);
        Console.success("Incident #" + i.id() + " reported");
    }

    private void updateIncident() {
        int id = Console.askInt("Incident id", 1, Integer.MAX_VALUE);
        IncidentStatus st = Console.askEnum("New status", IncidentStatus.class, null);
        incidents.setStatus(id, st);
        Console.success("Incident #" + id + " is now " + st);
    }

    // =================================================================== reports

    private void reportsMenu() {
        runMenu("REPORTS (files go to ./reports)", "Back", List.of(
                new Item("Show operational summary", STAFF, () -> Console.info(reports.summaryText())),
                new Item("Save operational summary (.txt)", STAFF, () -> Console.success("Saved " + reports.saveSummary())),
                new Item("Export devices (.csv)", STAFF, () -> Console.success("Saved " + reports.exportDevices())),
                new Item("Export incidents (.csv)", STAFF, () -> Console.success("Saved " + reports.exportIncidents())),
                new Item("Export bookings (.csv)", STAFF, () -> Console.success("Saved " + reports.exportBookings())),
                new Item("Stream analytics", STAFF, () -> reports.analytics().forEach(Console::info)),
                new Item("Import devices from CSV file", ADMIN, this::importCsv),
                new Item("Backup a file (byte streams)", STAFF, this::backupFile),
                new Item("Copy a text file (character streams)", STAFF, this::copyTextFile),
                new Item("Run a script file (StreamTokenizer)", ADMIN, this::runScript)));
    }

    // ----- file handling (checked ImportException is caught here)

    private void importCsv() {
        String path = Console.ask("CSV file (columns name,type,ip,location) e.g. samples/devices.csv");
        try {
            FileService.ImportResult res = files.importDevices(Path.of(path));
            Console.success("Imported " + res.added() + " device(s), rejected " + res.errors().size());
            res.errors().forEach(e -> Console.error(e));
        } catch (ImportException e) {
            Console.error("Import failed: " + e.getMessage());
        }
    }

    private void backupFile() {
        try {
            Console.success("Backup written to " + files.backup(Path.of(Console.ask("File to back up"))));
        } catch (ImportException e) {
            Console.error(e.getMessage());
        }
    }

    private void copyTextFile() {
        Path src = Path.of(Console.ask("Text file to copy"));
        try {
            int lines = files.copyText(src, Path.of(src + ".copy"));
            Console.success("Copied " + lines + " line(s) to " + src + ".copy");
        } catch (ImportException e) {
            Console.error(e.getMessage());
        }
    }

    private void runScript() {
        String path = Console.ask("Script file e.g. samples/script.txt");
        try {
            files.runScript(Path.of(path), me()).forEach(Console::info);
        } catch (ImportException e) {
            Console.error(e.getMessage());
        }
    }

    // =================================================================== users

    private void usersMenu() {
        runMenu("USERS", "Back", List.of(
                new Item("List users", ADMIN, this::listUsers),
                new Item("Add user", ADMIN, this::addUser),
                new Item("Change role", ADMIN, this::changeRole),
                new Item("Enable / disable account", ADMIN, this::toggleUser),
                new Item("Reset password", ADMIN, this::resetPassword),
                new Item("Delete user", ADMIN, this::deleteUser)));
    }

    private void listUsers() {
        Console.table(List.of("ID", "Name", "Email", "Role", "Active"),
                users.all().stream().map(u -> r(u.id(), u.name(), u.email(), u.role(), u.active() ? "yes" : "no")).toList());
    }

    private void addUser() {
        String name = Console.ask("Full name");
        String email = Console.ask("Email");
        Role role = Console.askEnum("Role", Role.class, Role.STUDENT);
        String pw = Console.askPassword("Initial password");
        User u = users.add(name, email, pw, role);
        Console.success("Created user #" + u.id());
    }

    private void changeRole() {
        User u = users.require(Console.askInt("User id", 1, Integer.MAX_VALUE));
        Role role = Console.askEnum("New role", Role.class, u.role());
        users.setRole(u.id(), role);
        Console.success(u.name() + " is now " + role);
    }

    private void toggleUser() {
        User u = users.require(Console.askInt("User id", 1, Integer.MAX_VALUE));
        User updated = users.setActive(u.id(), !u.active(), me());
        Console.success(updated.name() + " is now " + (updated.active() ? "enabled" : "disabled"));
    }

    private void resetPassword() {
        User u = users.require(Console.askInt("User id", 1, Integer.MAX_VALUE));
        users.resetPassword(u.id(), Console.askPassword("New password for " + u.name()));
        Console.success("Password reset");
    }

    private void deleteUser() {
        User u = users.require(Console.askInt("User id to delete", 1, Integer.MAX_VALUE));
        if (Console.confirm("Delete " + u.name() + "?")) {
            users.delete(u.id(), me());
            Console.success("User deleted");
        }
    }

    // =================================================================== settings

    private void settingsMenu() {
        runMenu("SETTINGS", "Back", List.of(
                new Item("Show settings", ADMIN, this::showSettings),
                new Item("Set telemetry refresh interval", ADMIN, () -> {
                    Settings s = repo.settings();
                    repo.saveSettings(new Settings(Console.askInt("Seconds (1-60)", 1, 60),
                            s.notifyOffline(), s.notifyCritical(), s.minPasswordLen()));
                    showSettings();
                }),
                new Item("Toggle offline-device alerts", ADMIN, () -> {
                    Settings s = repo.settings();
                    repo.saveSettings(new Settings(s.refreshSeconds(), !s.notifyOffline(), s.notifyCritical(), s.minPasswordLen()));
                    showSettings();
                }),
                new Item("Toggle critical-incident alerts", ADMIN, () -> {
                    Settings s = repo.settings();
                    repo.saveSettings(new Settings(s.refreshSeconds(), s.notifyOffline(), !s.notifyCritical(), s.minPasswordLen()));
                    showSettings();
                }),
                new Item("Set minimum password length", ADMIN, () -> {
                    Settings s = repo.settings();
                    repo.saveSettings(new Settings(s.refreshSeconds(), s.notifyOffline(), s.notifyCritical(),
                            Console.askInt("Length (6-64)", 6, 64)));
                    showSettings();
                })));
    }

    private void showSettings() {
        Settings s = repo.settings();
        Console.info("Refresh interval: " + s.refreshSeconds() + "s\nOffline alerts: " + s.notifyOffline()
                + "\nCritical-incident alerts: " + s.notifyCritical() + "\nMin password length: " + s.minPasswordLen());
    }

    // =================================================================== profile / notifications

    private void profileMenu() {
        runMenu("PROFILE", "Back", List.of(
                new Item("View profile", ALL, () -> {
                    User u = me();
                    Console.info("Name: " + u.name() + "\nEmail: " + u.email() + "\nRole: " + u.role());
                }),
                new Item("Recent activity (this session)", ALL, () -> {
                    if (history.isEmpty()) Console.info("  (nothing yet)");
                    for (Iterator<String> it = history.iterator(); it.hasNext();) Console.info("  " + it.next());
                }),
                new Item("Edit name", ALL, () -> {
                    users.rename(me(), Console.askKeep("Name", me().name()));
                    Console.success("Name updated");
                }),
                new Item("Change password", ALL, () -> {
                    String oldPw = Console.askPassword("Current password");
                    String newPw = Console.askPassword("New password");
                    if (!newPw.equals(Console.askPassword("Confirm new password"))) {
                        throw new IllegalArgumentException("Passwords do not match");
                    }
                    auth.changePassword(me(), oldPw, newPw);
                    Console.success("Password changed");
                })));
    }

    private void notificationsMenu() {
        runMenu("NOTIFICATIONS (" + repo.countNotifications() + ")", "Back", List.of(
                new Item("Show latest 20", ALL, () -> {
                    List<String> n = repo.latestNotifications(20);
                    if (n.isEmpty()) Console.info("  (no notifications)");
                    n.forEach(Console::info);
                }),
                new Item("Clear all", ADMIN, () -> {
                    repo.clearNotifications();
                    Console.success("Notifications cleared");
                })));
    }

    // =================================================================== lookups

    private String userName(int id) {
        return repo.findUser(id).map(User::name).orElse("(deleted)");
    }

    private String deviceName(int id) {
        if (id == 0) return "-";
        return repo.findDevice(id).map(Device::name).orElse("(deleted)");
    }

    private String resourceName(int id) {
        return repo.findResource(id).map(Resource::name).orElse("(deleted)");
    }
}
