# NetFlow Java REST backend

This is the Java backend for the NetFlow React application. It uses Java 17+, the JDK built-in HTTP server, JDBC, and MySQL Connector/J. No JavaScript/Node backend is used.

## Start

1. Start MySQL Server.
2. Open PowerShell in this folder.
3. Set your database credentials and start the server:

```powershell
$env:NETFLOW_DB_USER = "root"
$env:NETFLOW_DB_PASSWORD = "YOUR_MYSQL_PASSWORD"
$env:NETFLOW_ADMIN_NAME = "Your Name"
$env:NETFLOW_ADMIN_EMAIL = "your-admin@email.com"
$env:NETFLOW_ADMIN_PASSWORD = "ChooseAStrongPassword"
.\run.bat
```

The backend creates the `netflow_backend` database/tables and seeds initial network data when the users table is empty. On the first run, it creates the first Administrator account from the bootstrap environment variables below. It listens on `http://localhost:8080/api`.

The credentials can alternatively be placed in a local `netflow.properties` copied from `netflow.properties.example`. Do not share or commit that file.

## First administrator and user management

There are no built-in demo credentials. On a brand-new database, set `NETFLOW_ADMIN_NAME`, `NETFLOW_ADMIN_EMAIL`, and `NETFLOW_ADMIN_PASSWORD` before the first backend start. That account is created with the Administrator role. Keep these values private.

After signing in, open **Users → Add User**. An administrator can create Student, Faculty, or Administrator accounts by entering the user's name, email, role, and initial password. The new Administrator can then sign in on the normal login page with that email and password. Only an existing Administrator can call the user-creation API; public signup always creates Student accounts.

If you already ran an older version that populated the database with demo users, those existing database rows are not automatically deleted or overwritten. To start clean, back up any data you need and recreate the `netflow_backend` database, then run the backend with your bootstrap administrator environment variables set.

See the root `README.md` for full-stack setup and the REST endpoint list.

## Code map (15 Java files in `src/com/netflow/`)

| File | What is inside | Owner |
| --- | --- | --- |
| `Enums.java` | Role, DeviceType, DeviceStatus, Severity, IncidentStatus, BookingStatus | Rakesh |
| `Models.java` | User, Device, Booking, Incident, Resource, Settings, TrafficSample, NetworkSummary, DeviceProfile, interfaces, custom exceptions | Rakesh |
| `Database.java` | JDBC connection, table creation (DDL), upgrades, `Seeder` (first-run demo data and first admin) | Rakesh |
| `Repository.java` | Every SQL statement (`PreparedStatement`) in one place | Rakesh |
| `Main.java` | Starts the database and the REST server (`--cli` starts the terminal menu) | Jayant |
| `ApiServer.java` | REST routes, login tokens, roles, CORS, JSON replies | Jayant |
| `Json.java` | Our own small JSON reader/writer (no library) | Jayant |
| `Agent.java` | Program run on another computer that reports its CPU/RAM/traffic | Jayant |
| `Security.java` | PBKDF2 password hashing + `Validate` (input checks) | Arshia |
| `AccountServices.java` | `AuthService` (login/sign-up) and `UserService` (roles, enable/disable) | Arshia |
| `App.java` | Terminal (console) menus | Arshia |
| `Console.java` | Console input/output helpers | Arshia |
| `NetworkServices.java` | `DeviceService`, `IncidentService`, `NetworkService` (the real ping checks) | Amrita |
| `MetricsServices.java` | `LocalMetricsService` (real CPU/RAM/network readings), `TrafficService`, `BoundedBuffer` and `MonitorManager` (producer/consumer threads) | Amrita |
| `ResourceServices.java` | `ResourceService`, `ReportService`, `FileService` (CSV, files, reports) | Amrita |

Layers: `ApiServer` -> services -> `Repository` -> MySQL (JDBC).

## Terminal mode and agent

```powershell
java -cp "out;lib\*" com.netflow.Main netflow.properties --cli     # terminal menu instead of the REST server
$env:NETFLOW_AGENT_TOKEN = "same-secret-on-both-computers"      # set before starting the backend too
.\run-agent.bat http://BACKEND-IP:8080                          # on the computer to monitor
```

## Actual telemetry scope

- `GET /api/monitoring/local` (staff roles): returns real CPU, memory, active IPv4 addresses, and Windows adapter download/upload rates when available.
- `POST /api/monitoring/ping` (staff roles, JSON `{ "ip": "192.168.1.1" }`): sends four real OS ping probes and returns packet loss and average latency.
- `POST /api/monitoring/refresh` (staff roles): performs real reachability checks for registered devices. It no longer randomizes their online/offline state or invents CPU/memory/latency values.
- `POST /api/monitoring/traffic/record`: saves a measured local-host traffic sample only if a registered device matches one of the backend host's active IPv4 addresses and Windows adapter counters are available.

Windows network rates need at least two samples. Ping can be blocked by hotspot/client isolation or device firewalls. SNMP polling and remote-device CPU/RAM collection are not included in this build.
