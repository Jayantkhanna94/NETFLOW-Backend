package com.netflow;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/**
 * Run this on any computer you want to monitor (it needs Java 17).
 * It reads the computer's own CPU, memory and network speed and sends them to the NetFlow backend every few seconds.
 *
 *   java -cp out com.netflow.Agent http://BACKEND-IP:8080 [seconds]      (token: environment variable NETFLOW_AGENT_TOKEN)
 *
 * The computer's IP address must be registered under Devices in NetFlow, otherwise the backend answers with an error.
 */
public final class Agent {
    private Agent() { }

    public static void main(String[] args) throws Exception {
        String base = (args.length > 0 ? args[0] : "http://localhost:8080").replaceAll("/+$", "");
        int seconds = args.length > 1 ? Math.max(2, Integer.parseInt(args[1])) : 5;
        String token = System.getenv().getOrDefault("NETFLOW_AGENT_TOKEN", "");
        if (token.isBlank()) {
            System.err.println("Set the NETFLOW_AGENT_TOKEN environment variable (same value as on the backend).");
            System.exit(1);
        }
        LocalMetricsService local = new LocalMetricsService();
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        System.out.println("NetFlow agent started. Reporting to " + base + " every " + seconds + " s. Press Ctrl+C to stop.");
        while (true) {
            try {
                Map<String, Object> s = local.snapshot();
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("ips", s.get("ipAddresses"));
                body.put("cpu", s.get("cpuPercent"));
                body.put("mem", s.get("memoryPercent"));
                body.put("rxMbps", s.get("downloadMbps"));       // null until the second sample (or on non-Windows)
                body.put("txMbps", s.get("uploadMbps"));
                HttpRequest req = HttpRequest.newBuilder(URI.create(base + "/api/monitoring/report"))
                        .timeout(Duration.ofSeconds(8)).header("Content-Type", "application/json")
                        .header("X-Agent-Token", token).POST(HttpRequest.BodyPublishers.ofString(Json.stringify(body))).build();
                HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
                System.out.println(java.time.LocalTime.now().withNano(0) + "  cpu " + body.get("cpu") + "%  mem " + body.get("mem")
                        + "%  -> HTTP " + res.statusCode() + (res.statusCode() == 200 ? "" : "  " + res.body()));
            } catch (Exception e) {
                System.out.println("Could not reach the backend: " + e.getMessage());
            }
            Thread.sleep(seconds * 1000L);
        }
    }
}
