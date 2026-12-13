package com.netflow;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Scanner;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

/** Terminal input/output helpers. Throws NoSuchElementException when stdin is closed. */
final class Console {
    private static final Scanner IN = new Scanner(System.in);
    private static final int MAX_CELL = 38;

    private Console() { }

    static String ask(String prompt) {
        System.out.print(prompt + ": ");
        System.out.flush();
        return IN.nextLine().strip();
    }

    /** Pressing Enter keeps the current value. */
    static String askKeep(String prompt, String current) {
        String s = ask(prompt + " [" + current + "]");
        return s.isEmpty() ? current : s;
    }

    static String askPassword(String prompt) {
        java.io.Console c = System.console();
        if (c != null) {
            char[] pw = c.readPassword("%s: ", prompt);
            if (pw == null) throw new java.util.NoSuchElementException();
            return new String(pw);
        }
        return ask(prompt);
    }

    static int askInt(String prompt, int min, int max) {
        while (true) {
            String s = ask(prompt);
            try {
                int n = Integer.parseInt(s);
                if (n >= min && n <= max) return n;
            } catch (NumberFormatException ignored) { }
            error("Enter a number between " + min + " and " + max + ".");
        }
    }

    static boolean confirm(String prompt) {
        while (true) {
            String s = ask(prompt + " (y/n)").toLowerCase();
            if (s.equals("y") || s.equals("yes")) return true;
            if (s.equals("n") || s.equals("no")) return false;
        }
    }

    static LocalDate askDate(String prompt) {
        while (true) {
            String s = ask(prompt + " (yyyy-MM-dd)");
            try {
                return LocalDate.parse(s);
            } catch (DateTimeParseException e) {
                error("Invalid date. Example: " + LocalDate.now().plusDays(1));
            }
        }
    }

    static <E extends Enum<E>> E askEnum(String prompt, Class<E> type, E def) {
        E[] vals = type.getEnumConstants();
        StringBuilder sb = new StringBuilder(prompt).append(" (");
        for (int i = 0; i < vals.length; i++) {
            sb.append(i + 1).append('=').append(vals[i]).append(i < vals.length - 1 ? ", " : "");
        }
        sb.append(')');
        if (def != null) sb.append(" [").append(def).append(']');
        while (true) {
            String s = ask(sb.toString());
            if (s.isEmpty() && def != null) return def;
            try {
                int n = Integer.parseInt(s);
                if (n >= 1 && n <= vals.length) return vals[n - 1];
            } catch (NumberFormatException ignored) { }
            for (E v : vals) if (v.name().equalsIgnoreCase(s)) return v;
            error("Invalid choice.");
        }
    }

    // ------------------------------------------------------------------ output

    static void banner() {
        System.out.println("""
                ==========================================================
                   NETFLOW  -  Smart Campus Network Management (Terminal)
                ==========================================================""");
    }

    static void title(String text) {
        System.out.println();
        System.out.println("--- " + text + " " + "-".repeat(Math.max(3, 54 - text.length())));
    }

    static void info(String text) { System.out.println(text); }
    static void success(String text) { System.out.println("[OK] " + text); }
    static void error(String text) { System.out.println("[!] " + text); }

    static String bar(double pct) {
        int filled = (int) Math.round(Math.max(0, Math.min(100, pct)) / 5.0);
        return "[" + "#".repeat(filled) + "-".repeat(20 - filled) + "] " + String.format("%.0f%%", pct);
    }

    static List<String> r(Object... cells) {
        String[] out = new String[cells.length];
        for (int i = 0; i < cells.length; i++) out[i] = String.valueOf(cells[i]);
        return List.of(out);
    }

    static void table(List<String> headers, List<List<String>> rows) {
        if (rows.isEmpty()) {
            System.out.println("  (no records)");
            return;
        }
        int n = headers.size();
        int[] w = new int[n];
        for (int i = 0; i < n; i++) w[i] = headers.get(i).length();
        for (List<String> row : rows) {
            for (int i = 0; i < n; i++) w[i] = Math.max(w[i], clip(row.get(i)).length());
        }
        StringBuilder sep = new StringBuilder("+");
        for (int i = 0; i < n; i++) sep.append("-".repeat(w[i] + 2)).append('+');
        System.out.println(sep);
        System.out.println(line(headers, w));
        System.out.println(sep);
        for (List<String> row : rows) System.out.println(line(row, w));
        System.out.println(sep);
    }

    private static String line(List<String> cells, int[] w) {
        StringBuilder sb = new StringBuilder("|");
        for (int i = 0; i < w.length; i++) sb.append(' ').append(String.format("%-" + w[i] + "s", clip(cells.get(i)))).append(" |");
        return sb.toString();
    }

    private static String clip(String s) {
        return s.length() <= MAX_CELL ? s : s.substring(0, MAX_CELL - 3) + "...";
    }
}
